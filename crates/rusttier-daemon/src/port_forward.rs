//! Optional TCP/UDP port forwarding bound exclusively on active RustTier virtual interfaces.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rusttier_management_client::port_forwarding::{
    PortForwardActive, PortForwardBoundEndpoint, PortForwardConfig, PortForwardProtocol,
    PortForwardStatus, SourcePrefix,
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncWriteExt, copy};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Semaphore, watch};
use tokio::task::JoinHandle;

use crate::tap::{TapListenEndpoint, TapStates};

const FIRST_BIND_RETRY: Duration = Duration::from_secs(1);
const MAX_BIND_RETRY: Duration = Duration::from_secs(30);
const MAX_TCP_FLOWS_PER_LISTENER: usize = 64;
const MAX_UDP_SESSIONS_PER_LISTENER: usize = 128;
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(15);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_BUFFER_SIZE: usize = 65_507;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum TransportProto {
    Tcp,
    Udp,
}

impl TransportProto {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    const fn as_config_proto(self) -> PortForwardProtocol {
        match self {
            Self::Tcp => PortForwardProtocol::Tcp,
            Self::Udp => PortForwardProtocol::Udp,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ListenerSpec {
    protocol: TransportProto,
    ifindex: u32,
    iface: String,
    listen_address: IpAddr,
    listen_port: u16,
    target: SocketAddr,
}

type SharedAllowedSources = Arc<std::sync::RwLock<Vec<SourcePrefix>>>;

struct RunningListener {
    allowed_sources: SharedAllowedSources,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RunningListener {
    async fn stop(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.task.await;
    }
}

#[derive(Default)]
struct PortForwardState {
    config: PortForwardConfig,
    endpoints: Vec<TapListenEndpoint>,
    listeners: BTreeMap<ListenerSpec, RunningListener>,
    active: PortForwardActive,
}

/// Manages TCP/UDP forwarding listeners restricted to active RustTier virtual interfaces.
#[derive(Clone)]
pub(crate) struct PortForwardController {
    taps: TapStates,
    inner: Arc<Mutex<PortForwardState>>,
    changed: watch::Sender<()>,
}

impl PortForwardController {
    pub(crate) fn new(taps: TapStates) -> Self {
        let endpoints = taps.listen_endpoints();
        Self {
            taps,
            changed: watch::channel(()).0,
            inner: Arc::new(Mutex::new(PortForwardState {
                endpoints,
                ..PortForwardState::default()
            })),
        }
    }

    /// Callers serialize settings changes with the shared local.conf lock.
    pub(crate) async fn apply_if_changed(
        &self,
        config: PortForwardConfig,
    ) -> Result<PortForwardStatus, String> {
        let status = self.status().await;
        if status.config == config {
            return Ok(status);
        }
        self.apply(config).await
    }

    pub(crate) async fn apply(
        &self,
        config: PortForwardConfig,
    ) -> Result<PortForwardStatus, String> {
        let normalized = config.normalized()?;
        let mut state = self.inner.lock().await;
        state.config = normalized;
        self.reconcile_locked(&mut state).await;
        self.changed.send_replace(());
        Ok(PortForwardStatus {
            config: state.config.clone(),
            active: state.active.clone(),
        })
    }

    pub(crate) async fn set_endpoints(&self, endpoints: Vec<TapListenEndpoint>) {
        let mut state = self.inner.lock().await;
        if state.endpoints == endpoints {
            return;
        }
        state.endpoints = endpoints;
        self.reconcile_locked(&mut state).await;
        self.changed.send_replace(());
    }

    pub(crate) async fn status(&self) -> PortForwardStatus {
        let state = self.inner.lock().await;
        PortForwardStatus {
            config: state.config.clone(),
            active: state.active.clone(),
        }
    }

    pub(crate) fn spawn_sync(
        &self,
        mut rx: watch::Receiver<Vec<TapListenEndpoint>>,
    ) -> JoinHandle<()> {
        let controller = self.clone();
        let mut changed = self.changed.subscribe();
        tokio::spawn(async move {
            let mut delay = FIRST_BIND_RETRY;
            loop {
                let endpoints = rx.borrow_and_update().clone();
                controller.set_endpoints(endpoints).await;
                let retry = !controller.inner.lock().await.active.rule_errors.is_empty();
                tokio::select! {
                    result = rx.changed() => {
                        if result.is_err() { return; }
                        delay = FIRST_BIND_RETRY;
                    }
                    _ = changed.changed() => delay = FIRST_BIND_RETRY,
                    _ = tokio::time::sleep(delay), if retry => {
                        let mut state = controller.inner.lock().await;
                        if !state.active.rule_errors.is_empty() {
                            // Reconcile the live configuration, never a stale retry plan.
                            // Existing listeners and TCP flows are kept intact.
                            controller.reconcile_locked(&mut state).await;
                            delay = (delay * 2).min(MAX_BIND_RETRY);
                        }
                    }
                }
            }
        })
    }

    pub(crate) async fn remove(&self) {
        let mut state = self.inner.lock().await;
        let running = std::mem::take(&mut state.listeners);
        for (_, listener) in running {
            listener.stop().await;
        }
        state.active = PortForwardActive::default();
        self.changed.send_replace(());
    }

    async fn reconcile_locked(&self, state: &mut PortForwardState) {
        let has_enabled_rules = state.config.rules.iter().any(|rule| rule.enabled);
        if !state.config.enabled || !has_enabled_rules {
            let running = std::mem::take(&mut state.listeners);
            for (_, listener) in running {
                listener.stop().await;
            }
            state.active = PortForwardActive::default();
            return;
        }

        let allowed_sources = match state.config.parsed_sources() {
            Ok(sources) => sources,
            Err(error) => {
                let running = std::mem::take(&mut state.listeners);
                for (_, listener) in running {
                    listener.stop().await;
                }
                state.active = PortForwardActive {
                    active: true,
                    last_error: Some(error),
                    ..PortForwardActive::default()
                };
                return;
            }
        };

        let mut warnings = Vec::new();
        let mut rule_errors = Vec::new();
        let desired = if state.endpoints.is_empty() {
            warnings.push("No active RustTier virtual interface addresses available yet".into());
            BTreeSet::new()
        } else {
            build_desired_specs(&state.config, &state.endpoints, &mut warnings)
        };

        // Stop listeners that are no longer desired before opening replacements.
        let obsolete: Vec<ListenerSpec> = state
            .listeners
            .keys()
            .filter(|spec| !desired.contains(*spec))
            .cloned()
            .collect();
        for spec in obsolete {
            if let Some(listener) = state.listeners.remove(&spec) {
                listener.stop().await;
            }
        }

        // Keep running listeners and active TCP flows alive when only allowed_sources changes.
        for spec in desired {
            if let Some(running) = state.listeners.get(&spec) {
                *running.allowed_sources.write().unwrap() = allowed_sources.clone();
                continue;
            }
            let shared_sources = Arc::new(std::sync::RwLock::new(allowed_sources.clone()));
            match spawn_listener(spec.clone(), shared_sources, self.taps.clone()) {
                Ok(running) => {
                    state.listeners.insert(spec, running);
                }
                Err(error) => {
                    let message = format!(
                        "{} {}:{} ({}) -> {}: {error}",
                        spec.protocol.as_str(),
                        spec.listen_address,
                        spec.listen_port,
                        spec.iface,
                        spec.target
                    );
                    if !state.active.rule_errors.contains(&message) {
                        eprintln!("rusttier-one port forwarding bind failed: {message}");
                    }
                    rule_errors.push(message);
                }
            }
        }

        let bound_endpoints: BTreeSet<PortForwardBoundEndpoint> = state
            .listeners
            .keys()
            .map(|spec| PortForwardBoundEndpoint {
                interface: spec.iface.clone(),
                address: spec.listen_address,
            })
            .collect();
        state.active = PortForwardActive {
            active: true,
            active_listeners: state.listeners.len(),
            bound_endpoints: bound_endpoints.into_iter().collect(),
            rule_errors,
            warnings,
            last_error: None,
        };
    }
}

fn build_desired_specs(
    config: &PortForwardConfig,
    endpoints: &[TapListenEndpoint],
    warnings: &mut Vec<String>,
) -> BTreeSet<ListenerSpec> {
    let active_rt_ips: BTreeSet<IpAddr> = endpoints.iter().map(|ep| ep.address).collect();
    let enabled_ranges: Vec<(PortForwardProtocol, u16, u16)> = config
        .rules
        .iter()
        .filter(|rule| rule.enabled)
        .map(|rule| (rule.protocol, rule.listen_port, rule.listen_end()))
        .collect();
    let mut skipped_loops = BTreeSet::new();
    let mut desired = BTreeSet::new();

    for rule in config.rules.iter().filter(|rule| rule.enabled) {
        let span = rule.listen_end().saturating_sub(rule.listen_port);
        for offset in 0..=span {
            let listen_port = rule.listen_port + offset;
            let target_port = rule.target_port + offset;
            let target = SocketAddr::new(rule.target_address, target_port);
            for proto in [TransportProto::Tcp, TransportProto::Udp] {
                let included = match proto {
                    TransportProto::Tcp => rule.protocol.includes_tcp(),
                    TransportProto::Udp => rule.protocol.includes_udp(),
                };
                if !included {
                    continue;
                }
                let hits_self_listener = active_rt_ips.contains(&rule.target_address)
                    && enabled_ranges.iter().any(|&(other_proto, lo, hi)| {
                        proto.as_config_proto().overlaps(other_proto)
                            && (lo..=hi).contains(&target_port)
                    });
                if hits_self_listener {
                    skipped_loops.insert((proto, listen_port, target));
                    continue;
                }
                for endpoint in endpoints {
                    desired.insert(ListenerSpec {
                        protocol: proto,
                        ifindex: endpoint.ifindex,
                        iface: endpoint.iface.clone(),
                        listen_address: endpoint.address,
                        listen_port,
                        target,
                    });
                }
            }
        }
    }

    for (proto, listen_port, target) in skipped_loops {
        warnings.push(format!(
            "skipped forwarding {} {} -> {} because it targets an active RustTier listener on this node",
            proto.as_str(),
            listen_port,
            target
        ));
    }

    desired
}

fn source_allowed(allowed: &[SourcePrefix], addr: IpAddr) -> bool {
    allowed.is_empty() || allowed.iter().any(|prefix| prefix.contains(addr))
}

fn bind_socket(spec: &ListenerSpec, sock_type: Type, protocol: Protocol) -> io::Result<Socket> {
    let domain = match spec.listen_address {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, sock_type, Some(protocol))?;
    socket.set_reuse_address(true)?;
    if spec.listen_address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if spec.ifindex > 0 && !spec.iface.is_empty() {
        socket.bind_device(Some(spec.iface.as_bytes()))?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(spec.listen_address, spec.listen_port).into())?;
    Ok(socket)
}

fn spawn_listener(
    spec: ListenerSpec,
    allowed_sources: SharedAllowedSources,
    taps: TapStates,
) -> io::Result<RunningListener> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let task = match spec.protocol {
        TransportProto::Tcp => {
            let socket = bind_socket(&spec, Type::STREAM, Protocol::TCP)?;
            socket.listen(64)?;
            let std_listener: std::net::TcpListener = socket.into();
            let listener = TcpListener::from_std(std_listener)?;
            tokio::spawn(run_tcp_listener(
                listener,
                spec.target,
                allowed_sources.clone(),
                taps,
                stop_rx,
            ))
        }
        TransportProto::Udp => {
            let socket = bind_socket(&spec, Type::DGRAM, Protocol::UDP)?;
            let std_socket: std::net::UdpSocket = socket.into();
            let listener = Arc::new(UdpSocket::from_std(std_socket)?);
            tokio::spawn(run_udp_listener(
                listener,
                spec.target,
                allowed_sources.clone(),
                taps,
                stop_rx,
            ))
        }
    };
    Ok(RunningListener {
        allowed_sources,
        stop_tx,
        task,
    })
}

async fn connect_tcp_upstream(target: SocketAddr, taps: &TapStates) -> io::Result<TcpStream> {
    let socket = match target {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_nodelay(true)?;
    if let Some((ifindex, iface, local_ip)) = taps.route_source_for(target.ip()) {
        if ifindex > 0 && !iface.is_empty() {
            SockRef::from(&socket).bind_device(Some(iface.as_bytes()))?;
        }
        socket.bind(SocketAddr::new(local_ip, 0))?;
    }
    tokio::time::timeout(TCP_CONNECT_TIMEOUT, socket.connect(target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream TCP connect timed out"))?
}

async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&stopped| stopped).await;
}

fn configure_tcp_keepalive(stream: &TcpStream) {
    use std::os::fd::AsRawFd;

    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive);
    let timeout_ms: libc::c_uint = 30_000;
    // SAFETY: `timeout_ms` matches `c_uint` storage and `stream` owns a live TCP fd.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&timeout_ms as *const libc::c_uint).cast(),
            std::mem::size_of_val(&timeout_ms) as libc::socklen_t,
        );
    }
}

async fn relay_tcp_flow(
    mut inbound: TcpStream,
    mut outbound: TcpStream,
    half_close_timeout: Duration,
) -> io::Result<(u64, u64)> {
    let (mut in_rx, mut in_tx) = inbound.split();
    let (mut out_rx, mut out_tx) = outbound.split();
    let a_to_b = async {
        let copied = copy(&mut in_rx, &mut out_tx).await?;
        let _ = out_tx.shutdown().await;
        Ok::<u64, io::Error>(copied)
    };
    let b_to_a = async {
        let copied = copy(&mut out_rx, &mut in_tx).await?;
        let _ = in_tx.shutdown().await;
        Ok::<u64, io::Error>(copied)
    };
    tokio::pin!(a_to_b);
    tokio::pin!(b_to_a);
    tokio::select! {
        ab = &mut a_to_b => {
            let ab = ab?;
            let ba = tokio::time::timeout(half_close_timeout, &mut b_to_a)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP half-close timed out"))??;
            Ok((ab, ba))
        }
        ba = &mut b_to_a => {
            let ba = ba?;
            let ab = tokio::time::timeout(half_close_timeout, &mut a_to_b)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP half-close timed out"))??;
            Ok((ab, ba))
        }
    }
}

async fn run_tcp_listener(
    listener: TcpListener,
    target: SocketAddr,
    allowed_sources: SharedAllowedSources,
    taps: TapStates,
    stop_rx: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_TCP_FLOWS_PER_LISTENER));
    let mut flows = tokio::task::JoinSet::new();
    let mut loop_stop = stop_rx.clone();
    loop {
        tokio::select! {
            biased;
            _ = wait_stop(&mut loop_stop) => break,
            Some(_) = flows.join_next(), if !flows.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((inbound, peer)) = accepted else {
                    if *stop_rx.borrow() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                if !source_allowed(&allowed_sources.read().unwrap(), peer.ip()) {
                    continue;
                }
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let _ = inbound.set_nodelay(true);
                configure_tcp_keepalive(&inbound);
                let taps = taps.clone();
                let mut flow_stop = stop_rx.clone();
                flows.spawn(async move {
                    let _permit = permit;
                    let outbound = tokio::select! {
                        biased;
                        _ = wait_stop(&mut flow_stop) => return,
                        connected = connect_tcp_upstream(target, &taps) => {
                            match connected {
                                Ok(stream) => stream,
                                Err(_) => return,
                            }
                        }
                    };
                    let _ = outbound.set_nodelay(true);
                    configure_tcp_keepalive(&outbound);
                    tokio::select! {
                        biased;
                        _ = wait_stop(&mut flow_stop) => {}
                        _ = relay_tcp_flow(inbound, outbound, TCP_HALF_CLOSE_TIMEOUT) => {}
                    }
                });
            }
        }
    }
    drop(listener);
    while flows.join_next().await.is_some() {}
}

struct UdpSession {
    upstream: Arc<UdpSocket>,
    last_active_ms: Arc<AtomicU64>,
    reply_task: JoinHandle<()>,
}

fn open_udp_upstream(target: SocketAddr, taps: &TapStates) -> io::Result<UdpSocket> {
    let domain = match target {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    if let Some((ifindex, iface, local_ip)) = taps.route_source_for(target.ip()) {
        if ifindex > 0 && !iface.is_empty() {
            socket.bind_device(Some(iface.as_bytes()))?;
        }
        socket.bind(&SocketAddr::new(local_ip, 0).into())?;
    } else {
        let bind_addr = match target {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        socket.bind(&bind_addr.into())?;
    }
    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket)
}

async fn run_udp_listener(
    listener: Arc<UdpSocket>,
    target: SocketAddr,
    allowed_sources: SharedAllowedSources,
    taps: TapStates,
    stop_rx: watch::Receiver<bool>,
) {
    let started = Instant::now();
    let now_ms = || started.elapsed().as_millis() as u64;
    let idle_ms = UDP_SESSION_IDLE_TIMEOUT.as_millis() as u64;
    let mut sessions: HashMap<SocketAddr, UdpSession> = HashMap::new();
    let mut buf = vec![0u8; UDP_BUFFER_SIZE];
    let mut sweep = tokio::time::interval(UDP_SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut loop_stop = stop_rx.clone();

    loop {
        tokio::select! {
            _ = wait_stop(&mut loop_stop) => {
                break;
            }
            _ = sweep.tick() => {
                let current = now_ms();
                sessions.retain(|_, session| {
                    let alive = !session.reply_task.is_finished()
                        && current.saturating_sub(session.last_active_ms.load(Ordering::Relaxed))
                            < idle_ms;
                    if !alive {
                        session.reply_task.abort();
                    }
                    alive
                });
            }
            received = listener.recv_from(&mut buf) => {
                let Ok((len, peer)) = received else {
                    if *stop_rx.borrow() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                };
                if !source_allowed(&allowed_sources.read().unwrap(), peer.ip()) {
                    continue;
                }
                let stamp = now_ms();
                if let Some(session) = sessions.get(&peer)
                    && !session.reply_task.is_finished()
                {
                    session.last_active_ms.store(stamp, Ordering::Relaxed);
                    let _ = session.upstream.send(&buf[..len]).await;
                    continue;
                }
                sessions.remove(&peer);
                if sessions.len() >= MAX_UDP_SESSIONS_PER_LISTENER {
                    continue;
                }
                let Ok(upstream) = open_udp_upstream(target, &taps) else {
                    continue;
                };
                if upstream.connect(target).await.is_err() {
                    continue;
                }
                let upstream = Arc::new(upstream);
                let last_active_ms = Arc::new(AtomicU64::new(stamp));
                let reply_socket = upstream.clone();
                let listener_tx = listener.clone();
                let reply_sources = allowed_sources.clone();
                let reply_active = last_active_ms.clone();
                let mut reply_stop = stop_rx.clone();
                let reply_task = tokio::spawn(async move {
                    let mut reply_buf = vec![0u8; UDP_BUFFER_SIZE];
                    loop {
                        tokio::select! {
                            _ = wait_stop(&mut reply_stop) => return,
                            res = reply_socket.recv(&mut reply_buf) => {
                                match res {
                                    Ok(n) => {
                                        // Recheck each datagram, including replies delayed
                                        // across a source-filter update. Never hold a lock
                                        // while waiting for socket capacity.
                                        loop {
                                            if listener_tx.writable().await.is_err() { return; }
                                            let allowed = reply_sources.read().unwrap();
                                            if !source_allowed(&allowed, peer.ip()) { return; }
                                            match listener_tx.try_send_to(&reply_buf[..n], peer) {
                                                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                                                Err(_) => return,
                                                Ok(_) => break,
                                            }
                                        }
                                        reply_active.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
                                    }
                                    Err(_) => return,
                                }
                            }
                        }
                    }
                });
                let _ = upstream.send(&buf[..len]).await;
                sessions.insert(
                    peer,
                    UdpSession {
                        upstream,
                        last_active_ms,
                        reply_task,
                    },
                );
            }
        }
    }
    for (_, session) in sessions.drain() {
        session.reply_task.abort();
        let _ = session.reply_task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusttier_management_client::port_forwarding::PortForwardRule;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn free_tcp_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn free_udp_port() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn reserve_forwarding_ports(
        count: u16,
    ) -> (u16, Vec<std::net::TcpListener>, Vec<std::net::UdpSocket>) {
        for _ in 0..32 {
            let first = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let base = first.local_addr().unwrap().port();
            let Some(end) = base.checked_add(count - 1) else {
                continue;
            };
            let tcp = (base + 1..=end)
                .map(|port| std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)))
                .collect::<std::io::Result<Vec<_>>>();
            let udp = (base..=end)
                .map(|port| std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)))
                .collect::<std::io::Result<Vec<_>>>();
            if let (Ok(mut tcp), Ok(udp)) = (tcp, udp) {
                tcp.push(first);
                return (base, tcp, udp);
            }
        }
        panic!("could not reserve a block of {count} forwarding ports");
    }

    fn loopback_endpoint() -> TapListenEndpoint {
        TapListenEndpoint {
            ifindex: 0,
            iface: "lo".into(),
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retries_only_failed_binds_without_an_endpoint_change_and_cancels_on_disable() {
        let controller = PortForwardController::new(TapStates::default());
        let (tx, rx) = watch::channel(vec![loopback_endpoint()]);
        let worker = controller.spawn_sync(rx);
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked_port = occupied.local_addr().unwrap().port();
        let ready_port = free_tcp_port();
        let config = PortForwardConfig {
            enabled: true,
            rules: [ready_port, blocked_port]
                .into_iter()
                .map(|listen_port| PortForwardRule {
                    listen_port,
                    target_port: 22,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        controller.set_endpoints(vec![loopback_endpoint()]).await;
        let state = controller.apply(config).await.unwrap();
        assert_eq!(state.active.active_listeners, 1);
        assert_eq!(state.active.rule_errors.len(), 1);
        let survivor = controller
            .inner
            .lock()
            .await
            .listeners
            .values()
            .next()
            .unwrap()
            .task
            .id();
        tokio::task::yield_now().await;
        drop(occupied);
        tokio::time::advance(FIRST_BIND_RETRY + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        let state = controller.status().await;
        assert_eq!(state.active.active_listeners, 2);
        assert!(state.active.rule_errors.is_empty());
        assert!(
            controller
                .inner
                .lock()
                .await
                .listeners
                .values()
                .any(|listener| listener.task.id() == survivor)
        );

        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = state.config;
        config.rules[1].listen_port = occupied.local_addr().unwrap().port();
        assert_eq!(
            controller
                .apply(config)
                .await
                .unwrap()
                .active
                .rule_errors
                .len(),
            1
        );
        controller
            .apply(PortForwardConfig::default())
            .await
            .unwrap();
        drop(occupied);
        tokio::time::advance(MAX_BIND_RETRY * 2).await;
        tokio::task::yield_now().await;
        assert!(controller.inner.lock().await.listeners.is_empty());
        drop(tx);
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn source_filter_change_suppresses_late_udp_replies() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen_port = free_udp_port();
        let controller = PortForwardController::new(TapStates::default());
        controller.set_endpoints(vec![loopback_endpoint()]).await;
        let mut config = PortForwardConfig {
            enabled: true,
            rules: vec![PortForwardRule {
                protocol: PortForwardProtocol::Udp,
                listen_port,
                target_port: server.local_addr().unwrap().port(),
                ..Default::default()
            }],
            ..Default::default()
        };
        controller.apply(config.clone()).await.unwrap();
        client
            .send_to(b"request", ("127.0.0.1", listen_port))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let (_, session) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        config.allowed_sources = vec!["192.0.2.0/24".into()];
        controller.apply(config).await.unwrap();
        server.send_to(b"delayed", session).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), client.recv_from(&mut buf))
                .await
                .is_err()
        );
        controller.remove().await;
    }

    #[tokio::test]
    async fn forwards_tcp_udp_both_ranges_and_enforces_sources_and_teardown() {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_target = tcp_echo.local_addr().unwrap().port();
        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = tcp_echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = udp_echo.local_addr().unwrap().port();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await else {
                    break;
                };
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        // Rules share one port namespace even when their protocols differ.
        let (tcp_listen, tcp_reservations, udp_reservations) = reserve_forwarding_ports(6);
        let udp_listen = tcp_listen + 1;
        let both_listen = tcp_listen + 2;
        let range_base = tcp_listen + 3;
        let loop_listen = tcp_listen + 5;

        let controller = PortForwardController::new(TapStates::default());
        // Enabled without RT addresses reports warning and binds zero listeners.
        let status = controller
            .apply(PortForwardConfig {
                enabled: true,
                allowed_sources: Vec::new(),
                rules: vec![PortForwardRule {
                    protocol: PortForwardProtocol::Tcp,
                    listen_port: tcp_listen,
                    target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    target_port: tcp_target,
                    enabled: true,
                    ..Default::default()
                }],
            })
            .await
            .unwrap();
        assert!(status.active.active);
        assert_eq!(status.active.active_listeners, 0);
        assert!(!status.active.warnings.is_empty());

        controller.set_endpoints(vec![loopback_endpoint()]).await;
        drop((tcp_reservations, udp_reservations));
        let status = controller
            .apply(PortForwardConfig {
                enabled: true,
                allowed_sources: Vec::new(),
                rules: vec![
                    PortForwardRule {
                        protocol: PortForwardProtocol::Tcp,
                        listen_port: tcp_listen,
                        target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                        target_port: tcp_target,
                        enabled: true,
                        ..Default::default()
                    },
                    PortForwardRule {
                        protocol: PortForwardProtocol::Udp,
                        listen_port: udp_listen,
                        target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                        target_port: udp_target,
                        enabled: true,
                        ..Default::default()
                    },
                    PortForwardRule {
                        protocol: PortForwardProtocol::Both,
                        listen_port: both_listen,
                        target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                        target_port: tcp_target,
                        enabled: true,
                        ..Default::default()
                    },
                    PortForwardRule {
                        protocol: PortForwardProtocol::Tcp,
                        listen_port: range_base,
                        listen_port_end: Some(range_base + 1),
                        target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                        target_port: tcp_target,
                        enabled: true,
                        ..Default::default()
                    },
                    // Self-loop targeting active loopback RT listener must be skipped with warning.
                    PortForwardRule {
                        protocol: PortForwardProtocol::Tcp,
                        listen_port: loop_listen,
                        target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                        target_port: tcp_listen,
                        enabled: true,
                        ..Default::default()
                    },
                ],
            })
            .await
            .unwrap();
        assert!(
            status
                .active
                .warnings
                .iter()
                .any(|w| w.contains("targets an active RustTier listener")),
            "expected self-loop warning, got {:?}",
            status.active.warnings
        );
        assert!(
            status
                .active
                .bound_endpoints
                .iter()
                .any(|ep| ep.interface == "lo")
        );

        // Verify TCP forwarding.
        let mut client = TcpStream::connect(("127.0.0.1", tcp_listen)).await.unwrap();
        client.write_all(b"tcp-ping").await.unwrap();
        let mut reply = [0u8; 8];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"tcp-ping");

        // Verify UDP forwarding.
        let uclient = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        uclient
            .send_to(b"udp-ping", ("127.0.0.1", udp_listen))
            .await
            .unwrap();
        let mut ubuf = [0u8; 32];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), uclient.recv_from(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..n], b"udp-ping");

        // Verify `both` forwards TCP as well.
        let mut both_client = TcpStream::connect(("127.0.0.1", both_listen))
            .await
            .unwrap();
        both_client.write_all(b"both-tcp").await.unwrap();
        let mut breply = [0u8; 8];
        both_client.read_exact(&mut breply).await.unwrap();
        assert_eq!(&breply, b"both-tcp");

        // Verify allowed_sources blocks non-matching peer (127.0.0.1 not in 10.244.0.0/16).
        controller
            .apply(PortForwardConfig {
                enabled: true,
                allowed_sources: vec!["10.244.0.0/16".into()],
                rules: vec![PortForwardRule {
                    protocol: PortForwardProtocol::Udp,
                    listen_port: udp_listen,
                    target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    target_port: udp_target,
                    enabled: true,
                    ..Default::default()
                }],
            })
            .await
            .unwrap();
        uclient
            .send_to(b"blocked", ("127.0.0.1", udp_listen))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), uclient.recv_from(&mut ubuf))
                .await
                .is_err()
        );

        // Teardown removes all listeners cleanly.
        controller.remove().await;
        let after = controller.status().await;
        assert!(!after.active.active);
        assert_eq!(after.active.active_listeners, 0);
        assert!(TcpStream::connect(("127.0.0.1", tcp_listen)).await.is_err());

        tcp_task.abort();
        udp_task.abort();
    }

    #[tokio::test]
    async fn relay_tcp_flow_times_out_half_closed_peer() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let (mut client, (inbound, _)) =
            tokio::try_join!(TcpStream::connect(proxy_addr), proxy_listener.accept()).unwrap();
        let (outbound, (mut server, _)) = tokio::try_join!(
            TcpStream::connect(upstream_addr),
            upstream_listener.accept()
        )
        .unwrap();
        let relay = tokio::spawn(relay_tcp_flow(inbound, outbound, Duration::from_millis(80)));
        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = [0u8; 2];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"hi");
        // Server intentionally stays open without sending EOF.
        let outcome = tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(server);
    }

    #[tokio::test]
    async fn updating_allowed_sources_keeps_existing_tcp_flow_and_blocks_new_accepts() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 32];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let listen_port = free_tcp_port();
        let controller = PortForwardController::new(TapStates::default());
        controller.set_endpoints(vec![loopback_endpoint()]).await;
        let rule = PortForwardRule {
            protocol: PortForwardProtocol::Tcp,
            listen_port,
            target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            target_port,
            enabled: true,
            ..Default::default()
        };
        controller
            .apply(PortForwardConfig {
                enabled: true,
                allowed_sources: Vec::new(),
                rules: vec![rule.clone()],
            })
            .await
            .unwrap();
        let mut existing = TcpStream::connect(("127.0.0.1", listen_port))
            .await
            .unwrap();
        existing.write_all(b"open").await.unwrap();
        let mut buf = [0u8; 4];
        existing.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"open");

        // Tighten allowed_sources without removing the rule.
        controller
            .apply(PortForwardConfig {
                enabled: true,
                allowed_sources: vec!["10.244.0.0/16".into()],
                rules: vec![rule],
            })
            .await
            .unwrap();

        // Existing TCP connection must stay alive.
        existing.write_all(b"live").await.unwrap();
        existing.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"live");

        // Newly accepted TCP connection from 127.0.0.1 must be rejected immediately.
        let mut blocked = TcpStream::connect(("127.0.0.1", listen_port))
            .await
            .unwrap();
        let mut probe = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(200), blocked.read(&mut probe))
                .await
                .unwrap()
                .unwrap_or(0),
            0
        );

        controller.remove().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn stopping_tcp_listener_waits_for_all_active_child_flows_to_exit() {
        use std::sync::atomic::AtomicUsize;

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = upstream.local_addr().unwrap().port();
        let active = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::channel(8);
        let active_srv = active.clone();
        let closed_srv = closed.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = upstream.accept().await else {
                    break;
                };
                let active_conn = active_srv.clone();
                let closed_conn = closed_srv.clone();
                let accepted_tx = accepted_tx.clone();
                tokio::spawn(async move {
                    active_conn.fetch_add(1, Ordering::SeqCst);
                    let _ = accepted_tx.send(()).await;
                    let mut buf = [0u8; 16];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                    closed_conn.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        let listen_port = free_tcp_port();
        let controller = PortForwardController::new(TapStates::default());
        controller.set_endpoints(vec![loopback_endpoint()]).await;
        controller
            .apply(PortForwardConfig {
                enabled: true,
                allowed_sources: Vec::new(),
                rules: vec![PortForwardRule {
                    protocol: PortForwardProtocol::Tcp,
                    listen_port,
                    target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    target_port,
                    enabled: true,
                    ..Default::default()
                }],
            })
            .await
            .unwrap();
        let mut clients = Vec::new();
        for _ in 0..3 {
            let stream = TcpStream::connect(("127.0.0.1", listen_port))
                .await
                .unwrap();
            clients.push(stream);
            tokio::time::timeout(Duration::from_secs(2), accepted_rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(active.load(Ordering::SeqCst), 3);
        controller.remove().await;
        // Wait briefly only for loopback kernel FIN delivery after the relay tasks dropped their sockets.
        tokio::time::timeout(Duration::from_secs(2), async {
            while closed.load(Ordering::SeqCst) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(closed.load(Ordering::SeqCst), 3);
        drop(clients);
        server_task.abort();
    }

    #[tokio::test]
    async fn tcp_listener_reaps_completed_flows_past_max_limit() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(&buf).await;
                    }
                });
            }
        });
        let listen_port = free_tcp_port();
        let controller = PortForwardController::new(TapStates::default());
        controller.set_endpoints(vec![loopback_endpoint()]).await;
        controller
            .apply(PortForwardConfig {
                enabled: true,
                allowed_sources: Vec::new(),
                rules: vec![PortForwardRule {
                    protocol: PortForwardProtocol::Tcp,
                    listen_port,
                    target_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    target_port,
                    enabled: true,
                    ..Default::default()
                }],
            })
            .await
            .unwrap();
        for _ in 0..(MAX_TCP_FLOWS_PER_LISTENER + 4) {
            let mut client = TcpStream::connect(("127.0.0.1", listen_port))
                .await
                .unwrap();
            client.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
        }
        controller.remove().await;
        echo_task.abort();
    }
}
