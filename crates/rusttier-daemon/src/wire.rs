mod interfaces;
mod nat;
mod relay;
mod underlay;

use std::collections::{BTreeSet, HashMap};
use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU32;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use route_manager::{AsyncRouteManager, RouteKind};
use rusttier::{
    IncomingPacket, NodeHandle, NodeId, OutgoingPacket, PathFamily, SocketInfo, WireTransport,
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::{task::JoinHandle, time::Instant};

use crate::metrics::Traffic;
use crate::tap::TapStates;
pub use relay::RelaySettings;
use underlay::Underlay;
pub use underlay::{PeerPaths, UnderlayPolicy};

const INCOMING_CAPACITY: usize = 256;
const INTERFACE_POLL_INTERVAL: Duration = Duration::from_secs(5);
const SECONDARY_OFFLINE_TIMEOUT: Duration = Duration::from_secs(120);
const RESUME_DELAY: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Binding {
    index: u32,
    name: String,
    address: IpAddr,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SocketBinding {
    site: Binding,
    port: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortOptions {
    pub secondary: Option<u16>,
    pub mapped: Option<u16>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportOptions {
    pub ports: PortOptions,
    pub relay: RelaySettings,
    pub bonding_enabled: bool,
}

impl TransportOptions {
    pub fn with_bonding(mut self, enabled: bool) -> Self {
        self.bonding_enabled = enabled;
        if enabled {
            self.relay.allowed = false;
            self.relay.forced = false;
        }
        self
    }

    fn automatic_secondary(self) -> bool {
        !self.relay.forced && self.ports.secondary == Some(0)
    }
}

struct SecondaryRecovery {
    next_attempt: Instant,
    last_poll: SystemTime,
}

impl SecondaryRecovery {
    fn new(now: Instant, wall_time: SystemTime) -> Self {
        Self {
            next_attempt: now + SECONDARY_OFFLINE_TIMEOUT,
            last_poll: wall_time,
        }
    }

    fn poll(&mut self, now: Instant, wall_time: SystemTime, online: bool) -> bool {
        // Linux's monotonic clock excludes time suspended. A wall clock
        // overrun is the same resume heuristic used by the original client.
        let resumed = wall_time
            .duration_since(self.last_poll)
            .is_ok_and(|delay| delay > INTERFACE_POLL_INTERVAL + RESUME_DELAY);
        self.last_poll = wall_time;
        if online {
            self.defer(now);
        } else if resumed {
            self.next_attempt = now;
        }
        now >= self.next_attempt
    }

    fn defer(&mut self, now: Instant) {
        self.next_attempt = now + SECONDARY_OFFLINE_TIMEOUT;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ports {
    primary: u16,
    secondary: Option<u16>,
    mapped: Option<u16>,
}

impl Ports {
    fn select(primary: u16, options: PortOptions) -> io::Result<Self> {
        let primary = select_port(primary, &[options.secondary, options.mapped])?;
        Self {
            primary,
            secondary: None,
            mapped: None,
        }
        .reconfigure(options)
    }

    fn reconfigure(self, options: PortOptions) -> io::Result<Self> {
        let primary = self.primary;
        let secondary = options
            .secondary
            .map(|port| select_auxiliary(port, self.secondary, &[Some(primary), options.mapped]))
            .transpose()?;
        let mapped = options
            .mapped
            .map(|port| select_auxiliary(port, self.mapped, &[Some(primary), secondary]))
            .transpose()?;
        Ok(Self {
            primary,
            secondary,
            mapped,
        })
    }

    fn active(self, forced: bool) -> Self {
        if forced {
            Self {
                secondary: None,
                mapped: None,
                ..self
            }
        } else {
            self
        }
    }

    fn all(self) -> impl Iterator<Item = u16> {
        [Some(self.primary), self.secondary, self.mapped]
            .into_iter()
            .flatten()
    }
}

fn select_auxiliary(
    configured: u16,
    current: Option<u16>,
    excluded: &[Option<u16>],
) -> io::Result<u16> {
    if configured == 0
        && let Some(port) = current
        && !excluded.contains(&Some(port))
    {
        return Ok(port);
    }
    select_port(configured, excluded)
}

fn select_port(configured: u16, excluded: &[Option<u16>]) -> io::Result<u16> {
    if configured != 0 {
        return Ok(configured);
    }
    for _ in 0..16 {
        let port = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?
            .local_addr()?
            .port();
        if !excluded.contains(&Some(port)) {
            return Ok(port);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "could not allocate a distinct UDP port",
    ))
}

struct BoundSocket {
    id: i64,
    socket: Arc<UdpSocket>,
    reader: JoinHandle<()>,
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct Datagram {
    id: i64,
    remote: SocketAddr,
    data: Vec<u8>,
}

type Bindings = Arc<RwLock<HashMap<SocketBinding, BoundSocket>>>;
type SharedRelay = Arc<RwLock<relay::Relay>>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct PublishedTransport {
    ports: Ports,
    relay: RelaySettings,
    listening: Vec<SocketAddr>,
    mapped: Option<SocketAddrV4>,
}

#[derive(Clone)]
pub struct TransportStatus {
    relay: SharedRelay,
    pub traffic: Arc<Traffic>,
    published: watch::Receiver<PublishedTransport>,
    underlay: Underlay,
    desired: watch::Sender<TransportOptions>,
}

impl TransportStatus {
    pub fn set_policy(&self, policy: UnderlayPolicy) {
        self.underlay.update(policy);
    }

    pub fn set_transport(&self, options: TransportOptions) {
        self.desired.send_if_modified(|current| {
            if *current == options {
                return false;
            }
            *current = options;
            true
        });
    }

    pub fn relay_active(&self) -> bool {
        self.relay.read().unwrap().active()
    }

    pub fn bonding_enabled(&self) -> bool {
        self.desired.borrow().bonding_enabled
    }

    pub fn config(&self) -> serde_json::Value {
        let published = self.published.borrow();
        let listening: Vec<_> = published
            .listening
            .iter()
            .map(|addr| format!("{}/{}", addr.ip(), addr.port()))
            .collect();
        let mapped = published
            .mapped
            .map(|addr| format!("{}/{}", addr.ip(), addr.port()));
        serde_json::json!({
            "primaryPort": published.ports.primary,
            "secondaryPort": published.ports.secondary.unwrap_or(0),
            "tertiaryPort": published.ports.mapped.unwrap_or(0),
            "portMappingEnabled": published.ports.mapped.is_some(),
            "listeningOn": listening,
            "portMappedAddress": mapped,
            "allowTcpFallbackRelay": published.relay.allowed,
            "forceTcpRelay": published.relay.forced,
            "tcpFallbackRelay": published.relay.option_value()
        })
    }
}

#[cfg(test)]
impl TransportStatus {
    pub fn test_fixture(port: u16) -> Self {
        let underlay = Underlay::new(UnderlayPolicy::default(), TapStates::default());
        let traffic = Arc::default();
        let relay = RelaySettings {
            allowed: false,
            ..RelaySettings::default()
        };
        Self {
            relay: Arc::new(RwLock::new(relay::Relay::start(
                relay,
                -1,
                mpsc::channel(1).0,
                underlay.clone(),
                Arc::clone(&traffic),
                Instant::now(),
            ))),
            traffic,
            published: watch::channel(PublishedTransport {
                ports: Ports {
                    primary: port,
                    secondary: None,
                    mapped: None,
                },
                relay,
                listening: Vec::new(),
                mapped: None,
            })
            .1,
            underlay,
            desired: watch::channel(TransportOptions::default()).0,
        }
    }
}

pub struct LinuxTransport {
    incoming: Mutex<mpsc::Receiver<Datagram>>,
    bindings: Bindings,
    relay: SharedRelay,
    underlay: Underlay,
    traffic: Arc<Traffic>,
}

pub struct Interfaces {
    ports: Ports,
    next_socket: i64,
    incoming: mpsc::Sender<Datagram>,
    bindings: Bindings,
    underlay: Underlay,
    relay: SharedRelay,
    monitor: Option<interfaces::Monitor>,
    options: TransportOptions,
    requested: watch::Receiver<TransportOptions>,
    published: watch::Sender<PublishedTransport>,
    traffic: Arc<Traffic>,
}

impl Interfaces {
    pub fn bind(
        policy: UnderlayPolicy,
        port: u16,
        taps: TapStates,
        options: TransportOptions,
    ) -> io::Result<(Self, LinuxTransport, TransportStatus)> {
        let ports = Ports::select(port, options.ports)?;
        let bindings = Bindings::default();
        let (incoming, datagrams) = mpsc::channel(INCOMING_CAPACITY);
        let (published, status) = watch::channel(PublishedTransport {
            ports: ports.active(options.relay.forced),
            relay: options.relay,
            listening: Vec::new(),
            mapped: None,
        });
        let (desired, requested) = watch::channel(options);
        let underlay = Underlay::new(policy, taps);
        let traffic = Arc::<Traffic>::default();
        let relay = Arc::new(RwLock::new(relay::Relay::start(
            options.relay,
            relay::SOCKET_ID,
            incoming.clone(),
            underlay.clone(),
            traffic.clone(),
            Instant::now(),
        )));
        let mut interfaces = Self {
            ports,
            next_socket: 0,
            incoming,
            bindings: bindings.clone(),
            underlay: underlay.clone(),
            relay: relay.clone(),
            monitor: interfaces::Monitor::new()
                .inspect_err(|error| {
                    eprintln!("rusttierd could not monitor underlay changes: {error}")
                })
                .ok(),
            options,
            requested,
            published,
            traffic: traffic.clone(),
        };
        match interfaces.refresh(ports, options.relay.forced, false) {
            // A configured address can arrive after startup, for example when
            // DHCP or IPv6 duplicate address detection is still in progress.
            Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {}
            result => result?,
        }
        interfaces
            .published
            .send_modify(|status| status.listening = interfaces.endpoints());
        Ok((
            interfaces,
            LinuxTransport {
                incoming: Mutex::new(datagrams),
                bindings,
                relay: relay.clone(),
                underlay: underlay.clone(),
                traffic: traffic.clone(),
            },
            TransportStatus {
                relay,
                traffic,
                published: status,
                underlay,
                desired,
            },
        ))
    }

    pub fn port(&self) -> u16 {
        self.ports.primary
    }

    pub async fn run(
        mut self,
        node: NodeHandle,
        identity: NodeId,
        mut stop: oneshot::Receiver<()>,
    ) {
        let mut poll = tokio::time::interval(INTERFACE_POLL_INTERVAL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut recovery = SecondaryRecovery::new(Instant::now(), SystemTime::now());
        let mut policy = self.underlay.subscribe();
        let mut published = None;
        let mut advertised_sockets = self.socket_ids();
        let mut last_error = None;
        let mut routes = None;
        let (mapper, mut mapping) = nat::Mapper::new(identity);
        loop {
            let change = tokio::select! {
                _ = &mut stop => break,
                result = mapping.changed() => { if result.is_err() { break; } None },
                periodic = wait_for_transport_change(&mut poll, &mut policy, &mut self.requested) =>
                    Some((interfaces::Changes::default(), periodic)),
                event = async {
                    match self.monitor.as_mut() {
                        Some(monitor) => monitor.changed().await,
                        None => pending().await,
                    }
                } => {
                    match event {
                        Ok(changes) => Some((changes, false)),
                        Err(error) => {
                            eprintln!("rusttierd underlay monitor stopped: {error}");
                            self.monitor = None;
                            Some((interfaces::Changes::default(), false))
                        }
                    }
                }
            };
            if let Some((change, periodic)) = change {
                self.invalidate(&change).await;
                let was_automatic = self.options.automatic_secondary();
                let mut result = self.apply_requested();
                let automatic = self.options.automatic_secondary();
                let now = Instant::now();
                let wall_time = SystemTime::now();
                if automatic != was_automatic {
                    recovery = SecondaryRecovery::new(now, wall_time);
                }
                if periodic {
                    let online = if automatic && result.is_ok() {
                        match node.is_online().await {
                            Ok(online) => online,
                            Err(_) => break,
                        }
                    } else {
                        true
                    };
                    if recovery.poll(now, wall_time, online)
                        && !self.bindings.read().unwrap().is_empty()
                    {
                        recovery.defer(now);
                        result = self.rotate_secondary();
                    }
                }
                let error = result.err().map(|error| error.to_string());
                if error != last_error {
                    if let Some(error) = &error {
                        eprintln!("rusttierd could not refresh underlay interfaces: {error}");
                    }
                    last_error = error;
                }
                if self.ports.mapped.is_some() && !self.options.relay.forced {
                    if routes.is_none() {
                        routes = AsyncRouteManager::new().ok();
                    }
                    if let Some(routes) = &mut routes {
                        mapper.set_target(self.mapping_target(routes).await);
                    }
                } else {
                    mapper.set_target(None);
                }
            }
            let listening = self.endpoints();
            let mapped = mapper.endpoint(mapping.borrow_and_update().as_ref());
            let status = PublishedTransport {
                ports: self.ports.active(self.options.relay.forced),
                relay: self.options.relay,
                listening,
                mapped,
            };
            let current: Vec<_> = mapped
                .map(Into::into)
                .into_iter()
                .chain(status.listening.iter().copied())
                .collect();
            let sockets = self.socket_ids();
            let retired: Vec<_> = advertised_sockets.difference(&sockets).copied().collect();
            advertised_sockets = sockets;
            if published.as_ref() != Some(&current) || !retired.is_empty() {
                if node
                    .update_wire_endpoints(current.clone(), retired)
                    .await
                    .is_err()
                {
                    break;
                }
                published = Some(current);
            }
            self.published.send_if_modified(|previous| {
                if *previous == status {
                    return false;
                };
                *previous = status;
                true
            });
        }
        mapper.stop().await;
    }

    fn apply_requested(&mut self) -> io::Result<()> {
        let next = *self.requested.borrow_and_update();
        if next == self.options {
            return self.refresh(self.ports, self.options.relay.forced, false);
        }
        // An automatic port that was released in forced mode may have been taken by another process.
        let reusable = self
            .ports
            .active(self.options.relay.forced && !next.relay.forced);
        let ports = reusable.reconfigure(next.ports)?;
        let handle = self.relay.clone();
        let mut relay = handle.write().unwrap();
        let strict = self.ports != ports || self.options.relay.forced;
        self.refresh(ports, next.relay.forced, strict)?;
        if next.relay != self.options.relay {
            *relay = relay::Relay::start(
                next.relay,
                relay.id - 1,
                self.incoming.clone(),
                self.underlay.clone(),
                self.traffic.clone(),
                relay.next_direct_time(),
            );
        }
        self.ports = ports;
        self.options = next;
        Ok(())
    }

    fn rotate_secondary(&mut self) -> io::Result<()> {
        let previous = self.ports;
        let secondary = select_port(
            0,
            &[Some(previous.primary), previous.secondary, previous.mapped],
        )?;
        let next = Ports {
            secondary: Some(secondary),
            ..previous
        };
        self.refresh(next, false, true)?;
        self.ports = next;
        Ok(())
    }

    async fn mapping_target(&self, routes: &mut AsyncRouteManager) -> Option<nat::Target> {
        let port = self.ports.mapped?;
        let routes = routes.list().await.ok()?;
        let bindings = self.bindings.read().unwrap();
        routes
            .iter()
            .filter_map(|route| {
                if route.prefix() != 0
                    || route.table() != libc::RT_TABLE_MAIN
                    || route.kind() != RouteKind::Unicast
                {
                    return None;
                }
                let IpAddr::V4(gateway) = route.gateway()? else {
                    return None;
                };
                if !self.underlay.policy().allows_address(gateway.into()) {
                    return None;
                }
                let index = route.if_index()?;
                let preferred = route.pref_source();
                let (site, socket_id) = bindings
                    .iter()
                    .filter_map(|(binding, socket)| {
                        let site = &binding.site;
                        if binding.port == port && site.index == index && site.address.is_ipv4() {
                            Some((site, socket.id))
                        } else {
                            None
                        }
                    })
                    .max_by_key(|(site, _)| {
                        let IpAddr::V4(address) = site.address else {
                            unreachable!()
                        };
                        let matching_bits =
                            (u32::from(address) ^ u32::from(gateway)).leading_zeros();
                        (Some(site.address) == preferred, matching_bits, address)
                    })?;
                let IpAddr::V4(local) = site.address else {
                    unreachable!()
                };
                Some((
                    (route.metric().unwrap_or_default(), index, gateway),
                    nat::Target {
                        gateway,
                        local: SocketAddrV4::new(local, port),
                        device: site.name.clone(),
                        socket_id,
                    },
                ))
            })
            .min_by_key(|(priority, _)| *priority)
            .map(|(_, target)| target)
    }

    fn endpoints(&self) -> Vec<SocketAddr> {
        self.bindings
            .read()
            .unwrap()
            .keys()
            .map(|binding| SocketAddr::new(binding.site.address, binding.port))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn socket_ids(&self) -> BTreeSet<i64> {
        self.bindings
            .read()
            .unwrap()
            .values()
            .map(|binding| binding.id)
            .collect()
    }

    async fn invalidate(&self, changes: &interfaces::Changes) {
        let retired: Vec<_> = self
            .bindings
            .write()
            .unwrap()
            .extract_if(|binding, _| changes.invalidates(&binding.site))
            .map(|(_, socket)| socket)
            .collect();
        for mut socket in retired {
            socket.reader.abort();
            let _ = (&mut socket.reader).await;
        }
    }

    fn refresh(&mut self, ports: Ports, forced: bool, strict: bool) -> io::Result<()> {
        if forced {
            self.bindings.write().unwrap().clear();
            return Ok(());
        }
        let candidates = self.underlay.bindings()?;
        let mut bindings = self.bindings.write().unwrap();
        bindings.retain(|_, socket| !socket.reader.is_finished());
        let mut staged = HashMap::new();
        let mut failures = HashMap::new();
        for binding in candidates.iter().flat_map(|site| {
            ports.all().map(move |port| SocketBinding {
                site: site.clone(),
                port,
            })
        }) {
            if bindings.contains_key(&binding) || staged.contains_key(&binding) {
                continue;
            }
            match bind_socket(&binding.site, binding.port) {
                Ok(socket) => {
                    staged.insert(binding, socket);
                }
                Err(error) => {
                    failures.insert(
                        binding.port,
                        io::Error::new(
                            error.kind(),
                            format!(
                                "could not bind {} on {}: {error}",
                                SocketAddr::new(binding.site.address, binding.port),
                                binding.site.name,
                            ),
                        ),
                    );
                }
            }
        }
        let would_listen = |port| {
            staged
                .keys()
                .chain(bindings.keys())
                .any(|binding| binding.port == port && candidates.contains(&binding.site))
        };
        if strict {
            for port in ports.all() {
                if !would_listen(port)
                    && let Some(error) = failures.remove(&port)
                {
                    return Err(error);
                }
            }
        }
        bindings.retain(|binding, _| {
            candidates.contains(&binding.site) && ports.all().any(|port| port == binding.port)
        });
        for (binding, socket) in staged {
            let socket = Arc::new(socket);
            let id = self.next_socket;
            self.next_socket += 1;
            let reader = tokio::spawn(read_socket(
                socket.clone(),
                id,
                self.incoming.clone(),
                self.traffic.clone(),
            ));
            bindings.insert(binding, BoundSocket { id, socket, reader });
        }
        if !bindings.keys().any(|binding| binding.port == ports.primary)
            && let Some(error) = failures.remove(&ports.primary)
        {
            return Err(error);
        }
        Ok(())
    }
}

async fn wait_for_transport_change(
    poll: &mut tokio::time::Interval,
    policy: &mut watch::Receiver<UnderlayPolicy>,
    requested: &mut watch::Receiver<TransportOptions>,
) -> bool {
    tokio::select! {
        _ = poll.tick() => true,
        _ = policy.changed() => false,
        // The management sender is normally alive until the wire task stops.
        Ok(()) = requested.changed() => false,
    }
}

fn bind_socket(binding: &Binding, port: u16) -> io::Result<UdpSocket> {
    let addr = SocketAddr::new(binding.address, port);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    let index = NonZeroU32::new(binding.index).ok_or(io::ErrorKind::AddrNotAvailable)?;
    let bound = if addr.is_ipv4() {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    };
    match bound {
        Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {
            socket.bind_device(Some(binding.name.as_bytes()))?;
            if getifaddrs::if_nametoindex(&binding.name)? != binding.index {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
        }
        result => result?,
    }
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

async fn read_socket(
    socket: Arc<UdpSocket>,
    id: i64,
    incoming: mpsc::Sender<Datagram>,
    traffic: Arc<Traffic>,
) {
    let mut buffer = vec![0; 65_536];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((length, remote)) => {
                traffic
                    .udp_received
                    .fetch_add(length as u64, Ordering::Relaxed);
                if let Ok(slot) = incoming.try_reserve() {
                    slot.send(Datagram {
                        id,
                        remote,
                        data: buffer[..length].to_vec(),
                    });
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
}

impl WireTransport for LinuxTransport {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let mut incoming = self.incoming.lock().await;
        while let Some(Datagram { id, remote, data }) = incoming.recv().await {
            if !self.underlay.policy().allows_address(remote.ip()) {
                continue;
            }
            let socket = {
                let relay = self.relay.read().unwrap();
                if id < 0 {
                    if !relay.settings.allowed || id != relay.id {
                        continue;
                    }
                    relay::SOCKET_ID
                } else {
                    if relay.forced()
                        || !self
                            .bindings
                            .read()
                            .unwrap()
                            .values()
                            .any(|binding| binding.id == id)
                    {
                        continue;
                    }
                    relay.record_direct(remote, data.len());
                    id
                }
            };
            let dest = buffer
                .get_mut(..data.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            dest.copy_from_slice(&data);
            return Ok(IncomingPacket {
                socket,
                remote,
                length: data.len(),
            });
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        if !self.underlay.policy().allows_address(packet.remote.ip()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (relayed, sockets) = {
            let relay = self.relay.read().unwrap();
            let relayed = relay.enqueue(&packet);
            if relay.forced() {
                return Ok(());
            }
            let sockets: Vec<_> = self
                .bindings
                .read()
                .unwrap()
                .iter()
                .filter(|(binding, socket)| {
                    binding.site.address.is_ipv4() == packet.remote.is_ipv4()
                        && (packet.socket == -1 || socket.id == packet.socket)
                })
                .map(|(_, socket)| socket.socket.clone())
                .collect();
            (relayed, sockets)
        };
        let mut result = Err(io::ErrorKind::NotConnected.into());
        for socket in sockets {
            let next = send_packet(&socket, &packet, &self.traffic).await;
            if result.is_err() {
                result = next;
            }
        }
        if relayed { Ok(()) } else { result }
    }

    fn allow_path(&self, peer: Option<NodeId>, _socket: i64, remote: SocketAddr) -> bool {
        self.underlay.policy().allows_peer(peer, remote.ip())
    }

    fn path_hint(&self, peer: NodeId, family: PathFamily) -> Option<SocketAddr> {
        self.underlay.policy().path_hint(peer, family)
    }

    fn socket_info(&self, socket: u64) -> Option<SocketInfo> {
        let socket = i64::try_from(socket).ok()?;
        let bindings = self.bindings.read().unwrap();
        let (binding, _) = bindings.iter().find(|(_, bound)| bound.id == socket)?;
        Some(SocketInfo {
            interface: binding.site.name.clone(),
            local_port: binding.port,
        })
    }
}

async fn send_packet(
    socket: &UdpSocket,
    packet: &OutgoingPacket,
    traffic: &Traffic,
) -> io::Result<()> {
    let options = SockRef::from(socket);
    let old_ttl = if packet.ttl > 0 && packet.remote.is_ipv4() {
        let old_ttl = options.ttl_v4()?;
        options.set_ttl_v4(packet.ttl)?;
        Some(old_ttl)
    } else {
        None
    };
    let result = socket.send_to(&packet.payload, packet.remote).await;
    if let Ok(length) = &result {
        traffic
            .udp_sent
            .fetch_add(*length as u64, Ordering::Relaxed);
    }
    if let Some(ttl) = old_ttl {
        options.set_ttl_v4(ttl)?;
    }
    if result? != packet.payload.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secondary_retry_waits_two_minutes_after_online_or_a_replacement_attempt() {
        let start = Instant::now();
        let wall = SystemTime::UNIX_EPOCH;
        let mut recovery = SecondaryRecovery::new(start, wall);
        let mut elapsed = Duration::ZERO;
        while elapsed < SECONDARY_OFFLINE_TIMEOUT {
            assert!(!recovery.poll(start + elapsed, wall + elapsed, false));
            elapsed += INTERFACE_POLL_INTERVAL;
        }
        assert!(recovery.poll(start + elapsed, wall + elapsed, false));
        recovery.defer(start + elapsed);
        elapsed += INTERFACE_POLL_INTERVAL;
        assert!(!recovery.poll(start + elapsed, wall + elapsed, false));
        elapsed += INTERFACE_POLL_INTERVAL;
        assert!(!recovery.poll(start + elapsed, wall + elapsed, true));
        assert_eq!(
            recovery.next_attempt,
            start + elapsed + SECONDARY_OFFLINE_TIMEOUT
        );
    }

    #[test]
    fn offline_resume_stays_due_until_a_socket_can_be_replaced() {
        let start = Instant::now();
        let wall = SystemTime::UNIX_EPOCH;
        let mut recovery = SecondaryRecovery::new(start, wall);
        let resumed = wall + INTERFACE_POLL_INTERVAL + RESUME_DELAY + Duration::from_secs(1);
        assert!(recovery.poll(start + INTERFACE_POLL_INTERVAL, resumed, false));
        let next_poll = start + INTERFACE_POLL_INTERVAL * 2;
        assert!(recovery.poll(next_poll, resumed + INTERFACE_POLL_INTERVAL, false));
        assert!(!recovery.poll(next_poll, resumed + INTERFACE_POLL_INTERVAL, true));
    }

    #[test]
    fn fixed_disabled_and_relay_only_ports_do_not_rotate() {
        let mut options = TransportOptions::default();
        assert!(!options.automatic_secondary());
        options.ports.secondary = Some(9994);
        assert!(!options.automatic_secondary());
        options.ports.secondary = Some(0);
        assert!(options.automatic_secondary());
        options.relay.forced = true;
        assert!(!options.automatic_secondary());
    }
}
