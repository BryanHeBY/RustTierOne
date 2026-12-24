//! Manage TCP fallback readiness and exchange datagrams with a ZeroTier relay.

use std::future::pending;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rusttier::{OutgoingPacket, is_global_underlay_address};
#[cfg(unix)]
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout};

use super::underlay::UnderlayPolicy;
use super::{Binding, Datagram, INTERFACE_POLL_INTERVAL, RESUME_DELAY, Underlay};
use crate::metrics::Traffic;

// The native core reserves -1 for an unspecified socket and UDP IDs start at 0.
static NEXT_RELAY_SOCKET: AtomicI64 = AtomicI64::new(-2);
const FALLBACK_AFTER: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_DELAY: Duration = Duration::from_secs(2);
const READ_TIMEOUT: Duration = Duration::from_secs(300);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_USER_TIMEOUT_MS: libc::c_uint = 15_000;
const TCP_FALLBACK_STAGGER: Duration = Duration::from_millis(150);
const RECORD_PREFIX: [u8; 3] = [0x17, 0x03, 0x03];
const MIN_DATAGRAM: usize = 16;
const IPV4_ADDRESS_LENGTH: usize = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelaySettings {
    pub address: SocketAddr,
    pub allowed: bool,
    pub forced: bool,
}

impl Default for RelaySettings {
    fn default() -> Self {
        Self {
            address: (Ipv4Addr::new(204, 80, 128, 1), 443).into(),
            allowed: true,
            forced: false,
        }
    }
}

impl RelaySettings {
    pub fn option_value(self) -> String {
        format!("{}/{}", self.address.ip(), self.address.port())
    }
}

pub(super) struct Relay {
    pub settings: RelaySettings,
    outgoing: mpsc::Sender<RelayDatagram>,
    activity: watch::Sender<Activity>,
    active: watch::Receiver<Option<i64>>,
    task: Option<JoinHandle<()>>,
}

#[derive(Clone, Copy)]
struct Activity {
    last_direct: Instant,
    last_resume: Instant,
    wall_poll: SystemTime,
}

impl Activity {
    fn new(now: Instant, wall: SystemTime) -> Self {
        Self {
            last_direct: now,
            last_resume: now,
            wall_poll: wall,
        }
    }

    fn poll(&mut self, now: Instant, wall: SystemTime) -> bool {
        let resumed = self.overrun(wall);
        self.wall_poll = wall;
        if resumed {
            self.last_resume = now;
        }
        resumed
    }

    fn overrun(&self, wall: SystemTime) -> bool {
        // Linux's monotonic clock excludes suspend. Inspect wall time as the
        // original client does when its I/O poll takes much longer than planned.
        wall.duration_since(self.wall_poll)
            .is_ok_and(|delay| delay > INTERFACE_POLL_INTERVAL + RESUME_DELAY)
    }

    fn ready(&self, now: Instant, wall: SystemTime) -> bool {
        now >= self.last_direct + FALLBACK_AFTER
            && now >= self.last_resume + FALLBACK_AFTER
            // The send path can run before the interface task observes resume.
            && !self.overrun(wall)
    }

    fn ready_now(&self) -> bool {
        self.ready(Instant::now(), SystemTime::now())
    }
}

struct RelayInput {
    packets: mpsc::Sender<Datagram>,
    traffic: Arc<Traffic>,
}

struct RelayDatagram {
    remote: SocketAddrV4,
    data: Vec<u8>,
}

impl Relay {
    pub(super) fn start(
        settings: RelaySettings,
        incoming: mpsc::Sender<Datagram>,
        underlay: Underlay,
        traffic: Arc<Traffic>,
        previous: Option<&Self>,
    ) -> Self {
        let (outgoing, queued) = mpsc::channel(64);
        let now = Instant::now();
        let activity = previous.map_or_else(
            || Activity::new(now, SystemTime::now()),
            |relay| {
                let mut activity = *relay.activity.borrow();
                if !relay.settings.allowed || relay.forced() {
                    activity.last_direct = now;
                }
                activity
            },
        );
        let (activity, observed) = watch::channel(activity);
        let (connected, active) = watch::channel(None);
        let task = settings.allowed.then(|| {
            tokio::spawn(run(
                settings,
                RelayInput {
                    packets: incoming,
                    traffic,
                },
                queued,
                observed,
                connected,
                underlay,
            ))
        });
        Self {
            settings,
            outgoing,
            activity,
            active,
            task,
        }
    }

    pub(super) fn active(&self) -> bool {
        self.socket().is_some()
    }

    pub(super) fn socket(&self) -> Option<i64> {
        self.active.has_changed().ok()?;
        *self.active.borrow()
    }

    pub(super) fn poll(&self, now: Instant, wall: SystemTime) -> bool {
        let mut resumed = false;
        self.activity
            .send_modify(|activity| resumed = activity.poll(now, wall));
        resumed
    }

    pub(super) fn forced(&self) -> bool {
        self.settings.forced
    }

    pub(super) fn record_direct(&self, remote: SocketAddr, length: usize) {
        if self.settings.allowed
            && !self.forced()
            && length >= MIN_DATAGRAM
            // enqueue() can carry IPv4 destinations only. Receiving unrelated
            // IPv6 UDP must not suppress fallback on a broken IPv4 path.
            && remote.is_ipv4()
            && is_global_underlay_address(remote)
        {
            self.activity
                .send_modify(|activity| activity.last_direct = Instant::now());
        }
    }

    pub(super) fn enqueue(&self, packet: &OutgoingPacket) -> io::Result<()> {
        self.enqueue_group(std::slice::from_ref(packet))
    }

    pub(super) fn enqueue_group(&self, packets: &[OutgoingPacket]) -> io::Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        if !self.settings.allowed || (!self.forced() && !self.activity.borrow().ready_now()) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let mut validated = Vec::with_capacity(packets.len());
        for packet in packets {
            let SocketAddr::V4(remote) = packet.remote else {
                return Err(io::ErrorKind::Unsupported.into());
            };
            if !(MIN_DATAGRAM..=usize::from(u16::MAX) - IPV4_ADDRESS_LENGTH)
                .contains(&packet.payload.len())
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if !is_global_underlay_address(packet.remote) {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
            validated.push((remote, &packet.payload));
        }
        let slots =
            self.outgoing
                .try_reserve_many(validated.len())
                .map_err(|error| match error {
                    mpsc::error::TrySendError::Full(()) => io::ErrorKind::WouldBlock,
                    mpsc::error::TrySendError::Closed(()) => io::ErrorKind::BrokenPipe,
                })?;
        for (slot, (remote, payload)) in slots.zip(validated) {
            slot.send(RelayDatagram {
                remote,
                data: payload.clone(),
            });
        }
        Ok(())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn run(
    settings: RelaySettings,
    incoming: RelayInput,
    mut outgoing: mpsc::Receiver<RelayDatagram>,
    mut activity: watch::Receiver<Activity>,
    connected: watch::Sender<Option<i64>>,
    underlay: Underlay,
) {
    let mut policy = underlay.subscribe();
    while let Some(first) = outgoing.recv().await {
        if !settings.forced && !activity.borrow().ready_now() {
            continue;
        }
        let connection = tokio::select! {
            biased;
            _ = wait_for_activity(&mut activity, settings.forced, |activity| !activity.ready_now()) => continue,
            result = timeout(CONNECT_TIMEOUT, connect(settings.address, &underlay)) => result,
        };
        if let Ok(Ok((mut stream, binding))) = connection {
            let excludes_relay =
                |policy: &UnderlayPolicy| !policy.allows_relay(settings.address, binding.as_ref());
            let (major, minor, revision) = rusttier::core_version();
            let [high, low] = (revision as u16).to_be_bytes();
            let greeting = [0x17, 0x03, 0x03, 0, 4, major as u8, minor as u8, high, low];
            let greeted = tokio::select! {
                biased;
                _ = policy.wait_for(excludes_relay) => continue,
                _ = underlay.wait_for_tcp_binding_loss(binding.as_ref(), settings.address) => continue,
                result = timeout(WRITE_TIMEOUT, write_counted(&mut stream, &greeting, &incoming.traffic.tcp_sent)) => result,
            };
            if let Ok(Ok(())) = greeted {
                let id = NEXT_RELAY_SOCKET.fetch_sub(1, Ordering::Relaxed);
                connected.send_replace(Some(id));
                let (read, mut write) = stream.split();
                let transmit_activity = activity.clone();
                let send = async {
                    let mut packet = first;
                    loop {
                        if settings.forced || transmit_activity.borrow().ready_now() {
                            timeout(
                                WRITE_TIMEOUT,
                                write_counted(
                                    &mut write,
                                    &encode(&packet),
                                    &incoming.traffic.tcp_sent,
                                ),
                            )
                            .await??;
                        }
                        let Some(next) = outgoing.recv().await else {
                            return Ok::<_, io::Error>(());
                        };
                        packet = next;
                    }
                };
                tokio::select! {
                    biased;
                    _ = policy.wait_for(excludes_relay) => {}
                    _ = underlay.wait_for_tcp_binding_loss(binding.as_ref(), settings.address) => {}
                    _ = wait_for_activity(&mut activity, settings.forced,
                            |activity| activity.last_direct.elapsed() < FALLBACK_AFTER) => {}
                    _ = receive(read, &incoming, id) => {}
                    _ = send => {}
                }
                connected.send_replace(None);
                // Discard stale pre-disconnect packets (and any partial fragment
                // chains) so they are not flushed onto the next TCP connection.
                while outgoing.try_recv().is_ok() {}
            }
        }
        sleep(RETRY_DELAY).await;
    }
}

async fn wait_for_activity(
    activity: &mut watch::Receiver<Activity>,
    forced: bool,
    condition: impl FnMut(&Activity) -> bool,
) {
    if forced {
        pending::<()>().await;
    } else {
        let _ = activity.wait_for(condition).await;
    }
}

pub(super) async fn connect(
    remote: SocketAddr,
    underlay: &Underlay,
) -> io::Result<(TcpStream, Option<Binding>)> {
    if !underlay.policy().allows_address(remote.ip()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if remote.ip().is_loopback() {
        if !underlay.policy().allows_relay(remote, None) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        return Ok((TcpStream::connect(remote).await?, None));
    }
    let candidates: Vec<_> = underlay
        .bindings()?
        .into_iter()
        .filter(|binding| binding.address.is_ipv4() == remote.is_ipv4())
        .collect();
    let has_preferred = candidates
        .iter()
        .any(|binding| underlay.is_preferred_binding(binding));
    let mut attempts = JoinSet::new();
    for binding in candidates {
        let preferred = underlay.is_preferred_binding(&binding);
        attempts.spawn(async move {
            if has_preferred && !preferred {
                sleep(TCP_FALLBACK_STAGGER).await;
            }
            let socket = if remote.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            #[cfg(any(target_os = "linux", target_os = "android"))]
            SockRef::from(&socket).bind_device(Some(binding.name.as_bytes()))?;
            #[cfg(target_os = "macos")]
            super::datagram::bind_egress(
                &SockRef::from(&socket),
                &binding,
                std::num::NonZeroU32::new(binding.index).ok_or(io::ErrorKind::AddrNotAvailable)?,
            )?;
            #[cfg(windows)]
            rusttier_windows::socket::bind_egress_interface(
                &socket,
                binding.address,
                std::num::NonZeroU32::new(binding.index).ok_or(io::ErrorKind::AddrNotAvailable)?,
            )?;
            configure_tcp_liveness(&socket);
            #[cfg(unix)]
            let _ = SockRef::from(&socket).set_tcp_nodelay(true);
            socket.bind((binding.address, 0).into())?;
            let stream = socket.connect(remote).await?;
            Ok((stream, Some(binding)))
        });
    }
    let mut last_error = io::ErrorKind::AddrNotAvailable.into();
    while let Some(attempt) = attempts.join_next().await {
        match attempt? {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn configure_tcp_liveness(socket: &TcpSocket) {
    use std::os::fd::AsRawFd;

    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(20))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    let _ = SockRef::from(socket).set_tcp_keepalive(&keepalive);
    let timeout_ms = TCP_USER_TIMEOUT_MS;
    // SAFETY: `timeout_ms` is an initialized stack value matching the option size
    // and `socket` owns a live TCP descriptor.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&timeout_ms as *const libc::c_uint).cast(),
            std::mem::size_of_val(&timeout_ms) as libc::socklen_t,
        );
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn configure_tcp_liveness(_socket: &TcpSocket) {}

fn encode(packet: &RelayDatagram) -> Vec<u8> {
    let length = (IPV4_ADDRESS_LENGTH + packet.data.len()) as u16;
    let mut record = Vec::with_capacity(5 + usize::from(length));
    record.extend(RECORD_PREFIX);
    record.extend(length.to_be_bytes());
    record.push(4);
    record.extend(packet.remote.ip().octets());
    record.extend(packet.remote.port().to_be_bytes());
    record.extend_from_slice(&packet.data);
    record
}

async fn receive(
    mut reader: impl AsyncRead + Unpin,
    incoming: &RelayInput,
    id: i64,
) -> io::Result<()> {
    let mut record = Vec::new();
    loop {
        timeout(
            READ_TIMEOUT,
            read_record(&mut reader, &mut record, &incoming.traffic.tcp_received),
        )
        .await??;
        let Some((remote, data)) = decode(&record)? else {
            continue;
        };
        if let Some(slot) = incoming.traffic.relay_input.reserve(&incoming.packets)? {
            slot.send(Datagram::owned(id, remote, data.to_vec()));
        }
    }
}

async fn read_record(
    reader: &mut (impl AsyncRead + Unpin),
    record: &mut Vec<u8>,
    received: &AtomicU64,
) -> io::Result<()> {
    let mut header = [0; 5];
    read_counted(reader, &mut header, received).await?;
    if header[..3] != RECORD_PREFIX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    record.resize(usize::from(u16::from_be_bytes([header[3], header[4]])), 0);
    read_counted(reader, record, received).await
}

async fn read_counted(
    reader: &mut (impl AsyncRead + Unpin),
    mut data: &mut [u8],
    received: &AtomicU64,
) -> io::Result<()> {
    while !data.is_empty() {
        let length = reader.read(data).await?;
        if length == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        received.fetch_add(length as u64, Ordering::Relaxed);
        data = &mut data[length..];
    }
    Ok(())
}

async fn write_counted(
    writer: &mut (impl AsyncWrite + Unpin),
    mut data: &[u8],
    sent: &AtomicU64,
) -> io::Result<()> {
    while !data.is_empty() {
        let length = writer.write(data).await?;
        if length == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        sent.fetch_add(length as u64, Ordering::Relaxed);
        data = &data[length..];
    }
    Ok(())
}

fn decode(record: &[u8]) -> io::Result<Option<(SocketAddr, &[u8])>> {
    let (remote, data) = match record {
        [] | [_, _, _, _] | [0, ..] => return Ok(None),
        [4, a, b, c, d, high, low, data @ ..] => (
            SocketAddr::from(([*a, *b, *c, *d], u16::from_be_bytes([*high, *low]))),
            data,
        ),
        [6, rest @ ..] => {
            let (address, rest) = rest
                .split_first_chunk::<16>()
                .ok_or(io::ErrorKind::InvalidData)?;
            let (port, data) = rest
                .split_first_chunk::<2>()
                .ok_or(io::ErrorKind::InvalidData)?;
            (
                SocketAddr::from((Ipv6Addr::from(*address), u16::from_be_bytes(*port))),
                data,
            )
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    Ok((data.len() >= MIN_DATAGRAM).then_some((remote, data)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tap::TapStates;
    use crate::wire::DatagramTransport;
    use rusttier::WireTransport;

    #[tokio::test]
    async fn enqueue_group_is_atomic_when_only_one_slot_remains() {
        let (_incoming, _packets) = mpsc::channel::<Datagram>(1);
        let (outgoing, mut queue) = mpsc::channel(2);
        let (activity, _) = watch::channel(Activity::new(Instant::now(), SystemTime::now()));
        let (_connected, active) = watch::channel(None);
        let relay = Relay {
            settings: RelaySettings {
                forced: true,
                ..RelaySettings::default()
            },
            outgoing,
            activity,
            active,
            task: None,
        };
        let packet = |byte| OutgoingPacket {
            socket: -1,
            remote: "192.0.0.1:9993".parse().unwrap(),
            ttl: 0,
            payload: vec![byte; MIN_DATAGRAM],
        };
        relay.enqueue(&packet(1)).unwrap();
        assert_eq!(
            relay
                .enqueue_group(&[packet(2), packet(3)])
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        // Only the previously accepted standalone packet is queued; no orphan head leaked.
        assert_eq!(queue.try_recv().unwrap().data, vec![1; MIN_DATAGRAM]);
        assert!(queue.try_recv().is_err());
        relay.enqueue_group(&[packet(2), packet(3)]).unwrap();
        assert_eq!(queue.try_recv().unwrap().data, vec![2; MIN_DATAGRAM]);
        assert_eq!(queue.try_recv().unwrap().data, vec![3; MIN_DATAGRAM]);
    }

    #[tokio::test]
    async fn forced_transport_reports_relay_backpressure() {
        let (_incoming, packets) = mpsc::channel(1);
        let (outgoing, mut queue) = mpsc::channel(1);
        let (activity, _) = watch::channel(Activity::new(Instant::now(), SystemTime::now()));
        let (_connected, active) = watch::channel(None);
        let relay = Relay {
            settings: RelaySettings {
                forced: true,
                ..RelaySettings::default()
            },
            outgoing,
            activity,
            active,
            task: None,
        };
        let transport = DatagramTransport {
            incoming: packets.into(),
            bindings: Default::default(),
            relay: Arc::new(std::sync::RwLock::new(relay)),
            underlay: Underlay::new(UnderlayPolicy::default(), TapStates::default()),
            traffic: Arc::default(),
        };
        let datagram = || OutgoingPacket {
            socket: -1,
            remote: "192.0.0.1:9993".parse().unwrap(),
            ttl: 0,
            payload: vec![1; MIN_DATAGRAM],
        };
        transport.send(datagram()).await.unwrap();
        assert_eq!(
            transport.send(datagram()).await.unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(queue.try_recv().unwrap().data, datagram().payload);
        transport.send(datagram()).await.unwrap();
        drop(queue);
        assert_eq!(
            transport.send(datagram()).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn only_public_ipv4_activity_refreshes_the_ipv4_fallback_clock() {
        let now = Instant::now();
        let wall = SystemTime::now();
        let mut initial = Activity::new(now - FALLBACK_AFTER, wall);
        initial.last_resume = now - FALLBACK_AFTER;
        let relay = Relay {
            settings: RelaySettings::default(),
            outgoing: mpsc::channel(1).0,
            activity: watch::channel(initial).0,
            active: watch::channel(None).1,
            task: None,
        };
        let ipv6 = "[2606:4700::1]:9993".parse().unwrap();
        let ipv4 = "192.0.0.1:9993".parse().unwrap();
        assert!(is_global_underlay_address(ipv6));
        relay.record_direct(ipv6, MIN_DATAGRAM);
        relay.record_direct("10.0.0.1:9993".parse().unwrap(), MIN_DATAGRAM);
        relay.record_direct(ipv4, MIN_DATAGRAM - 1);
        assert!(relay.activity.borrow().ready(now, wall));
        relay.record_direct(ipv4, MIN_DATAGRAM);
        assert!(!relay.activity.borrow().ready(now, wall));
    }

    #[test]
    fn resume_restarts_the_udp_grace_even_before_the_interface_poll_runs() {
        let start = Instant::now();
        let wall = SystemTime::UNIX_EPOCH;
        let mut activity = Activity::new(start, wall);
        for step in 1..=12 {
            let elapsed = INTERFACE_POLL_INTERVAL * step;
            assert!(!activity.poll(start + elapsed, wall + elapsed));
            assert_eq!(
                activity.ready(start + elapsed, wall + elapsed),
                elapsed >= FALLBACK_AFTER
            );
        }

        // Only wall time advanced significantly while the system was suspended.
        let now = start + FALLBACK_AFTER + Duration::from_secs(1);
        let wall = wall + FALLBACK_AFTER * 2;
        assert!(!activity.ready(now, wall));
        assert!(activity.poll(now, wall));
        assert_eq!(activity.last_direct, start);
        assert!(!activity.ready(now, wall));
        for step in 1..=12 {
            let elapsed = INTERFACE_POLL_INTERVAL * step;
            assert!(!activity.poll(now + elapsed, wall + elapsed));
            assert_eq!(
                activity.ready(now + elapsed, wall + elapsed),
                elapsed >= FALLBACK_AFTER
            );
        }

        let now = now + FALLBACK_AFTER;
        let wall = wall + FALLBACK_AFTER;
        activity.last_direct = now;
        assert!(!activity.ready(now, wall));
    }

    #[tokio::test]
    async fn reads_relay_records_that_span_multiple_socket_reads() {
        let (mut writer, mut reader) = tokio::io::duplex(4);
        let remote = "192.0.0.1:9993".parse().unwrap();
        let first = RelayDatagram {
            remote,
            data: vec![1; 32],
        };
        let second = RelayDatagram {
            remote,
            data: vec![2; 16],
        };
        let sent = AtomicU64::new(0);
        let received = AtomicU64::new(0);
        let send = async {
            write_counted(&mut writer, &encode(&first), &sent)
                .await
                .unwrap();
            write_counted(&mut writer, &encode(&second), &sent)
                .await
                .unwrap();
        };
        let receive = async {
            let mut record = Vec::new();
            for packet in [&first, &second] {
                read_record(&mut reader, &mut record, &received)
                    .await
                    .unwrap();
                assert_eq!(
                    decode(&record).unwrap(),
                    Some((remote.into(), packet.data.as_slice()))
                );
            }
        };
        tokio::join!(send, receive);
        let expected = (encode(&first).len() + encode(&second).len()) as u64;
        assert_eq!(sent.load(Ordering::Relaxed), expected);
        assert_eq!(received.load(Ordering::Relaxed), expected);
    }

    #[tokio::test]
    async fn configure_tcp_liveness_applies_without_error() {
        let socket = TcpSocket::new_v4().unwrap();
        configure_tcp_liveness(&socket);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn tcp_binding_wait_wakes_immediately_when_binding_is_missing_or_superseded() {
        let underlay = Underlay::new(UnderlayPolicy::default(), TapStates::default());
        let vanished = Binding {
            index: 99999,
            name: "missing0".into(),
            address: "198.51.100.99".parse().unwrap(),
        };
        timeout(
            Duration::from_secs(1),
            underlay
                .wait_for_tcp_binding_loss(Some(&vanished), "203.0.113.10:443".parse().unwrap()),
        )
        .await
        .unwrap();
    }
}
