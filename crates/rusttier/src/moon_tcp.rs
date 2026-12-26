//! Carry native ZeroTier datagrams over authenticated Moon TCP paths.
//!
//! The stream preface selects a framing version. The ZeroTier engine still
//! authenticates the peer and encrypts each native datagram.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot, watch};

use crate::{
    IncomingPacket, NodeId, OutgoingPacket, PathFamily, ResolvedMoonEndpoint, SocketInfo,
    WirePacket, WireTransport,
};

#[cfg(feature = "speed-diagnostics")]
mod diagnostics;
#[cfg(feature = "speed-diagnostics")]
pub use diagnostics::MoonTcpQueueStats;
#[cfg(feature = "speed-diagnostics")]
type Observations = Arc<std::sync::Mutex<diagnostics::Observations>>;

pub(crate) const FIRST_STREAM_SOCKET: i64 = 1 << 62;
const PREFACE: [u8; 4] = *b"RTM\x01";
const MAX_STREAMS: usize = 256;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(120);
const MIN_DATAGRAM: usize = 16;
const INCOMING_CAPACITY: usize = 256;
const STREAM_OUTGOING_CAPACITY: usize = 64;
const STREAM_CONTROL_RESERVE: usize = 4;
const STREAM_BULK_THRESHOLD: usize = 512;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_USER_TIMEOUT_MS: libc::c_uint = 15_000;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_NOTSENT_LOWAT_BYTES: libc::c_int = 65_536;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_NOTSENT_LOWAT_OPT: libc::c_int = 25;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TCP_CONGESTION_OPT: libc::c_int = 13;

struct Datagram {
    socket: i64,
    remote: SocketAddr,
    data: Vec<u8>,
}

struct OutgoingFrame {
    payload: Vec<u8>,
    #[cfg(feature = "hosted-service-ports")]
    authority: Option<Arc<crate::ServiceReplyAuthority>>,
}

impl OutgoingFrame {
    fn ordinary(payload: Vec<u8>) -> Self {
        Self {
            payload,
            #[cfg(feature = "hosted-service-ports")]
            authority: None,
        }
    }
}

struct Connection {
    expected: Option<u64>,
    listener: Option<SocketAddr>,
    remote: SocketAddr,
    outgoing: mpsc::Sender<OutgoingFrame>,
    #[cfg(feature = "speed-diagnostics")]
    observations: Observations,
    // Dropping the sender interrupts reads and writes before draining queued frames.
    _stop: oneshot::Sender<()>,
}

struct Shared {
    ids: AtomicI64,
    capacity: Arc<Semaphore>,
    incoming: mpsc::Sender<Datagram>,
    closed: broadcast::Sender<i64>,
    connections: RwLock<HashMap<i64, Connection>>,
    // Dropping the sole receiver retires this listener and all outstanding
    // handshakes, even when its address is rebound before they finish.
    listeners: std::sync::Mutex<HashMap<SocketAddr, watch::Receiver<()>>>,
}

struct ListenerRegistration<'a> {
    shared: &'a Shared,
    local: SocketAddr,
    lifetime: watch::Sender<()>,
}

impl Shared {
    fn register_listener(&self, local: SocketAddr) -> io::Result<ListenerRegistration<'_>> {
        let mut listeners = self.listeners.lock().unwrap();
        if self.capacity.is_closed() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if listeners.contains_key(&local) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        let (lifetime, retired) = watch::channel(());
        listeners.insert(local, retired);
        Ok(ListenerRegistration {
            shared: self,
            local,
            lifetime,
        })
    }

    fn register_connection(
        &self,
        socket: i64,
        connection: Connection,
        listener: Option<&watch::Sender<()>>,
    ) -> io::Result<()> {
        // Serialize the last generation check with close_listener's sweep.
        let mut connections = self.connections.write().unwrap();
        if self.capacity.is_closed() || listener.is_some_and(watch::Sender::is_closed) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        connections.insert(socket, connection);
        Ok(())
    }
}

impl Drop for ListenerRegistration<'_> {
    fn drop(&mut self) {
        let mut listeners = self.shared.listeners.lock().unwrap();
        // A canceled task may run its destructor after a replacement started.
        if !self.lifetime.is_closed() {
            listeners.remove(&self.local);
        }
    }
}

/// A wire transport that handles direct Moon TCP paths alongside a host's UDP transport.
pub struct MoonTcpTransport<T> {
    underlay: T,
    incoming: Mutex<mpsc::Receiver<Datagram>>,
    shared: Arc<Shared>,
}

/// Manage TCP streams attached to a [`MoonTcpTransport`].
#[derive(Clone)]
pub struct MoonTcpStreams(Arc<Shared>);

impl<T> MoonTcpTransport<T> {
    /// Wrap the existing underlay without changing how its normal packets are sent.
    pub fn new(underlay: T) -> (Self, MoonTcpStreams) {
        let (sender, receiver) = mpsc::channel(INCOMING_CAPACITY);
        let (closed, _) = broadcast::channel(MAX_STREAMS);
        let shared = Arc::new(Shared {
            ids: AtomicI64::new(FIRST_STREAM_SOCKET),
            capacity: Arc::new(Semaphore::new(MAX_STREAMS)),
            incoming: sender,
            closed,
            connections: RwLock::new(HashMap::new()),
            listeners: std::sync::Mutex::new(HashMap::new()),
        });
        let manager = MoonTcpStreams(shared.clone());
        (
            Self {
                underlay,
                incoming: Mutex::new(receiver),
                shared,
            },
            manager,
        )
    }
}

impl<T: WireTransport> WireTransport for MoonTcpTransport<T> {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        loop {
            let frame = tokio::select! {
                packet = self.underlay.receive(buffer) => return packet,
                frame = async { self.incoming.lock().await.recv().await } => frame,
            };
            let Some(frame) = frame else {
                return Err(io::ErrorKind::BrokenPipe.into());
            };
            if !self.allow_path(None, frame.socket, frame.remote) {
                continue;
            }
            let length = frame.data.len();
            buffer
                .get_mut(..length)
                .ok_or(io::ErrorKind::InvalidData)?
                .copy_from_slice(&frame.data);
            return Ok(IncomingPacket {
                socket: frame.socket,
                remote: frame.remote,
                length,
            });
        }
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        if packet.socket < FIRST_STREAM_SOCKET {
            return self.underlay.send(packet).await;
        }
        if !self.allow_path(None, packet.socket, packet.remote) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let connections = self.shared.connections.read().unwrap();
        let session = connections
            .get(&packet.socket)
            .ok_or(io::ErrorKind::NotConnected)?;
        session
            .outgoing
            .try_send(OutgoingFrame::ordinary(packet.payload))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => {
                    #[cfg(feature = "speed-diagnostics")]
                    {
                        session.observations.lock().unwrap().totals.ordinary_full += 1;
                    }
                    io::ErrorKind::WouldBlock.into()
                }
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::NotConnected.into(),
            })
    }

    async fn send_direct(&self, packet: OutgoingPacket) -> io::Result<()> {
        if packet.socket < FIRST_STREAM_SOCKET {
            self.underlay.send_direct(packet).await
        } else {
            self.send(packet).await
        }
    }

    #[cfg(feature = "hosted-service-ports")]
    async fn send_service(
        &self,
        packet: OutgoingPacket,
        authority: Arc<crate::ServiceReplyAuthority>,
    ) -> io::Result<()> {
        if packet.socket < FIRST_STREAM_SOCKET {
            return self.underlay.send_service(packet, authority).await;
        }
        if !self.allow_path(None, packet.socket, packet.remote) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let connections = self.shared.connections.read().unwrap();
        let session = connections
            .get(&packet.socket)
            .ok_or(io::ErrorKind::NotConnected)?;
        authority
            .with_current(|| {
                session
                    .outgoing
                    .try_send(OutgoingFrame {
                        payload: packet.payload,
                        authority: Some(authority.clone()),
                    })
                    .map_err(|error| match error {
                        mpsc::error::TrySendError::Full(_) => {
                            #[cfg(feature = "speed-diagnostics")]
                            {
                                session.observations.lock().unwrap().totals.ordinary_full += 1;
                            }
                            io::Error::from(io::ErrorKind::WouldBlock)
                        }
                        mpsc::error::TrySendError::Closed(_) => {
                            io::Error::from(io::ErrorKind::NotConnected)
                        }
                    })
            })
            .and_then(|result| result)
    }

    async fn send_group(&self, packets: Vec<OutgoingPacket>) -> io::Result<()> {
        let Some(first) = packets.first() else {
            return Ok(());
        };
        if first.socket < FIRST_STREAM_SOCKET {
            return self.underlay.send_group(packets).await;
        }
        let socket = first.socket;
        let remote = first.remote;
        if packets
            .iter()
            .any(|packet| !self.allow_path(None, packet.socket, packet.remote))
        {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let connections = self.shared.connections.read().unwrap();
        let session = connections
            .get(&socket)
            .filter(|session| session.remote == remote)
            .ok_or(io::ErrorKind::NotConnected)?;
        let slots =
            session
                .outgoing
                .try_reserve_many(packets.len())
                .map_err(|error| match error {
                    mpsc::error::TrySendError::Full(()) => {
                        #[cfg(feature = "speed-diagnostics")]
                        {
                            session.observations.lock().unwrap().totals.ordinary_full += 1;
                        }
                        io::Error::from(io::ErrorKind::WouldBlock)
                    }
                    mpsc::error::TrySendError::Closed(()) => {
                        io::Error::from(io::ErrorKind::NotConnected)
                    }
                })?;
        for (slot, packet) in slots.zip(packets) {
            slot.send(OutgoingFrame::ordinary(packet.payload));
        }
        Ok(())
    }

    fn try_enqueue_direct(&self, packet: WirePacket<'_>) -> Option<io::Result<()>> {
        if packet.socket < FIRST_STREAM_SOCKET {
            return self.underlay.try_enqueue_direct(packet);
        }
        // Speed-test sends must reserve in this stream's real queue, instead of
        // reporting success in the runtime queue and later dropping on WouldBlock.
        // This path never awaits on (or reroutes around) a congested stream.
        Some((|| {
            if !self.underlay.allow_path(None, -1, packet.remote) {
                return Err(io::ErrorKind::NotConnected.into());
            }
            let connections = self.shared.connections.read().unwrap();
            let session = connections
                .get(&packet.socket)
                .filter(|session| session.remote == packet.remote)
                .ok_or(io::ErrorKind::NotConnected)?;
            if packet.payload.len() >= STREAM_BULK_THRESHOLD
                && session.outgoing.capacity() <= STREAM_CONTROL_RESERVE
            {
                #[cfg(feature = "speed-diagnostics")]
                session
                    .observations
                    .lock()
                    .unwrap()
                    .direct_full(std::time::Instant::now());
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let slot = session
                .outgoing
                .try_reserve()
                .map_err(|error| match error {
                    mpsc::error::TrySendError::Full(()) => {
                        #[cfg(feature = "speed-diagnostics")]
                        session
                            .observations
                            .lock()
                            .unwrap()
                            .direct_full(std::time::Instant::now());
                        io::ErrorKind::WouldBlock
                    }
                    mpsc::error::TrySendError::Closed(()) => io::ErrorKind::NotConnected,
                })?;
            #[cfg(feature = "speed-diagnostics")]
            session
                .observations
                .lock()
                .unwrap()
                .admitted(std::time::Instant::now());
            slot.send(OutgoingFrame::ordinary(packet.payload.to_vec()));
            Ok(())
        })())
    }

    fn allow_path(&self, peer: Option<NodeId>, socket: i64, remote: SocketAddr) -> bool {
        if socket < FIRST_STREAM_SOCKET {
            return self.underlay.allow_path(peer, socket, remote);
        }
        self.shared
            .connections
            .read()
            .unwrap()
            .get(&socket)
            .is_some_and(|connection| {
                connection.remote == remote
                    && (peer.is_none()
                        || connection.expected.is_none()
                        || peer.map(NodeId::as_u64) == connection.expected)
            })
            && self.underlay.allow_path(peer, -1, remote)
    }

    fn accepts_received(&self, packet: &IncomingPacket) -> bool {
        if packet.socket < FIRST_STREAM_SOCKET {
            self.underlay.accepts_received(packet)
        } else {
            self.allow_path(None, packet.socket, packet.remote)
        }
    }

    fn path_hint(&self, peer: NodeId, family: PathFamily) -> Option<SocketAddr> {
        self.underlay.path_hint(peer, family)
    }

    fn socket_info(&self, socket: u64) -> Option<SocketInfo> {
        self.underlay.socket_info(socket)
    }
}

impl<T> Drop for MoonTcpTransport<T> {
    fn drop(&mut self) {
        self.shared.capacity.close();
        self.shared.listeners.lock().unwrap().clear();
        self.shared.connections.write().unwrap().clear();
    }
}

impl MoonTcpStreams {
    /// Attach an outbound connection supplied by the host and pin it to the expected Moon root.
    pub async fn connect(
        &self,
        stream: TcpStream,
        world: u64,
        root: u64,
    ) -> io::Result<ResolvedMoonEndpoint> {
        let remote = stream.peer_addr()?;
        let permit = self
            .0
            .capacity
            .clone()
            .try_acquire_owned()
            .map_err(io::Error::other)?;
        let socket = attach(self.0.clone(), stream, remote, Some(root), None, permit).await?;
        Ok(ResolvedMoonEndpoint::stream(world, root, remote, socket)
            .expect("Moon stream allocator supplies a stream socket ID"))
    }

    /// Accept connections from a pre-bound listener for as long as this future is polled.
    pub async fn listen(&self, listener: TcpListener) -> io::Result<()> {
        let local = listener.local_addr()?;
        let registration = self.0.register_listener(local)?;
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = registration.lifetime.closed() => return Ok(()),
                accepted = listener.accept() => {
                    let (stream, remote) = accepted?;
                    if let Ok(permit) = self.0.capacity.clone().try_acquire_owned() {
                        let shared = self.0.clone();
                        let lifetime = registration.lifetime.clone();
                        sessions.spawn(async move {
                            let _ = attach(shared, stream, remote, None, Some((local, lifetime)), permit).await;
                        });
                    }
                }
                _ = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
    }

    /// Check whether the given socket is still attached to the transport.
    pub fn is_connected(&self, socket: i64) -> bool {
        self.0.connections.read().unwrap().contains_key(&socket)
    }

    /// Read local pressure and write timings before detaching this stream.
    /// Counters belong to the socket lifetime and are not carried across reconnects.
    #[cfg(feature = "speed-diagnostics")]
    pub fn queue_stats(&self, socket: i64) -> Option<MoonTcpQueueStats> {
        let connections = self.0.connections.read().unwrap();
        Some(
            connections
                .get(&socket)?
                .observations
                .lock()
                .unwrap()
                .totals,
        )
    }

    /// Subscribe to streams detached by socket I/O, for retiring their native paths.
    pub fn closed_streams(&self) -> broadcast::Receiver<i64> {
        self.0.closed.subscribe()
    }

    /// Stop routing packets over a stream and close it.
    pub fn close(&self, socket: i64) {
        self.0.connections.write().unwrap().remove(&socket);
    }

    /// Stop accepting connections, retire pending handshakes and close inbound
    /// sessions for this listener. Returns the attached sockets to retire.
    pub fn close_listener(&self, local: SocketAddr) -> Vec<i64> {
        let mut connections = self.0.connections.write().unwrap();
        self.0.listeners.lock().unwrap().remove(&local);
        let mut retired = Vec::new();
        connections.retain(|socket, connection| {
            if connection.listener == Some(local) {
                retired.push(*socket);
                false
            } else {
                true
            }
        });
        retired
    }
}

async fn attach(
    shared: Arc<Shared>,
    mut stream: TcpStream,
    remote: SocketAddr,
    expected: Option<u64>,
    listener: Option<(SocketAddr, watch::Sender<()>)>,
    permit: OwnedSemaphorePermit,
) -> io::Result<i64> {
    stream.set_nodelay(true)?;
    let lowat_enabled = configure_stream_socket(&stream);
    tokio::time::timeout(PROBE_TIMEOUT, async {
        stream.write_all(&PREFACE).await?;
        let mut preface = [0; 4];
        stream.read_exact(&mut preface).await?;
        if preface != PREFACE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok::<(), io::Error>(())
    })
    .await??;
    let socket = shared.ids.fetch_add(1, Ordering::Relaxed);
    let (outgoing, packets) = mpsc::channel(STREAM_OUTGOING_CAPACITY);
    #[cfg(feature = "speed-diagnostics")]
    let observations = Observations::default();
    let (stop, stopped) = oneshot::channel();
    shared.register_connection(
        socket,
        Connection {
            remote,
            expected,
            listener: listener.as_ref().map(|(local, _)| *local),
            outgoing,
            #[cfg(feature = "speed-diagnostics")]
            observations: observations.clone(),
            _stop: stop,
        },
        listener.as_ref().map(|(_, lifetime)| lifetime),
    )?;
    let (reader, writer) = stream.into_split();
    tokio::spawn(async move {
        let _permit = permit;
        let writes = write_frames(
            writer,
            packets,
            lowat_enabled,
            #[cfg(feature = "speed-diagnostics")]
            observations,
        );
        tokio::select! {
            biased;
            _ = stopped => {},
            _ = read_frames(reader, &shared.incoming, socket, remote) => {},
            _ = writes => {},
        }
        if shared
            .connections
            .write()
            .unwrap()
            .remove(&socket)
            .is_some()
        {
            let _ = shared.closed.send(socket);
        }
    });
    Ok(socket)
}

async fn read_frames(
    mut reader: OwnedReadHalf,
    incoming: &mpsc::Sender<Datagram>,
    socket: i64,
    remote: SocketAddr,
) -> io::Result<()> {
    loop {
        let data = tokio::time::timeout(READ_TIMEOUT, async {
            let length = usize::from(reader.read_u16().await?);
            if length < MIN_DATAGRAM {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut data = vec![0; length];
            reader.read_exact(&mut data).await?;
            Ok::<_, io::Error>(data)
        })
        .await??;
        incoming
            .send(Datagram {
                socket,
                remote,
                data,
            })
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn configure_stream_socket(stream: &TcpStream) -> bool {
    use std::os::fd::AsRawFd;

    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(20))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
    let fd = stream.as_raw_fd();
    let timeout_ms = TCP_USER_TIMEOUT_MS;
    // SAFETY: `fd` is owned by `stream` and `timeout_ms` matches `c_uint` storage.
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&timeout_ms as *const libc::c_uint).cast(),
            std::mem::size_of_val(&timeout_ms) as libc::socklen_t,
        );
    }
    const BBR: &[u8] = b"bbr\0";
    // SAFETY: `fd` is owned by `stream` and `BBR` is a NUL-terminated congestion control name.
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_CONGESTION_OPT,
            BBR.as_ptr().cast(),
            BBR.len() as libc::socklen_t,
        );
    }
    let lowat = TCP_NOTSENT_LOWAT_BYTES;
    // SAFETY: `fd` is owned by `stream` and `lowat` matches `c_int` storage.
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_NOTSENT_LOWAT_OPT,
            (&lowat as *const libc::c_int).cast(),
            std::mem::size_of_val(&lowat) as libc::socklen_t,
        ) == 0
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn configure_stream_socket(_stream: &TcpStream) -> bool {
    false
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn poll_notsent_writable(fd: std::os::fd::RawFd) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    loop {
        // SAFETY: `pfd` points to one initialized `pollfd`, and timeout 0 never blocks.
        let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if rc == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        return Ok(());
    }
}

#[cfg(feature = "hosted-service-ports")]
async fn write_authorized_bytes<W, Wait, WaitFut>(
    frame: &[u8],
    is_current: impl Fn() -> bool,
    mut try_write_authorized: W,
    mut wait_writable: Wait,
) -> io::Result<bool>
where
    W: FnMut(&[u8]) -> io::Result<io::Result<usize>>,
    Wait: FnMut() -> WaitFut,
    WaitFut: std::future::Future<Output = io::Result<()>>,
{
    if !is_current() {
        return Ok(false);
    }
    let mut written = 0usize;
    while written < frame.len() {
        wait_writable().await?;
        match try_write_authorized(&frame[written..]) {
            Err(_) => {
                // Dropping before any byte hits the TCP stream keeps framing intact;
                // once a prefix is on the wire, close the stream instead of leaking tail bytes.
                return if written == 0 {
                    Ok(false)
                } else {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                };
            }
            Ok(Ok(0)) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Ok(Err(error)) => return Err(error),
            Ok(Ok(n)) => written += n,
        }
    }
    Ok(true)
}

async fn write_frames(
    mut writer: OwnedWriteHalf,
    mut packets: mpsc::Receiver<OutgoingFrame>,
    lowat_enabled: bool,
    #[cfg(feature = "speed-diagnostics")] observations: Observations,
) -> io::Result<()> {
    let mut frame = Vec::new();
    while let Some(item) = packets.recv().await {
        #[cfg(feature = "hosted-service-ports")]
        if let Some(authority) = item.authority.as_deref()
            && !authority.current()
        {
            continue;
        }
        let data = item.payload;
        #[cfg(feature = "speed-diagnostics")]
        let started = {
            let mut stats = observations.lock().unwrap();
            let now = std::time::Instant::now();
            stats.dequeued(now);
            now
        };
        let size = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        frame.clear();
        frame.reserve(2 + data.len());
        frame.extend_from_slice(&size.to_be_bytes());
        frame.extend_from_slice(&data);
        let sent = tokio::time::timeout(WRITE_TIMEOUT, async {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if lowat_enabled {
                use std::os::fd::AsRawFd;
                let fd = writer.as_ref().as_raw_fd();
                writer
                    .as_ref()
                    .async_io(tokio::io::Interest::WRITABLE, || poll_notsent_writable(fd))
                    .await?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let _ = lowat_enabled;
            #[cfg(feature = "hosted-service-ports")]
            if let Some(authority) = item.authority.as_deref() {
                return write_authorized_bytes(
                    &frame,
                    || authority.current(),
                    |slice| authority.with_current(|| writer.try_write(slice)),
                    || writer.writable(),
                )
                .await;
            }
            writer.write_all(&frame).await.map(|()| true)
        })
        .await??;
        #[cfg(feature = "speed-diagnostics")]
        if sent {
            observations
                .lock()
                .unwrap()
                .written(size, started.elapsed());
        }
        #[cfg(not(feature = "speed-diagnostics"))]
        let _ = sent;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DirectoryStateStore, MoonRoot, NodeOptions, NodeRuntime, RuntimeEvent, WorldSigningKey,
        WorldType, sign_world,
    };

    struct NoUdp;

    impl WireTransport for NoUdp {
        async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
            std::future::pending().await
        }

        async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
            Err(io::ErrorKind::NotConnected.into())
        }
    }

    #[test]
    fn listener_retirement_fences_handshakes_even_after_rebinding_the_address() {
        let (wire, streams) = MoonTcpTransport::new(NoUdp);
        let local = "192.0.2.3:9993".parse().unwrap();
        let connection = || Connection {
            remote: "192.0.2.4:23456".parse().unwrap(),
            expected: None,
            listener: Some(local),
            outgoing: mpsc::channel(1).0,
            #[cfg(feature = "speed-diagnostics")]
            observations: Observations::default(),
            _stop: oneshot::channel().0,
        };

        let old = streams.0.register_listener(local).unwrap();
        let pending = old.lifetime.clone();
        streams
            .0
            .register_connection(1, connection(), Some(&pending))
            .unwrap();
        assert_eq!(streams.close_listener(local), vec![1]);
        let replacement = streams.0.register_listener(local).unwrap();
        drop(old);
        // An already accepted socket can complete the preface after retirement.
        assert_eq!(
            streams
                .0
                .register_connection(2, connection(), Some(&pending))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        streams
            .0
            .register_connection(3, connection(), Some(&replacement.lifetime))
            .unwrap();
        assert_eq!(streams.close_listener(local), vec![3]);
        drop(wire);
        assert!(
            streams
                .0
                .register_connection(4, connection(), None)
                .is_err()
        );
    }

    #[test]
    fn direct_tcp_queue_admission_is_per_stream_and_does_not_drop_after_acceptance() {
        let (wire, streams) = MoonTcpTransport::new(NoUdp);
        let address = "192.0.2.30:8443".parse().unwrap();
        let attach_queue = |socket, remote| {
            let (outgoing, packets) = mpsc::channel(2);
            let (_stop, _) = oneshot::channel();
            streams.0.connections.write().unwrap().insert(
                socket,
                Connection {
                    expected: None,
                    listener: None,
                    remote,
                    outgoing,
                    #[cfg(feature = "speed-diagnostics")]
                    observations: Observations::default(),
                    _stop,
                },
            );
            packets
        };
        let socket = FIRST_STREAM_SOCKET;
        let mut backlogged = attach_queue(socket, address);
        let mut other = attach_queue(socket + 1, address);
        let queue = |socket, remote, value| {
            wire.try_enqueue_direct(WirePacket {
                socket,
                remote,
                ttl: 0,
                payload: &[value; MIN_DATAGRAM],
            })
        };

        assert!(queue(0, address, 0).is_none());
        queue(socket, address, 1).unwrap().unwrap();
        queue(socket, address, 2).unwrap().unwrap();
        assert_eq!(
            queue(socket, address, 3).unwrap().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            queue(socket, "192.0.2.30:8444".parse().unwrap(), 4)
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
        queue(socket + 1, address, 5).unwrap().unwrap();
        assert_eq!(other.try_recv().unwrap().payload, vec![5; MIN_DATAGRAM]);
        assert_eq!(
            backlogged.try_recv().unwrap().payload,
            vec![1; MIN_DATAGRAM]
        );
        queue(socket, address, 3).unwrap().unwrap();
        assert_eq!(
            backlogged.try_recv().unwrap().payload,
            vec![2; MIN_DATAGRAM]
        );
        assert_eq!(
            backlogged.try_recv().unwrap().payload,
            vec![3; MIN_DATAGRAM]
        );
        #[cfg(feature = "speed-diagnostics")]
        {
            assert_eq!(streams.queue_stats(socket).unwrap().direct_full, 1);
            assert_eq!(streams.queue_stats(socket + 1).unwrap().direct_full, 0);
        }
        streams.close(socket);
        #[cfg(feature = "speed-diagnostics")]
        assert!(streams.queue_stats(socket).is_none());
        assert_eq!(
            queue(socket, address, 6).unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }

    #[tokio::test]
    async fn send_group_admits_fragments_atomically_on_moon_tcp() {
        let (wire, streams) = MoonTcpTransport::new(NoUdp);
        let address = "192.0.2.30:8443".parse().unwrap();
        let (outgoing, mut packets) = mpsc::channel(2);
        let (_stop, _) = oneshot::channel();
        let socket = FIRST_STREAM_SOCKET;
        streams.0.connections.write().unwrap().insert(
            socket,
            Connection {
                expected: None,
                listener: None,
                remote: address,
                outgoing,
                #[cfg(feature = "speed-diagnostics")]
                observations: Observations::default(),
                _stop,
            },
        );
        let pkt = |value| OutgoingPacket {
            socket,
            remote: address,
            ttl: 0,
            payload: vec![value; MIN_DATAGRAM],
        };
        wire.send(pkt(1)).await.unwrap();
        assert_eq!(
            wire.send_group(vec![pkt(2), pkt(3)])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(packets.try_recv().unwrap().payload, vec![1; MIN_DATAGRAM]);
        assert!(packets.try_recv().is_err());
        wire.send_group(vec![pkt(2), pkt(3)]).await.unwrap();
        assert_eq!(packets.try_recv().unwrap().payload, vec![2; MIN_DATAGRAM]);
        assert_eq!(packets.try_recv().unwrap().payload, vec![3; MIN_DATAGRAM]);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn write_frames_respects_notsent_lowat_and_resumes_cleanly() {
        assert!(WRITE_TIMEOUT > PROBE_TIMEOUT);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        client.set_nodelay(true).unwrap();
        let lowat_enabled = configure_stream_socket(&client);
        let (tx, rx) = mpsc::channel(STREAM_OUTGOING_CAPACITY);
        let (_read, writer) = client.into_split();
        let task = tokio::spawn(write_frames(
            writer,
            rx,
            lowat_enabled,
            #[cfg(feature = "speed-diagnostics")]
            Observations::default(),
        ));
        let frame_count = 64usize;
        let payload = vec![0x5a; 8192];
        for _ in 0..frame_count {
            tx.send(OutgoingFrame::ordinary(payload.clone()))
                .await
                .unwrap();
        }
        drop(tx);
        // Pause briefly so the kernel send queue saturates while peer isn't reading,
        // then resume reading and confirm every coalesced frame arrives intact.
        tokio::time::sleep(Duration::from_millis(100)).await;
        for _ in 0..frame_count {
            let len = tokio::time::timeout(Duration::from_secs(5), server.read_u16())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(usize::from(len), payload.len());
            let mut got = vec![0; payload.len()];
            tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, payload);
        }
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn closing_a_moon_stream_discards_frames_still_in_the_send_queue() {
        let (_wire, streams) = MoonTcpTransport::new(NoUdp);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut remote, _) = listener.accept().await.unwrap();
        let address = local.peer_addr().unwrap();
        let permit = streams.0.capacity.clone().try_acquire_owned().unwrap();
        let (connection, ()) = tokio::join!(
            attach(streams.0.clone(), local, address, None, None, permit),
            async {
                let mut preface = [0; 4];
                remote.read_exact(&mut preface).await.unwrap();
                assert_eq!(preface, PREFACE);
                remote.write_all(&PREFACE).await.unwrap();
            }
        );
        let socket = connection.unwrap();
        streams.0.connections.read().unwrap()[&socket]
            .outgoing
            .try_send(OutgoingFrame::ordinary(vec![7; MIN_DATAGRAM]))
            .unwrap();
        streams.close(socket);
        let received = tokio::time::timeout(Duration::from_secs(1), remote.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(received.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn authenticates_and_exchanges_moon_traffic_without_udp() {
        let roots = tempfile::tempdir().unwrap();
        let clients = tempfile::tempdir().unwrap();
        let (root_wire, root_streams) = MoonTcpTransport::new(NoUdp);
        let (client_wire, client_streams) = MoonTcpTransport::new(NoUdp);
        let root = NodeRuntime::start(
            DirectoryStateStore::open(roots.path()).unwrap(),
            root_wire,
            NodeOptions::default(),
        )
        .await
        .unwrap();
        let client = NodeRuntime::start(
            DirectoryStateStore::open(clients.path()).unwrap(),
            client_wire,
            NodeOptions::default(),
        )
        .await
        .unwrap();
        let (root_node, client_node) = (root.handle(), client.handle());
        let id = root_node.id().as_u64();
        let world = id ^ (1 << 45);
        let signer = WorldSigningKey::generate().unwrap();
        let definition = sign_world(
            WorldType::Moon,
            world,
            1,
            &signer,
            signer.public_key(),
            &[MoonRoot {
                public_identity: root_node.status().await.unwrap().public_identity,
                stable_endpoints: vec!["192.0.2.1:9993".parse().unwrap()],
            }],
        )
        .unwrap();
        for node in [&root_node, &client_node] {
            node.install_moon(world, definition.clone()).await.unwrap();
            node.orbit(world, None).await.unwrap();
        }

        // Use real loopback streams with synthetic underlay endpoints so the
        // native core's prohibition on loopback candidates remains in force.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialed = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let root_address = "192.0.2.30:8443".parse().unwrap();
        let client_address = "192.0.2.31:39001".parse().unwrap();
        let (outbound, inbound) = tokio::join!(
            attach(
                client_streams.0.clone(),
                dialed,
                root_address,
                Some(id),
                None,
                client_streams
                    .0
                    .capacity
                    .clone()
                    .try_acquire_owned()
                    .unwrap()
            ),
            attach(
                root_streams.0.clone(),
                accepted,
                client_address,
                None,
                None,
                root_streams.0.capacity.clone().try_acquire_owned().unwrap()
            ),
        );
        let endpoint =
            ResolvedMoonEndpoint::stream(world, id, root_address, outbound.unwrap()).unwrap();
        assert!(inbound.is_ok());
        client_node
            .replace_moon_endpoints(vec![endpoint])
            .await
            .unwrap();
        client_node.probe_moon_endpoint(endpoint).await.unwrap();

        let mut events = root_node.events();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if client_node.peer(id).await.unwrap().is_some_and(|peer| {
                    peer.paths
                        .iter()
                        .any(|path| path.local_socket == endpoint.socket as u64 && !path.expired)
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            client_node
                .send_user_message(id, 0x79_4513, b"moon-over-tcp".to_vec())
                .await
                .unwrap();
            loop {
                if let RuntimeEvent::UserMessage {
                    origin, payload, ..
                } = events.recv().await.unwrap()
                {
                    assert_eq!(origin, client_node.id());
                    assert_eq!(payload, b"moon-over-tcp");
                    break;
                }
            }
        })
        .await
        .unwrap();
        #[cfg(feature = "peer-display-names")]
        {
            let config =
                crate::PeerDisplayNameConfig::new(Some("Home Moon".into()), Default::default())
                    .unwrap();
            root_node
                .configure_peer_display_names(config)
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let names = client_node
                        .peer_display_names(vec![root_node.id()])
                        .await
                        .unwrap();
                    if let Some(name) = names.get(&id) {
                        assert_eq!(name.name, "Home Moon");
                        assert_eq!(name.source, crate::PeerNameSource::PeerReported);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .unwrap();
        }
        root.shutdown().await.unwrap();
        client.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn direct_tcp_bulk_frames_reserve_slots_for_control_and_probes() {
        let (wire, streams) = MoonTcpTransport::new(NoUdp);
        let address = "192.0.2.31:8443".parse().unwrap();
        let (outgoing, mut packets) = mpsc::channel(STREAM_OUTGOING_CAPACITY);
        let (_stop, _) = oneshot::channel();
        let socket = FIRST_STREAM_SOCKET;
        streams.0.connections.write().unwrap().insert(
            socket,
            Connection {
                expected: None,
                listener: None,
                remote: address,
                outgoing,
                #[cfg(feature = "speed-diagnostics")]
                observations: Observations::default(),
                _stop,
            },
        );
        let bulk = vec![0xaa; STREAM_BULK_THRESHOLD];
        let control = vec![0x55; 64];
        let usable_bulk = STREAM_OUTGOING_CAPACITY - STREAM_CONTROL_RESERVE;
        for _ in 0..usable_bulk {
            wire.try_enqueue_direct(WirePacket {
                socket,
                remote: address,
                ttl: 0,
                payload: &bulk,
            })
            .unwrap()
            .unwrap();
        }
        assert_eq!(
            wire.try_enqueue_direct(WirePacket {
                socket,
                remote: address,
                ttl: 0,
                payload: &bulk,
            })
            .unwrap()
            .unwrap_err()
            .kind(),
            io::ErrorKind::WouldBlock
        );
        for _ in 0..STREAM_CONTROL_RESERVE {
            wire.try_enqueue_direct(WirePacket {
                socket,
                remote: address,
                ttl: 0,
                payload: &control,
            })
            .unwrap()
            .unwrap();
        }
        assert_eq!(
            wire.try_enqueue_direct(WirePacket {
                socket,
                remote: address,
                ttl: 0,
                payload: &control,
            })
            .unwrap()
            .unwrap_err()
            .kind(),
            io::ErrorKind::WouldBlock
        );
        for _ in 0..usable_bulk {
            assert_eq!(
                packets.try_recv().unwrap().payload.len(),
                STREAM_BULK_THRESHOLD
            );
        }
        for _ in 0..STREAM_CONTROL_RESERVE {
            assert_eq!(packets.try_recv().unwrap().payload.len(), 64);
        }
        assert!(packets.try_recv().is_err());
    }

    #[cfg(feature = "hosted-service-ports")]
    #[tokio::test]
    async fn authorized_frame_drops_on_revocation_before_write_and_fails_mid_frame() {
        use std::sync::atomic::AtomicBool;

        let frame = b"\x00\x05hello";
        let live = AtomicBool::new(false);
        let mut writes = 0usize;
        let sent = write_authorized_bytes(
            frame,
            || live.load(Ordering::SeqCst),
            |_| {
                writes += 1;
                Ok(Ok(1))
            },
            || async { Ok(()) },
        )
        .await
        .unwrap();
        assert!(!sent);
        assert_eq!(writes, 0);

        // Revocation after waiting for writability but before any byte is written.
        let live = AtomicBool::new(true);
        let mut out = Vec::new();
        let sent = write_authorized_bytes(
            frame,
            || live.load(Ordering::SeqCst),
            |slice| {
                if !live.load(Ordering::SeqCst) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                out.extend_from_slice(slice);
                Ok(Ok(slice.len()))
            },
            || {
                live.store(false, Ordering::SeqCst);
                async { Ok(()) }
            },
        )
        .await
        .unwrap();
        assert!(!sent);
        assert!(out.is_empty());

        // Revocation mid-frame after a partial prefix hits the wire must error so the stream closes.
        let live = AtomicBool::new(true);
        let mut calls = 0usize;
        let mut partial = Vec::new();
        let error = write_authorized_bytes(
            frame,
            || live.load(Ordering::SeqCst),
            |slice| {
                if !live.load(Ordering::SeqCst) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                calls += 1;
                let n = 2.min(slice.len());
                partial.extend_from_slice(&slice[..n]);
                live.store(false, Ordering::SeqCst);
                Ok(Ok(n))
            },
            || async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls, 1);
        assert_eq!(partial, &frame[..2]);
    }

    #[cfg(feature = "hosted-service-ports")]
    #[tokio::test]
    async fn authorized_frame_handles_would_block_and_completes_ordinary_framing() {
        let mut attempts = 0usize;
        let mut wire_bytes = Vec::new();
        let sent = write_authorized_bytes(
            b"\x00\x04test",
            || true,
            |slice| {
                attempts += 1;
                if attempts == 1 {
                    return Ok(Err(io::ErrorKind::WouldBlock.into()));
                }
                let n = 3.min(slice.len());
                wire_bytes.extend_from_slice(&slice[..n]);
                Ok(Ok(n))
            },
            || async { Ok(()) },
        )
        .await
        .unwrap();
        assert!(sent);
        assert_eq!(wire_bytes, b"\x00\x04test");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn configure_stream_socket_applies_lowat_and_tolerates_optional_bbr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        assert!(configure_stream_socket(&client));
        assert!(configure_stream_socket(&server.0));
    }
}
