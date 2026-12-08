//! Carry native ZeroTier datagrams over authenticated Moon TCP paths.
//!
//! The stream preface selects a framing version. The ZeroTier engine still
//! authenticates the peer and encrypts each native datagram.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, oneshot};

use crate::{
    IncomingPacket, NodeId, OutgoingPacket, PathFamily, ResolvedMoonEndpoint, SocketInfo,
    WirePacket, WireTransport,
};

pub(crate) const FIRST_STREAM_SOCKET: i64 = 1 << 62;
const PREFACE: [u8; 4] = *b"RTM\x01";
const MAX_STREAMS: usize = 256;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const READ_TIMEOUT: Duration = Duration::from_secs(120);
const MIN_DATAGRAM: usize = 16;

struct Datagram {
    socket: i64,
    remote: SocketAddr,
    data: Vec<u8>,
}

struct Connection {
    expected: Option<u64>,
    listener: Option<SocketAddr>,
    remote: SocketAddr,
    outgoing: mpsc::Sender<Vec<u8>>,
    queue_full_recorded: AtomicBool,
    // Dropping the sender interrupts reads and writes before draining queued frames.
    _stop: oneshot::Sender<()>,
}

struct Shared {
    ids: AtomicI64,
    capacity: Arc<Semaphore>,
    incoming: mpsc::Sender<Datagram>,
    closed: broadcast::Sender<i64>,
    connections: RwLock<HashMap<i64, Connection>>,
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
        let (sender, receiver) = mpsc::channel(64);
        let (closed, _) = broadcast::channel(MAX_STREAMS);
        let shared = Arc::new(Shared {
            ids: AtomicI64::new(FIRST_STREAM_SOCKET),
            capacity: Arc::new(Semaphore::new(MAX_STREAMS)),
            incoming: sender,
            closed,
            connections: RwLock::new(HashMap::new()),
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
            .try_send(packet.payload)
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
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
            let slot = session
                .outgoing
                .try_reserve()
                .map_err(|error| match error {
                    mpsc::error::TrySendError::Full(()) => {
                        if !session.queue_full_recorded.swap(true, Ordering::Relaxed) {
                            crate::speed_diagnostics::record(format_args!(
                                "event=tcp-queue-full socket={}",
                                packet.socket
                            ));
                        }
                        io::ErrorKind::WouldBlock
                    }
                    mpsc::error::TrySendError::Closed(()) => io::ErrorKind::NotConnected,
                })?;
            slot.send(packet.payload.to_vec());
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
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, remote) = accepted?;
                    if let Ok(permit) = self.0.capacity.clone().try_acquire_owned() {
                        let shared = self.0.clone();
                        sessions.spawn(async move {
                            let _ = attach(shared, stream, remote, None, Some(local), permit).await;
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

    /// Subscribe to streams detached by socket I/O, for retiring their native paths.
    pub fn closed_streams(&self) -> broadcast::Receiver<i64> {
        self.0.closed.subscribe()
    }

    /// Classify a peer path's physical socket for Moon diagnostics. Unknown
    /// relay/placeholder sockets and retired TCP streams are not reported.
    pub fn peer_path_transport(&self, socket: u64) -> Option<crate::MoonTransport> {
        let socket = i64::try_from(socket).ok()?;
        if socket < FIRST_STREAM_SOCKET {
            return Some(crate::MoonTransport::Udp);
        }
        self.0
            .connections
            .read()
            .ok()?
            .contains_key(&socket)
            .then_some(crate::MoonTransport::Tcp)
    }

    /// Stop routing packets over a stream and close it.
    pub fn close(&self, socket: i64) {
        self.0.connections.write().unwrap().remove(&socket);
    }

    /// Close inbound sessions when their listener configuration is retired.
    pub fn close_listener(&self, local: SocketAddr) -> Vec<i64> {
        let mut connections = self.0.connections.write().unwrap();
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
    listener: Option<SocketAddr>,
    permit: OwnedSemaphorePermit,
) -> io::Result<i64> {
    stream.set_nodelay(true)?;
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
    let (outgoing, packets) = mpsc::channel(32);
    let (stop, stopped) = oneshot::channel();
    shared.connections.write().unwrap().insert(
        socket,
        Connection {
            remote,
            expected,
            listener,
            outgoing,
            queue_full_recorded: AtomicBool::new(false),
            _stop: stop,
        },
    );
    let (reader, writer) = stream.into_split();
    tokio::spawn(async move {
        let _permit = permit;
        tokio::select! {
            biased;
            _ = stopped => {
                crate::speed_diagnostics::record(format_args!(
                    "event=tcp-closed socket={socket} source=local-stop"
                ));
            },
            result = read_frames(reader, &shared.incoming, socket, remote) => {
                let error = result.err().map(|error| error.kind());
                crate::speed_diagnostics::record(format_args!(
                    "event=tcp-closed socket={socket} source=read error={error:?}"
                ));
            },
            result = write_frames(writer, packets, socket) => {
                let error = result.err().map(|error| error.kind());
                crate::speed_diagnostics::record(format_args!(
                    "event=tcp-closed socket={socket} source=write error={error:?}"
                ));
            },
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
    let mut received_frames = 0_u64;
    let mut received_bytes = 0_u64;
    let mut next_read_sample = tokio::time::Instant::now();
    let mut next_queue_sample = next_read_sample;
    let mut admitted_bytes = 0_u64;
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
        received_frames += 1;
        received_bytes += data.len() as u64;
        let now = tokio::time::Instant::now();
        if now >= next_read_sample {
            crate::speed_diagnostics::record(format_args!(
                "event=tcp-read socket={socket} frames={received_frames} bytes={received_bytes}"
            ));
            next_read_sample = now + Duration::from_secs(1);
        }
        let permit = match incoming.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                let sampled = now >= next_queue_sample;
                if sampled {
                    crate::speed_diagnostics::record(format_args!(
                        "event=tcp-ingress-queue-full socket={socket} decoded_frames={received_frames} decoded_bytes={received_bytes} admitted_bytes={admitted_bytes}"
                    ));
                    next_queue_sample = now + Duration::from_secs(1);
                }
                let result = incoming.reserve().await;
                if sampled {
                    crate::speed_diagnostics::record(format_args!(
                        "event=tcp-ingress-queue-wait-end socket={socket} wait_ms={} admitted={}",
                        now.elapsed().as_millis(),
                        result.is_ok(),
                    ));
                }
                result.map_err(|_| io::ErrorKind::BrokenPipe)?
            }
        };
        admitted_bytes += data.len() as u64;
        permit.send(Datagram {
            socket,
            remote,
            data,
        });
    }
}

async fn write_frames(
    mut writer: OwnedWriteHalf,
    mut packets: mpsc::Receiver<Vec<u8>>,
    socket: i64,
) -> io::Result<()> {
    let mut frames = 0_u64;
    let mut bytes = 0_u64;
    let mut next_sample = tokio::time::Instant::now();
    while let Some(data) = packets.recv().await {
        let size = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(PROBE_TIMEOUT, async {
            writer.write_u16(size).await?;
            writer.write_all(&data).await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))
        .and_then(|result| result);
        let waited = started.elapsed();
        if let Err(error) = &result {
            crate::speed_diagnostics::record(format_args!(
                "event=tcp-write-failed socket={socket} written_frames={frames} written_bytes={bytes} wait_ms={} pending_frames={} error={:?}",
                waited.as_millis(),
                packets.len(),
                error.kind(),
            ));
        } else if waited >= Duration::from_millis(250) {
            crate::speed_diagnostics::record(format_args!(
                "event=tcp-write-resumed socket={socket} written_frames={frames} written_bytes={bytes} wait_ms={} pending_frames={}",
                waited.as_millis(),
                packets.len(),
            ));
        }
        result?;
        frames += 1;
        bytes += u64::from(size);
        let now = tokio::time::Instant::now();
        if now >= next_sample {
            crate::speed_diagnostics::record(format_args!(
                "event=tcp-written socket={socket} frames={frames} bytes={bytes}"
            ));
            next_sample = now + Duration::from_secs(1);
        }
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
                    queue_full_recorded: AtomicBool::new(false),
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
        assert_eq!(other.try_recv().unwrap(), vec![5; MIN_DATAGRAM]);
        assert_eq!(backlogged.try_recv().unwrap(), vec![1; MIN_DATAGRAM]);
        queue(socket, address, 3).unwrap().unwrap();
        assert_eq!(backlogged.try_recv().unwrap(), vec![2; MIN_DATAGRAM]);
        assert_eq!(backlogged.try_recv().unwrap(), vec![3; MIN_DATAGRAM]);
        streams.close(socket);
        assert_eq!(
            queue(socket, address, 6).unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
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
            .try_send(vec![7; MIN_DATAGRAM])
            .unwrap();
        streams.close(socket);
        let received = tokio::time::timeout(Duration::from_secs(1), remote.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(received.kind(), io::ErrorKind::UnexpectedEof);
    }

    async fn loopback_moon_stream(streams: &MoonTcpStreams) -> (i64, SocketAddr, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        loopback_moon_stream_on(streams, &listener).await
    }

    async fn loopback_moon_stream_on(
        streams: &MoonTcpStreams,
        listener: &TcpListener,
    ) -> (i64, SocketAddr, TcpStream) {
        let connector = tokio::net::TcpSocket::new_v4().unwrap();
        connector.set_send_buffer_size(4096).unwrap();
        let local = connector
            .connect(listener.local_addr().unwrap())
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
            },
        );
        (connection.unwrap(), address, remote)
    }

    // Use distinguishable frames and retry the exact same sequence only on
    // WouldBlock. The reader will prove what actually went over the stream.
    const TEST_FRAME_SIZE: usize = 48 * 1024;

    fn saturate_loopback_queue(
        wire: &MoonTcpTransport<NoUdp>,
        socket: i64,
        address: SocketAddr,
    ) -> u8 {
        for seq in 0..=64 {
            let payload = vec![seq; TEST_FRAME_SIZE];
            match wire
                .try_enqueue_direct(WirePacket {
                    socket,
                    remote: address,
                    ttl: 0,
                    payload: &payload,
                })
                .unwrap()
            {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return seq,
                Err(error) => panic!("unexpected admission failure: {error}"),
            }
        }
        panic!("outgoing channel was not saturated");
    }

    async fn read_tagged_frame(remote: &mut TcpStream, seq: u8, bytes: usize) {
        assert_eq!(usize::from(remote.read_u16().await.unwrap()), bytes);
        let mut frame = vec![0; bytes];
        remote.read_exact(&mut frame).await.unwrap();
        assert!(
            frame.iter().all(|&byte| byte == seq),
            "out of order or corrupt frame {seq}"
        );
    }

    #[tokio::test]
    async fn loopback_moon_control_and_upload_are_independent_of_blocked_download() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (wire, streams) = MoonTcpTransport::new(NoUdp);
        let (download, address, _blocked) = loopback_moon_stream_on(&streams, &listener).await;
        let (control, control_address, mut control_peer) =
            loopback_moon_stream_on(&streams, &listener).await;
        let (upload, upload_address, mut upload_peer) =
            loopback_moon_stream_on(&streams, &listener).await;
        assert_eq!(address, control_address);
        assert_eq!(address, upload_address);
        assert_ne!(download, control);
        assert_ne!(upload, control);
        assert_ne!(upload, download);
        saturate_loopback_queue(&wire, download, address);
        tokio::time::timeout(Duration::from_secs(1), async {
            for (socket, tag, peer) in [
                (control, 201, &mut control_peer),
                (upload, 202, &mut upload_peer),
            ] {
                wire.send(OutgoingPacket {
                    socket,
                    remote: address,
                    ttl: 0,
                    payload: vec![tag; MIN_DATAGRAM],
                })
                .await
                .unwrap();
                read_tagged_frame(peer, tag, MIN_DATAGRAM).await;
            }
        })
        .await
        .expect("blocked download must not delay another physical stream");
    }

    #[tokio::test]
    async fn loopback_short_reader_pause_preserves_frames_and_other_stream() {
        let (wire, streams) = MoonTcpTransport::new(NoUdp);
        let (socket, address, mut stalled) = loopback_moon_stream(&streams).await;
        let (other, other_address, mut healthy) = loopback_moon_stream(&streams).await;
        let first_rejected = saturate_loopback_queue(&wire, socket, address);
        // Yield to the writer, leaving the peer deliberately idle. The small
        // sender buffer makes multiple large queued writes exceed kernel capacity.
        tokio::time::sleep(Duration::from_millis(150)).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            wire.send(OutgoingPacket {
                socket: other,
                remote: other_address,
                ttl: 0,
                payload: vec![99; MIN_DATAGRAM],
            })
            .await
            .unwrap();
            read_tagged_frame(&mut healthy, 99, MIN_DATAGRAM).await;
        })
        .await
        .unwrap();
        let payload = vec![first_rejected; TEST_FRAME_SIZE];
        tokio::time::timeout(Duration::from_secs(10), async {
            let retry = async {
                loop {
                    match wire
                        .try_enqueue_direct(WirePacket {
                            socket,
                            remote: address,
                            ttl: 0,
                            payload: &payload,
                        })
                        .unwrap()
                    {
                        Ok(()) => break,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        Err(error) => panic!("unexpected retry failure: {error}"),
                    }
                }
            };
            let receive = async {
                for seq in 0..=first_rejected {
                    read_tagged_frame(&mut stalled, seq, TEST_FRAME_SIZE).await;
                }
            };
            tokio::join!(retry, receive);
        })
        .await
        .unwrap();
        // Closing explicitly after the last expected frame bounds the negative
        // assertion: no duplicate frame reached the peer, just EOF.
        streams.close(socket);
        let error = tokio::time::timeout(Duration::from_secs(1), stalled.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn loopback_sustained_reader_stall_closes_only_that_stream() {
        let (wire, streams) = MoonTcpTransport::new(NoUdp);
        let mut closed = streams.closed_streams();
        let (socket, address, stalled) = loopback_moon_stream(&streams).await;
        let (other, other_address, mut healthy) = loopback_moon_stream(&streams).await;
        saturate_loopback_queue(&wire, socket, address);
        // A single full channel does not prove socket backpressure: Windows
        // loopback can deliver that entire burst into its receive buffer.
        // Refill only one bounded burst per tick, without ever reading from
        // the peer. Only the frame writer deadline can close this stream.
        let closed_socket = tokio::time::timeout(PROBE_TIMEOUT * 3, async {
            let payload = vec![101; TEST_FRAME_SIZE];
            let mut tick = tokio::time::interval(Duration::from_millis(5));
            loop {
                tokio::select! {
                    biased;
                    result = closed.recv() => break result.unwrap(),
                    _ = tick.tick() => {
                        for _ in 0..32 {
                            match wire.try_enqueue_direct(WirePacket {
                                socket,
                                remote: address,
                                ttl: 0,
                                payload: &payload,
                            }) {
                                Some(Ok(())) => (),
                                Some(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => break,
                                Some(Err(error)) if error.kind() == io::ErrorKind::NotConnected => break,
                                None => break,
                                Some(Err(error)) => panic!("unexpected refill failure: {error}"),
                            }
                        }
                    }
                }
            }
        })
        .await
        .expect("sustained socket stall did not close within the test budget");
        assert_eq!(closed_socket, socket);
        assert!(!streams.is_connected(socket));
        assert_eq!(streams.0.capacity.available_permits(), MAX_STREAMS - 1);
        assert!(streams.is_connected(other));
        wire.send(OutgoingPacket {
            socket: other,
            remote: other_address,
            ttl: 0,
            payload: vec![100; MIN_DATAGRAM],
        })
        .await
        .unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            read_tagged_frame(&mut healthy, 100, MIN_DATAGRAM),
        )
        .await
        .unwrap();
        drop(stalled);
    }

    #[tokio::test]
    async fn loopback_partial_frame_eof_is_not_delivered() {
        let (wire, streams) = MoonTcpTransport::new(NoUdp);
        let mut closed = streams.closed_streams();
        let (socket, _, mut remote) = loopback_moon_stream(&streams).await;
        remote.write_u16(64).await.unwrap();
        remote.write_all(&[1; MIN_DATAGRAM]).await.unwrap();
        remote.shutdown().await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), closed.recv())
                .await
                .unwrap()
                .unwrap(),
            socket
        );
        assert!(matches!(
            wire.incoming.lock().await.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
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
}

#[cfg(test)]
mod diagnostic_path_transport_tests {
    use super::*;

    #[test]
    fn default_path_unknown_relays_and_retired_streams_are_not_mislabeled_udp() {
        let (_, streams) = MoonTcpTransport::new(crate::host::Detached);
        assert_eq!(
            streams.peer_path_transport(7),
            Some(crate::MoonTransport::Udp)
        );
        assert_eq!(
            streams.peer_path_transport(FIRST_STREAM_SOCKET as u64),
            None
        );
        assert_eq!(streams.peer_path_transport((-2_i64) as u64), None);
    }
}
