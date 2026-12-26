//! Define the asynchronous wire transport and adapt caller-owned Tokio UDP sockets.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod endpoints;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use endpoints::{is_overlay_interface, udp_endpoint_candidates, watch_udp_endpoints};

use std::future::Future;
use std::io;
use std::net::SocketAddr;

#[cfg(unix)]
use std::time::Duration;

#[cfg(all(unix, not(target_vendor = "apple")))]
use std::io::IoSlice;
#[cfg(all(unix, not(target_vendor = "apple")))]
use std::net::IpAddr;
#[cfg(all(unix, not(target_vendor = "apple")))]
use std::os::fd::AsRawFd;

#[cfg(all(unix, not(target_vendor = "apple")))]
use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrStorage, sendmsg};
use socket2::SockRef;
#[cfg(all(unix, not(target_vendor = "apple")))]
use tokio::io::Interest;
use tokio::net::UdpSocket;

use crate::{NodeId, PathFamily, SocketInfo, WirePacket};

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(windows)]
mod windows;

/// Metadata for a datagram written into the runtime's receive buffer.
#[derive(Clone, Copy, Debug)]
pub struct IncomingPacket {
    /// The receiving socket's host-defined identifier.
    pub socket: i64,
    /// The source underlay socket address.
    pub remote: SocketAddr,
    /// The number of valid datagram bytes at the beginning of the receive buffer.
    pub length: usize,
}

/// A complete datagram queued by the native engine for asynchronous sending.
#[derive(Debug)]
pub struct OutgoingPacket {
    /// The requested socket identifier. Minus one allows the transport to select a socket.
    pub socket: i64,
    /// The destination underlay socket address.
    pub remote: SocketAddr,
    /// IPv4 TTL or IPv6 hop limit for this packet. Zero uses the socket's default.
    pub ttl: u32,
    /// The complete underlay datagram bytes.
    pub payload: Vec<u8>,
}

impl OutgoingPacket {
    /// Send through a socket selected by the host, applying the requested TTL or hop
    /// limit to this datagram. The host is responsible for choosing the socket.
    /// On Apple targets, use this method for all writes on the selected IPv4 socket.
    /// With an IPv4-mapped destination on Darwin, the socket default is used if
    /// Darwin rejects IPv4 TTL options on the dual-stack socket.
    pub async fn send_udp(&self, socket: &UdpSocket) -> io::Result<()> {
        #[cfg(unix)]
        let size = {
            let mut backoff = [250_u64, 500, 1_000].into_iter();
            loop {
                match self.send_udp_once(socket).await {
                    Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                        let Some(delay_us) = backoff.next() else {
                            return Err(error);
                        };
                        tokio::time::sleep(Duration::from_micros(delay_us)).await;
                    }
                    result => break result?,
                }
            }
        };
        #[cfg(not(unix))]
        let size = self.send_udp_once(socket).await?;
        if size != self.payload.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    async fn send_udp_once(&self, socket: &UdpSocket) -> io::Result<usize> {
        #[cfg(target_vendor = "apple")]
        {
            apple::send(socket, self.remote, &self.payload, self.ttl.min(255) as u8).await
        }
        #[cfg(not(target_vendor = "apple"))]
        {
            if self.ttl == 0 {
                socket.send_to(&self.payload, self.remote).await
            } else {
                let ttl = self.ttl.min(255) as i32;
                #[cfg(unix)]
                let result = send_with_ttl(socket, self.remote, &self.payload, ttl).await;
                #[cfg(windows)]
                let result = windows::send_with_ttl(socket, self.remote, &self.payload, ttl).await;
                match result {
                    Err(error) if ttl_is_unsupported(&error) => {
                        socket.send_to(&self.payload, self.remote).await
                    }
                    result => result,
                }
            }
        }
    }
}

/// Apply ZeroTier-recommended UDP socket buffers and disable PMTU/DF blackholes.
/// All options are best-effort so restricted environments keep running.
pub fn configure_udp_socket(socket: &SockRef<'_>, is_ipv6: bool, dual_stack: bool) {
    for size in [1_048_576, 524_288, 262_144, 131_072] {
        if socket.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    // Keep TX buffering tighter than RX to avoid multi-megabyte SKB buildup
    // and coarse write-space wakeups on mobile Wi-Fi under unpaced bursts.
    for size in [262_144, 131_072] {
        if socket.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // Linux UAPI constants are ABI-frozen and match Bionic/musl/glibc.
        const IP_MTU_DISCOVER: libc::c_int = 10;
        const IP_PMTUDISC_DONT: libc::c_int = 0;
        const IPV6_MTU_DISCOVER: libc::c_int = 23;
        const IPV6_PMTUDISC_DONT: libc::c_int = 0;
        const IPV6_DONTFRAG: libc::c_int = 62;
        let fd = socket.as_raw_fd();
        if !is_ipv6 || dual_stack {
            let dont = IP_PMTUDISC_DONT;
            // SAFETY: `fd` is live and `dont` matches `c_int` option storage.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    IP_MTU_DISCOVER,
                    (&dont as *const libc::c_int).cast(),
                    std::mem::size_of_val(&dont) as libc::socklen_t,
                );
            }
        }
        if is_ipv6 {
            let dont = IPV6_PMTUDISC_DONT;
            let zero: libc::c_int = 0;
            // SAFETY: `fd` is live and both values match `c_int` option storage.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    IPV6_MTU_DISCOVER,
                    (&dont as *const libc::c_int).cast(),
                    std::mem::size_of_val(&dont) as libc::socklen_t,
                );
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    IPV6_DONTFRAG,
                    (&zero as *const libc::c_int).cast(),
                    std::mem::size_of_val(&zero) as libc::socklen_t,
                );
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (is_ipv6, dual_stack);
    }
}

#[cfg(all(unix, not(target_vendor = "apple")))]
async fn send_with_ttl(
    socket: &UdpSocket,
    remote: SocketAddr,
    payload: &[u8],
    ttl: i32,
) -> io::Result<usize> {
    let control = match remote.ip() {
        IpAddr::V6(ip) if ip.to_ipv4_mapped().is_none() => ControlMessage::Ipv6HopLimit(&ttl),
        _ => ControlMessage::Ipv4Ttl(&ttl),
    };
    let remote = SockaddrStorage::from(remote);
    socket
        .async_io(Interest::WRITABLE, || {
            sendmsg(
                socket.as_raw_fd(),
                &[IoSlice::new(payload)],
                std::slice::from_ref(&control),
                MsgFlags::empty(),
                Some(&remote),
            )
            .map_err(Into::into)
        })
        .await
}

#[cfg(unix)]
fn ttl_is_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
    )
}

#[cfg(windows)]
use windows::ttl_is_unsupported;

/// The physical transport used by the node. One receive and one send can
/// run concurrently. The driver can cancel receive when a command or timer
/// is ready, so a canceled receive must leave the next packet available.
pub trait WireTransport: Send + Sync + 'static {
    /// Fill the caller's buffer with one datagram and return its metadata.
    fn receive(&self, buffer: &mut [u8])
    -> impl Future<Output = io::Result<IncomingPacket>> + Send;

    /// Send one native datagram through the host's transport.
    fn send(&self, packet: OutgoingPacket) -> impl Future<Output = io::Result<()>> + Send;

    /// Send through the specified physical path, without relaying or substituting a route.
    /// Hosts that can guarantee this behavior may delegate to `send`.
    fn send_direct(&self, _packet: OutgoingPacket) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    /// Send a reverse-mapped hosted service reply under its dual flow-revocation authority.
    /// The default rejects this traffic. Implementations must use
    /// [`crate::ServiceReplyAuthority::with_current`] for each nonblocking write,
    /// including retries and any writes delayed by a transport-owned queue.
    #[cfg(feature = "hosted-service-ports")]
    fn send_service(
        &self,
        _packet: OutgoingPacket,
        _authority: std::sync::Arc<crate::ServiceReplyAuthority>,
    ) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    /// Send all fragments belonging to one local frame. Stream or relay transports
    /// should override this to admit the group atomically and avoid orphan heads.
    fn send_group(
        &self,
        packets: Vec<OutgoingPacket>,
    ) -> impl Future<Output = io::Result<()>> + Send
    where
        Self: Sized,
    {
        async move {
            for packet in packets {
                self.send(packet).await?;
            }
            Ok(())
        }
    }

    /// Optionally admit a direct datagram to its physical transport synchronously.
    ///
    /// Return None to use the runtime's asynchronous egress queue. A transport
    /// returning Some owns the entire admission decision: WouldBlock must be
    /// returned synchronously when the selected path cannot accept another packet.
    fn try_enqueue_direct(&self, _packet: WirePacket<'_>) -> Option<io::Result<()>> {
        None
    }

    /// Recheck a received datagram before dispatch. Rebinding transports can
    /// reject late reads on a socket that the host has since retired.
    fn accepts_received(&self, _packet: &IncomingPacket) -> bool {
        true
    }

    /// Synchronously filter a physical path. Called on the native owner thread.
    fn allow_path(&self, _peer: Option<NodeId>, _socket: i64, _remote: SocketAddr) -> bool {
        true
    }

    /// Synchronously supply a candidate endpoint for a known peer.
    fn path_hint(&self, _peer: NodeId, _family: PathFamily) -> Option<SocketAddr> {
        None
    }

    /// Resolve a local socket for multipath bonding without blocking.
    fn socket_info(&self, _socket: u64) -> Option<SocketInfo> {
        None
    }
}

/// A caller-supplied Tokio socket. It uses socket ID 0 and applies TTL or hop
/// limit overrides per datagram. The caller can configure interface binding or platform
/// VPN protection before handing it to the node. Its reactor must outlive the
/// node runtime.
pub struct UdpTransport(pub UdpSocket);

/// Receive a UDP datagram, retrying interrupted reads and transient ICMP or buffer errors.
pub async fn receive_udp(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    loop {
        match socket.recv_from(buffer).await {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionRefused
                ) || (cfg!(unix)
                    && matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::HostUnreachable
                            | io::ErrorKind::NetworkUnreachable
                    ))
                    || {
                        #[cfg(unix)]
                        {
                            matches!(
                                error.raw_os_error(),
                                Some(
                                    libc::EMSGSIZE
                                        | libc::ENOBUFS
                                        | libc::ENOMEM
                                        | libc::EHOSTUNREACH
                                        | libc::ENETUNREACH
                                        | libc::ECONNRESET
                                )
                            )
                        }
                        #[cfg(not(unix))]
                        {
                            false
                        }
                    }
                    || (cfg!(windows) && error.kind() == io::ErrorKind::ConnectionReset) => {}
            result => return result,
        }
    }
}

impl WireTransport for UdpTransport {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let (length, remote) = receive_udp(&self.0, buffer).await?;
        Ok(IncomingPacket {
            socket: 0,
            remote,
            length,
        })
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        if !matches!(packet.socket, -1 | 0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        packet.send_udp(&self.0).await
    }

    async fn send_direct(&self, packet: OutgoingPacket) -> io::Result<()> {
        self.send(packet).await
    }

    #[cfg(feature = "hosted-service-ports")]
    async fn send_service(
        &self,
        packet: OutgoingPacket,
        authority: std::sync::Arc<crate::ServiceReplyAuthority>,
    ) -> io::Result<()> {
        guarded_udp_send(self.send(packet), || authority.acquire()).await
    }
}

// UdpTransport issues synchronous nonblocking syscalls only while polled.
// Keep platform TTL handling and ENOBUFS backoff intact, releasing both
// leases whenever Tokio parks the write and reacquiring before each retry.
// This does not apply to arbitrary transports, which may defer actual I/O.
#[cfg(feature = "hosted-service-ports")]
async fn guarded_udp_send<Lease>(
    send: impl Future<Output = io::Result<()>>,
    acquire: impl Fn() -> io::Result<Lease>,
) -> io::Result<()> {
    tokio::pin!(send);
    std::future::poll_fn(|cx| {
        let _lease = acquire()?;
        send.as_mut().poll(cx)
    })
    .await
}

#[cfg(test)]
mod tests {
    #[cfg(all(unix, not(target_vendor = "apple")))]
    use std::io::IoSliceMut;
    use std::time::Duration;

    #[cfg(all(unix, not(target_vendor = "apple")))]
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg, setsockopt, sockopt};

    use super::*;

    #[cfg(feature = "hosted-service-ports")]
    #[tokio::test]
    async fn udp_rechecks_service_lease_after_writable_wait() {
        use std::sync::RwLock;
        for revoke in [false, true] {
            let active = RwLock::new(true);
            let (ready, writable) = tokio::sync::oneshot::channel();
            let committed = std::cell::Cell::new(false);
            let sending = guarded_udp_send(
                async {
                    writable.await.unwrap();
                    assert!(active.try_write().is_err(), "unprotected write");
                    committed.set(true);
                    Ok(())
                },
                || {
                    active
                        .try_read()
                        .ok()
                        .filter(|lease| **lease)
                        .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
                },
            );
            tokio::pin!(sending);
            tokio::select! {
                biased;
                _ = &mut sending => panic!("write ran before readiness"),
                () = std::future::ready(()) => {}
            }
            *active.try_write().expect("lease held while parked") = !revoke;
            ready.send(()).unwrap();
            let result = sending.await;
            if revoke {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            } else {
                result.unwrap();
            }
            assert_eq!(committed.get(), !revoke);
        }
    }

    #[cfg(all(unix, not(target_vendor = "apple")))]
    #[tokio::test]
    #[ignore = "requires permission to bind loopback UDP sockets"]
    async fn receives_again_after_an_icmp_port_error() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_address = peer.local_addr().unwrap();
        drop(peer);

        let transport = UdpTransport(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        transport.0.connect(peer_address).await.unwrap();
        transport.0.send(b"unreachable").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), transport.0.ready(Interest::ERROR))
            .await
            .unwrap()
            .unwrap();

        let peer = UdpSocket::bind(peer_address).await.unwrap();
        peer.send_to(b"reachable", transport.0.local_addr().unwrap())
            .await
            .unwrap();
        let mut buffer = [0; 128];
        let packet = tokio::time::timeout(Duration::from_secs(2), transport.receive(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.remote, peer_address);
        assert_eq!(&buffer[..packet.length], b"reachable");
    }

    #[tokio::test]
    #[ignore = "requires permission to bind loopback UDP sockets"]
    async fn exchanges_datagrams_over_caller_owned_sockets() {
        let first = UdpTransport(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let second = UdpTransport(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        first
            .send(OutgoingPacket {
                socket: -1,
                remote: second.0.local_addr().unwrap(),
                ttl: 0,
                payload: b"RustTier datagram".to_vec(),
            })
            .await
            .unwrap();

        let mut buffer = [0; 128];
        let packet = tokio::time::timeout(Duration::from_secs(2), second.receive(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.socket, 0);
        assert_eq!(packet.remote, first.0.local_addr().unwrap());
        assert_eq!(&buffer[..packet.length], b"RustTier datagram");
    }

    #[cfg(all(unix, not(target_vendor = "apple")))]
    #[tokio::test]
    #[ignore = "requires permission to bind IPv4 and IPv6 loopback UDP sockets"]
    async fn applies_packet_ttl_and_preserves_socket_defaults() {
        for (source, destination, mapped) in [
            ("127.0.0.1:0", "127.0.0.1:0", false),
            ("[::1]:0", "[::1]:0", false),
            ("[::]:0", "127.0.0.1:0", true),
        ] {
            let sender = UdpTransport(UdpSocket::bind(source).await.unwrap());
            let receiver = UdpSocket::bind(destination).await.unwrap();
            let address = receiver.local_addr().unwrap();
            if address.is_ipv4() {
                setsockopt(&receiver, sockopt::Ipv4RecvTtl, &true).unwrap();
            } else {
                setsockopt(&receiver, sockopt::Ipv6RecvHopLimit, &true).unwrap();
            }
            let remote = match address {
                SocketAddr::V4(address) if mapped => {
                    SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port())
                }
                address => address,
            };
            let transmitted_ttl = async |ttl| {
                sender
                    .send(OutgoingPacket {
                        socket: 0,
                        remote,
                        ttl,
                        payload: b"ttl".to_vec(),
                    })
                    .await
                    .unwrap();
                let mut buffer = [0; 3];
                let received = tokio::time::timeout(
                    Duration::from_secs(2),
                    receiver.async_io(Interest::READABLE, || {
                        let mut payload = [IoSliceMut::new(&mut buffer)];
                        let mut ancillary = nix::cmsg_space!(libc::c_int);
                        let packet = recvmsg::<()>(
                            receiver.as_raw_fd(),
                            &mut payload,
                            Some(&mut ancillary),
                            MsgFlags::empty(),
                        )?;
                        assert_eq!(packet.bytes, 3);
                        let ttl = packet.cmsgs()?.find_map(|message| match message {
                            ControlMessageOwned::Ipv4Ttl(ttl)
                            | ControlMessageOwned::Ipv6HopLimit(ttl) => Some(ttl),
                            _ => None,
                        });
                        Ok(ttl.expect("kernel did not report the packet TTL"))
                    }),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(&buffer, b"ttl");
                received
            };
            let default_ttl = transmitted_ttl(0).await;
            assert_eq!(transmitted_ttl(2).await, 2, "{remote}");
            assert_eq!(transmitted_ttl(0).await, default_ttl, "{remote}");
            assert_eq!(transmitted_ttl(300).await, 255, "{remote}");
            assert_eq!(transmitted_ttl(0).await, default_ttl, "{remote}");
        }
    }

    #[tokio::test]
    async fn configure_udp_socket_keeps_large_rcvbuf_and_caps_sndbuf() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_ref = SockRef::from(&socket);
        configure_udp_socket(&sock_ref, false, false);
        let rcvbuf = sock_ref.recv_buffer_size().unwrap();
        let sndbuf = sock_ref.send_buffer_size().unwrap();
        assert!(rcvbuf >= 131_072, "unexpected SO_RCVBUF={rcvbuf}");
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(
            sndbuf <= 524_288,
            "Linux doubled SO_SNDBUF should stay capped at 512 KiB, got {sndbuf}"
        );
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert!(sndbuf > 0, "unexpected SO_SNDBUF={sndbuf}");
    }
}
