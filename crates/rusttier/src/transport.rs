//! Define the asynchronous wire transport and adapt caller-owned Tokio UDP sockets.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod endpoints;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use endpoints::{is_overlay_interface, udp_endpoint_candidates, watch_udp_endpoints};

use std::future::Future;
use std::io;
use std::net::SocketAddr;

#[cfg(all(unix, not(target_vendor = "apple")))]
use std::io::IoSlice;
#[cfg(all(unix, not(target_vendor = "apple")))]
use std::net::IpAddr;
#[cfg(all(unix, not(target_vendor = "apple")))]
use std::os::fd::AsRawFd;

#[cfg(all(unix, not(target_vendor = "apple")))]
use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrStorage, sendmsg};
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
        #[cfg(target_vendor = "apple")]
        let size = apple::send(socket, self.remote, &self.payload, self.ttl.min(255) as u8).await?;
        #[cfg(not(target_vendor = "apple"))]
        let size = if self.ttl == 0 {
            socket.send_to(&self.payload, self.remote).await?
        } else {
            let ttl = self.ttl.min(255) as i32;
            #[cfg(unix)]
            let result = send_with_ttl(socket, self.remote, &self.payload, ttl).await;
            #[cfg(windows)]
            let result = windows::send_with_ttl(socket, self.remote, &self.payload, ttl).await;
            match result {
                Err(error) if ttl_is_unsupported(&error) => {
                    socket.send_to(&self.payload, self.remote).await?
                }
                result => result?,
            }
        };
        if size != self.payload.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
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

/// Receive a UDP datagram, retrying interrupted reads and asynchronous ICMP port errors.
pub async fn receive_udp(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    loop {
        match socket.recv_from(buffer).await {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionRefused
                ) || (cfg!(windows) && error.kind() == io::ErrorKind::ConnectionReset) => {}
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
}

#[cfg(test)]
mod tests {
    #[cfg(all(unix, not(target_vendor = "apple")))]
    use std::io::IoSliceMut;
    use std::time::Duration;

    #[cfg(all(unix, not(target_vendor = "apple")))]
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg, setsockopt, sockopt};

    use super::*;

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
}
