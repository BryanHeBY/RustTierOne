use std::future::Future;
use std::io;
use std::net::SocketAddr;

use tokio::net::UdpSocket;

use crate::{NodeId, PathFamily, SocketInfo};

#[derive(Clone, Copy, Debug)]
pub struct IncomingPacket {
    pub socket: i64,
    pub remote: SocketAddr,
    pub length: usize,
}

#[derive(Debug)]
pub struct OutgoingPacket {
    pub socket: i64,
    pub remote: SocketAddr,
    pub ttl: u32,
    pub payload: Vec<u8>,
}

/// The physical transport used by the node. One receive and one send can
/// run concurrently. The driver can cancel receive when a command or timer
/// is ready, so a canceled receive must leave the next packet available.
pub trait WireTransport: Send + Sync + 'static {
    fn receive(&self, buffer: &mut [u8])
    -> impl Future<Output = io::Result<IncomingPacket>> + Send;

    fn send(&self, packet: OutgoingPacket) -> impl Future<Output = io::Result<()>> + Send;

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

/// A caller-supplied Tokio socket. It uses socket ID 0 and the socket's
/// configured TTL. The caller can configure interface binding or platform
/// VPN protection before handing it to the node. Its reactor must outlive the
/// node runtime.
pub struct UdpTransport(pub UdpSocket);

impl WireTransport for UdpTransport {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let (length, remote) = self.0.recv_from(buffer).await?;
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
        let size = self.0.send_to(&packet.payload, packet.remote).await?;
        if size != packet.payload.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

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
}
