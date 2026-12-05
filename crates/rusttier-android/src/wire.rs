//! Route physical ZeroTier datagrams through the selected Android network.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;

use rusttier::{IncomingPacket, NodeId, OutgoingPacket, WireTransport, receive_udp};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub(super) struct Binding {
    id: i64,
    socket: UdpSocket,
}

impl Binding {
    pub(super) fn open(
        id: i64,
        protect: impl FnOnce(RawFd) -> io::Result<()>,
    ) -> io::Result<Arc<Self>> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        protect(socket.as_raw_fd())?;
        socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())?;
        socket.set_nonblocking(true)?;
        Ok(Arc::new(Self {
            id,
            socket: UdpSocket::from_std(socket.into())?,
        }))
    }

    pub(super) fn id(&self) -> i64 {
        self.id
    }

    pub(super) fn port(&self) -> io::Result<u16> {
        Ok(self.socket.local_addr()?.port())
    }
}

pub(super) struct Underlay(pub(super) watch::Receiver<Arc<Binding>>);

impl WireTransport for Underlay {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let mut bindings = self.0.clone();
        loop {
            let binding = bindings.borrow_and_update().clone();
            tokio::select! {
                biased;
                changed = bindings.changed() => {
                    changed.map_err(|_| io::ErrorKind::BrokenPipe)?;
                }
                result = receive_udp(&binding.socket, buffer) => {
                    let (length, remote) = result?;
                    let remote = match remote {
                        SocketAddr::V6(address) => address.ip().to_ipv4_mapped()
                            .map_or(remote, |mapped| (mapped, address.port()).into()),
                        _ => remote,
                    };
                    return Ok(IncomingPacket {
                        socket: binding.id,
                        remote,
                        length,
                    });
                }
            }
        }
    }

    async fn send(&self, mut packet: OutgoingPacket) -> io::Result<()> {
        let binding = self.0.borrow().clone();
        if packet.socket != -1 && packet.socket != binding.id {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        if let IpAddr::V4(address) = packet.remote.ip() {
            packet.remote = SocketAddr::new(address.to_ipv6_mapped().into(), packet.remote.port());
        }
        packet.send_udp(&binding.socket).await
    }

    fn allow_path(&self, _peer: Option<NodeId>, socket: i64, _remote: SocketAddr) -> bool {
        socket == -1 || self.0.borrow().id == socket
    }
}
