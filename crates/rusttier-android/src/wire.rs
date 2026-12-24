//! Route physical ZeroTier datagrams through the selected Android network.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;

use rusttier::{
    AddressScope, IncomingPacket, NodeId, OutgoingPacket, WireTransport, address_scope, receive_udp,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub(super) struct Binding {
    id: i64,
    socket: UdpSocket,
    endpoints: Vec<SocketAddr>,
}

impl Binding {
    pub(super) fn open(
        id: i64,
        protect: impl FnOnce(RawFd) -> io::Result<Vec<IpAddr>>,
    ) -> io::Result<Arc<Self>> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        rusttier::configure_udp_socket(&socket2::SockRef::from(&socket), true, true);
        let addresses = protect(socket.as_raw_fd())?;
        socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())?;
        socket.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(socket.into())?;
        let port = socket.local_addr()?.port();
        let mut endpoints: Vec<_> = addresses
            .into_iter()
            .filter(|address| {
                matches!(
                    address_scope(*address),
                    AddressScope::Private
                        | AddressScope::Global
                        | AddressScope::PseudoPrivate
                        | AddressScope::Shared
                )
            })
            .map(|address| (address, port).into())
            .collect();
        endpoints.sort_unstable();
        endpoints.dedup();
        Ok(Arc::new(Self {
            id,
            socket,
            endpoints,
        }))
    }

    pub(super) fn id(&self) -> i64 {
        self.id
    }

    pub(super) fn endpoints(&self) -> Vec<SocketAddr> {
        self.endpoints.clone()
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

    async fn send_direct(&self, packet: OutgoingPacket) -> io::Result<()> {
        let mut bindings = self.0.clone();
        bindings.borrow_and_update();
        tokio::select! {
            biased;
            _ = bindings.changed() => Err(io::ErrorKind::AddrNotAvailable.into()),
            result = self.send(packet) => result,
        }
    }

    fn allow_path(&self, _peer: Option<NodeId>, socket: i64, _remote: SocketAddr) -> bool {
        socket == -1 || self.0.borrow().id == socket
    }

    fn accepts_received(&self, packet: &IncomingPacket) -> bool {
        self.allow_path(None, packet.socket, packet.remote)
    }
}
