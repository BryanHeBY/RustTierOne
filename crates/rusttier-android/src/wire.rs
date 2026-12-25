//! Route physical ZeroTier datagrams through the selected Android network.

use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex};

use rusttier::{
    AddressScope, IncomingPacket, NodeId, OutgoingPacket, WireTransport, address_scope, receive_udp,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;

enum BindingSocket {
    Unbound(std::net::UdpSocket),
    Bound(Arc<UdpSocket>),
    Failed,
}

pub(super) struct Binding {
    id: i64,
    socket: Mutex<BindingSocket>,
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
        // Keep the socket unbound to any Tokio reactor until rusttier-node's runtime polls it.
        let std_socket: std::net::UdpSocket = socket.into();
        let port = std_socket.local_addr()?.port();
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
            socket: Mutex::new(BindingSocket::Unbound(std_socket)),
            endpoints,
        }))
    }

    fn async_socket(&self) -> io::Result<Arc<UdpSocket>> {
        let mut state = self.socket.lock().unwrap();
        match &*state {
            BindingSocket::Bound(socket) => Ok(socket.clone()),
            BindingSocket::Unbound(_) => {
                let BindingSocket::Unbound(std_socket) =
                    std::mem::replace(&mut *state, BindingSocket::Failed)
                else {
                    unreachable!();
                };
                let socket = Arc::new(UdpSocket::from_std(std_socket)?);
                *state = BindingSocket::Bound(socket.clone());
                Ok(socket)
            }
            BindingSocket::Failed => Err(io::ErrorKind::BrokenPipe.into()),
        }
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
            let socket = binding.async_socket()?;
            tokio::select! {
                biased;
                changed = bindings.changed() => {
                    changed.map_err(|_| io::ErrorKind::BrokenPipe)?;
                }
                result = receive_udp(&socket, buffer) => {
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
        let socket = binding.async_socket()?;
        packet.send_udp(&socket).await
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

    #[cfg(feature = "hosted-service-ports")]
    async fn send_service(
        &self,
        mut packet: OutgoingPacket,
        authority: Arc<rusttier::ServiceReplyAuthority>,
    ) -> io::Result<()> {
        let binding = self.0.borrow().clone();
        if packet.socket != -1 && packet.socket != binding.id {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        if let IpAddr::V4(address) = packet.remote.ip() {
            packet.remote = SocketAddr::new(address.to_ipv6_mapped().into(), packet.remote.port());
        }
        let socket = binding.async_socket()?;
        loop {
            if authority.with_current(|| ()).is_err() {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            socket.writable().await?;
            match authority.with_current(|| socket.try_send_to(&packet.payload, packet.remote))? {
                Ok(size) if size == packet.payload.len() => return Ok(()),
                Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn allow_path(&self, _peer: Option<NodeId>, socket: i64, _remote: SocketAddr) -> bool {
        socket == -1 || self.0.borrow().id == socket
    }

    fn accepts_received(&self, packet: &IncomingPacket) -> bool {
        self.allow_path(None, packet.socket, packet.remote)
    }
}
