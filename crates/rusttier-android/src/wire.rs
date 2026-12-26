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

/// OutgoingPacket::send_udp issues nonblocking writes only while polled. Keep
/// the watch read guard through each such poll, including TTL/ENOBUFS retries,
/// but release it before sleeping so a network switch can retire this socket.
async fn send_current<T>(
    mut changes: watch::Receiver<Arc<T>>,
    selected: &Arc<T>,
    send: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let current = changes.clone();
    tokio::pin!(send);
    tokio::select! {
        biased;
        _ = changes.changed() => Err(io::ErrorKind::AddrNotAvailable.into()),
        result = std::future::poll_fn(|cx| {
            let guard = current.borrow();
            if !Arc::ptr_eq(&guard, selected) {
                return std::task::Poll::Ready(Err(io::ErrorKind::AddrNotAvailable.into()));
            }
            send.as_mut().poll(cx)
        }) => result,
    }
}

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
        let mut bindings = self.0.clone();
        let binding = bindings.borrow_and_update().clone();
        if packet.socket != -1 && packet.socket != binding.id {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        if let IpAddr::V4(address) = packet.remote.ip() {
            packet.remote = SocketAddr::new(address.to_ipv6_mapped().into(), packet.remote.port());
        }
        let socket = binding.async_socket()?;
        send_current(bindings, &binding, packet.send_udp(&socket)).await
    }

    async fn send_direct(&self, packet: OutgoingPacket) -> io::Result<()> {
        self.send(packet).await
    }

    #[cfg(feature = "hosted-service-ports")]
    async fn send_service(
        &self,
        packet: OutgoingPacket,
        authority: Arc<rusttier::ServiceReplyAuthority>,
    ) -> io::Result<()> {
        let send = self.send(packet);
        tokio::pin!(send);
        std::future::poll_fn(|cx| {
            authority
                .with_current(|| send.as_mut().poll(cx))
                .unwrap_or_else(|error| std::task::Poll::Ready(Err(error)))
        })
        .await
    }

    fn allow_path(&self, _peer: Option<NodeId>, socket: i64, _remote: SocketAddr) -> bool {
        socket == -1 || self.0.borrow().id == socket
    }

    fn accepts_received(&self, packet: &IncomingPacket) -> bool {
        self.allow_path(None, packet.socket, packet.remote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn switching_twice_cancels_pending_send_and_releases_retired_binding() {
        let (tx, mut rx) = watch::channel(Arc::new(1));
        let old = rx.borrow_and_update().clone();
        let weak = Arc::downgrade(&old);
        let (ready, stalled) = tokio::sync::oneshot::channel();
        let (_writable, resumed) = tokio::sync::oneshot::channel::<()>();
        let attempt = tokio::spawn(async move {
            send_current(rx, &old, async {
                ready.send(()).unwrap();
                resumed.await.unwrap();
                panic!("retired socket was used")
            })
            .await
        });
        stalled.await.unwrap();
        tx.send_replace(Arc::new(2));
        tx.send_replace(Arc::new(3));
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(1), attempt)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome.unwrap_err().kind(), io::ErrorKind::AddrNotAvailable);
        assert!(weak.upgrade().is_none());

        // Even if the watch notification was already consumed, identity must match.
        let mut rx = tx.subscribe();
        let current = rx.borrow_and_update().clone();
        let stale = Arc::new(3);
        assert!(
            send_current(rx.clone(), &stale, async { panic!("stale send") })
                .await
                .is_err()
        );
        send_current(rx, &current, async { Ok(()) }).await.unwrap();
    }
}
