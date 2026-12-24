//! Adapt an already protected host socket and reject retired socket generations.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    os::fd::{BorrowedFd, OwnedFd, RawFd},
    sync::Arc,
};

use rusttier::{IncomingPacket, NodeId, OutgoingPacket, WireTransport, receive_udp};
use socket2::{Protocol, SockRef, Type};
use tokio::{net::UdpSocket, sync::watch};

pub(super) struct Binding {
    pub(super) generation: i64,
    socket: Option<UdpSocket>,
    dual_stack: bool,
}

/// A validated host socket which has not had its shared flags changed yet.
pub(super) struct PendingUdp {
    socket: std::net::UdpSocket,
    pub(super) local: SocketAddr,
    dual_stack: bool,
}

impl Binding {
    pub(super) fn offline(generation: i64) -> Self {
        Self {
            generation,
            socket: None,
            dual_stack: false,
        }
    }
    pub(super) fn local_address(&self) -> io::Result<Option<SocketAddr>> {
        self.socket.as_ref().map(UdpSocket::local_addr).transpose()
    }
}

impl PendingUdp {
    /// The host guarantees the descriptor is live and remains open during this call.
    pub(super) unsafe fn from_fd(fd: RawFd) -> io::Result<Self> {
        // SAFETY: The host has lent us a live descriptor for duplication.
        let fd = unsafe { duplicate(fd, Type::DGRAM, Protocol::UDP) }?;
        let socket = std::net::UdpSocket::from(fd);
        let local = socket.local_addr()?;
        if local.port() == 0 || socket.peer_addr().is_ok() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let dual_stack = local.is_ipv6() && !SockRef::from(&socket).only_v6()?;
        Ok(Self {
            socket,
            local,
            dual_stack,
        })
    }

    pub(super) fn register(self, generation: i64) -> io::Result<Binding> {
        self.socket.set_nonblocking(true)?;
        rusttier::configure_udp_socket(
            &SockRef::from(&self.socket),
            self.local.is_ipv6(),
            self.dual_stack,
        );
        Ok(Binding {
            generation,
            socket: Some(UdpSocket::from_std(self.socket)?),
            dual_stack: self.dual_stack,
        })
    }
}

/// The descriptor belongs to the caller. The returned FD owns a duplicate.
pub(super) unsafe fn duplicate(
    fd: RawFd,
    socket_type: Type,
    protocol: Protocol,
) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: The host guarantees this is a live descriptor for this call.
    let owned = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
    let socket = SockRef::from(&owned);
    if socket.r#type()? != socket_type || socket.protocol()? != Some(protocol) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(owned)
}

pub(super) struct Underlay(pub(super) watch::Receiver<Arc<Binding>>);

impl WireTransport for Underlay {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let mut bindings = self.0.clone();
        loop {
            let current = bindings.borrow_and_update().clone();
            tokio::select! {
                biased;
                result = bindings.changed() => result.map_err(|_| io::ErrorKind::BrokenPipe)?,
                result = async {
                    match &current.socket {
                        Some(socket) => receive_udp(socket, buffer).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let (length, remote) = result?;
                    if bindings.borrow().generation != current.generation {
                        continue;
                    }
                    return Ok(IncomingPacket {
                        socket: current.generation,
                        remote: match remote {
                            SocketAddr::V6(address) if let Some(mapped) = address.ip().to_ipv4_mapped() =>
                                (mapped, address.port()).into(),
                            _ => remote,
                        },
                        length,
                    });
                }
            }
        }
    }

    async fn send(&self, mut packet: OutgoingPacket) -> io::Result<()> {
        let mut bindings = self.0.clone();
        let current = bindings.borrow_and_update().clone();
        let socket = current.socket.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        if packet.socket != -1 && packet.socket != current.generation {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        if current.dual_stack
            && let IpAddr::V4(address) = packet.remote.ip()
        {
            packet.remote = (address.to_ipv6_mapped(), packet.remote.port()).into();
        }
        tokio::select! {
            biased;
            _ = bindings.changed() => Err(io::ErrorKind::AddrNotAvailable.into()),
            result = packet.send_udp(socket) => result,
        }
    }

    async fn send_direct(&self, packet: OutgoingPacket) -> io::Result<()> {
        self.send(packet).await
    }

    fn allow_path(&self, _peer: Option<NodeId>, socket: i64, _: SocketAddr) -> bool {
        let current = self.0.borrow();
        current.socket.is_some() && (socket == -1 || socket == current.generation)
    }

    fn accepts_received(&self, packet: &IncomingPacket) -> bool {
        self.allow_path(None, packet.socket, packet.remote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::fd::AsRawFd, time::Duration};

    #[tokio::test]
    async fn replacing_a_binding_ignores_old_reads_and_sends() {
        let open = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let old = open();
        let new = open();
        let peer = open();
        // SAFETY: These descriptors remain open for their respective duplicates.
        let first = unsafe { PendingUdp::from_fd(old.as_raw_fd()) }
            .unwrap()
            .register(1)
            .unwrap();
        let second = unsafe { PendingUdp::from_fd(new.as_raw_fd()) }
            .unwrap()
            .register(2)
            .unwrap();
        let (binding, receiver) = watch::channel(Arc::new(first));
        let transport = Underlay(receiver);
        let queued_diagnostic = transport.send_direct(OutgoingPacket {
            socket: 1,
            remote: peer.local_addr().unwrap(),
            payload: b"old diagnostic".to_vec(),
            ttl: 0,
        });
        let mut buffer = [0; 16];
        let receive = async {
            tokio::time::timeout(Duration::from_secs(1), transport.receive(&mut buffer)).await
        };
        let switch = async {
            tokio::task::yield_now().await;
            binding.send_replace(Arc::new(second));
            peer.send_to(b"old", old.local_addr().unwrap()).unwrap();
            peer.send_to(b"new", new.local_addr().unwrap()).unwrap();
        };
        let (result, ()) = tokio::join!(receive, switch);
        let result = result.unwrap().unwrap();
        assert_eq!(result.socket, 2);
        assert_eq!(&buffer[..result.length], b"new");
        assert!(!transport.allow_path(None, 1, result.remote));
        assert!(!transport.accepts_received(&IncomingPacket {
            socket: 1,
            ..result
        }));
        assert_eq!(
            transport
                .send(OutgoingPacket {
                    socket: 1,
                    remote: result.remote,
                    payload: b"old".to_vec(),
                    ttl: 0,
                })
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrNotAvailable,
        );
        assert_eq!(
            queued_diagnostic.await.unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable,
        );
        peer.set_nonblocking(true).unwrap();
        assert_eq!(
            peer.recv(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
