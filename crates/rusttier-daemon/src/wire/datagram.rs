//! Bind physical sockets and send or receive UDP and relayed datagrams for the node runtime.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

use rusttier::{IncomingPacket, NodeId, OutgoingPacket, PathFamily, SocketInfo, WireTransport};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::metrics::Traffic;

use super::{Binding, SharedRelay, Underlay, relay};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct SocketBinding {
    pub(super) site: Binding,
    pub(super) port: u16,
}

pub(super) struct BoundSocket {
    pub(super) id: i64,
    pub(super) socket: Arc<UdpSocket>,
    pub(super) reader: JoinHandle<()>,
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

pub(super) struct Datagram {
    pub(super) id: i64,
    pub(super) remote: SocketAddr,
    pub(super) data: Vec<u8>,
}

pub(super) type Bindings = Arc<RwLock<HashMap<SocketBinding, BoundSocket>>>;

pub struct LinuxTransport {
    pub(super) incoming: Mutex<mpsc::Receiver<Datagram>>,
    pub(super) bindings: Bindings,
    pub(super) relay: SharedRelay,
    pub(super) underlay: Underlay,
    pub(super) traffic: Arc<Traffic>,
}

pub(super) fn bind_socket(binding: &Binding, port: u16) -> io::Result<UdpSocket> {
    let addr = SocketAddr::new(binding.address, port);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    let index = NonZeroU32::new(binding.index).ok_or(io::ErrorKind::AddrNotAvailable)?;
    let bound = if addr.is_ipv4() {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    };
    // Older kernels only support device names. Check the index again
    // so a same-name replacement cannot bind this socket to another interface.
    match bound {
        Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {
            socket.bind_device(Some(binding.name.as_bytes()))?;
            if getifaddrs::if_nametoindex(&binding.name)? != binding.index {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
        }
        result => result?,
    }
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

pub(super) async fn read_socket(
    socket: Arc<UdpSocket>,
    id: i64,
    incoming: mpsc::Sender<Datagram>,
    traffic: Arc<Traffic>,
) {
    let mut buffer = vec![0; 65_536];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((length, remote)) => {
                traffic
                    .udp_received
                    .fetch_add(length as u64, Ordering::Relaxed);
                if let Ok(slot) = incoming.try_reserve() {
                    slot.send(Datagram {
                        id,
                        remote,
                        data: buffer[..length].to_vec(),
                    });
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
}

impl WireTransport for LinuxTransport {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let mut incoming = self.incoming.lock().await;
        while let Some(Datagram { id, remote, data }) = incoming.recv().await {
            if !self.underlay.policy().allows_address(remote.ip()) {
                continue;
            }
            let socket = {
                let relay = self.relay.read().unwrap();
                // The shared queue may still contain packets from retired sockets
                // or a relay generation superseded by a live reconfiguration.
                if id < 0 {
                    if !relay.settings.allowed || id != relay.id {
                        continue;
                    }
                    relay::SOCKET_ID
                } else {
                    if relay.forced()
                        || !self
                            .bindings
                            .read()
                            .unwrap()
                            .values()
                            .any(|binding| binding.id == id)
                    {
                        continue;
                    }
                    relay.record_direct(remote, data.len());
                    id
                }
            };
            let dest = buffer
                .get_mut(..data.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            dest.copy_from_slice(&data);
            return Ok(IncomingPacket {
                socket,
                remote,
                length: data.len(),
            });
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        if !self.underlay.policy().allows_address(packet.remote.ip()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (relayed, sockets) = {
            let relay = self.relay.read().unwrap();
            let relayed = relay.enqueue(&packet);
            if relay.forced() {
                return Ok(());
            }
            let sockets: Vec<_> = self
                .bindings
                .read()
                .unwrap()
                .iter()
                .filter(|(binding, socket)| {
                    binding.site.address.is_ipv4() == packet.remote.is_ipv4()
                        && (packet.socket == -1 || socket.id == packet.socket)
                })
                .map(|(_, socket)| socket.socket.clone())
                .collect();
            (relayed, sockets)
        };
        let mut result = Err(io::ErrorKind::NotConnected.into());
        for socket in sockets {
            let next = packet.send_udp(&socket).await;
            if next.is_ok() {
                self.traffic
                    .udp_sent
                    .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
            }
            if result.is_err() {
                result = next;
            }
        }
        if relayed { Ok(()) } else { result }
    }

    fn allow_path(&self, peer: Option<NodeId>, _socket: i64, remote: SocketAddr) -> bool {
        self.underlay.allows_peer(peer, remote.ip())
    }

    fn path_hint(&self, peer: NodeId, family: PathFamily) -> Option<SocketAddr> {
        self.underlay.policy().path_hint(peer, family)
    }

    fn socket_info(&self, socket: u64) -> Option<SocketInfo> {
        let socket = i64::try_from(socket).ok()?;
        let bindings = self.bindings.read().unwrap();
        let (binding, _) = bindings.iter().find(|(_, bound)| bound.id == socket)?;
        Some(SocketInfo {
            interface: binding.site.name.clone(),
            local_port: binding.port,
        })
    }
}
