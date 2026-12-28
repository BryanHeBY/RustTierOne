//! Bind physical sockets and send or receive UDP and relayed datagrams for the node runtime.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

use rusttier::{
    IncomingPacket, NodeId, OutgoingPacket, PathFamily, SocketInfo, WireTransport, receive_udp,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::metrics::Traffic;

use super::{Binding, SharedRelay, Underlay};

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
    id: i64,
    remote: SocketAddr,
    data: Vec<u8>,
    length: usize,
    recycle: Option<mpsc::Sender<Vec<u8>>>,
}

impl Datagram {
    pub(super) fn owned(id: i64, remote: SocketAddr, data: Vec<u8>) -> Self {
        Self {
            id,
            remote,
            length: data.len(),
            data,
            recycle: None,
        }
    }
}

impl Drop for Datagram {
    fn drop(&mut self) {
        if let Some(recycle) = &self.recycle {
            let _ = recycle.try_send(std::mem::take(&mut self.data));
        }
    }
}

#[derive(Default)]
pub(super) struct SocketTable {
    entries: HashMap<SocketBinding, BoundSocket>,
    by_id: HashMap<i64, SocketBinding>,
}

impl SocketTable {
    pub(super) fn entries(&self) -> &HashMap<SocketBinding, BoundSocket> {
        &self.entries
    }

    /// Publish the identity index together with the binding changes under the same write lock.
    pub(super) fn edit<T>(
        &mut self,
        edit: impl FnOnce(&mut HashMap<SocketBinding, BoundSocket>) -> T,
    ) -> T {
        let result = edit(&mut self.entries);
        self.by_id.clear();
        self.by_id.extend(
            self.entries
                .iter()
                .map(|(binding, socket)| (socket.id, binding.clone())),
        );
        result
    }

    pub(super) fn by_id(&self, id: i64) -> Option<(&SocketBinding, &BoundSocket)> {
        self.entries.get_key_value(self.by_id.get(&id)?)
    }
}

pub(super) type Bindings = Arc<RwLock<SocketTable>>;

pub struct DatagramTransport {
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
    rusttier::configure_udp_socket(&socket2::SockRef::from(&socket), addr.is_ipv6(), false);
    let index = NonZeroU32::new(binding.index).ok_or(io::ErrorKind::AddrNotAvailable)?;
    bind_egress(&socket, binding, index)?;
    socket
        .bind(&addr.into())
        .map_err(crate::session::mark_socket_bind_error)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn bind_egress(socket: &Socket, binding: &Binding, index: NonZeroU32) -> io::Result<()> {
    let bound = if binding.address.is_ipv4() {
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
    Ok(())
}

#[cfg(windows)]
pub(super) fn bind_egress(socket: &Socket, binding: &Binding, index: NonZeroU32) -> io::Result<()> {
    rusttier_windows::socket::reserve_exclusive_address(socket)?;
    rusttier_windows::socket::bind_egress_interface(socket, binding.address, index)
}

#[cfg(target_os = "macos")]
pub(super) fn bind_egress(socket: &Socket, binding: &Binding, index: NonZeroU32) -> io::Result<()> {
    if binding.address.is_ipv4() {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    }
}

pub(super) async fn read_socket(
    socket: Arc<UdpSocket>,
    id: i64,
    incoming: mpsc::Sender<Datagram>,
    traffic: Arc<Traffic>,
) {
    const DATAGRAM_SIZE: usize = 65_536;
    const SPARES: usize = 2;
    let (recycle, mut returned) = mpsc::channel(SPARES);
    let mut allocated = 0;
    let mut buffer = vec![0; DATAGRAM_SIZE];
    while let Ok((length, remote)) = receive_udp(&socket, &mut buffer).await {
        traffic
            .udp_received
            .fetch_add(length as u64, Ordering::Relaxed);
        match traffic.udp_input.reserve(&incoming) {
            Err(_) => break,
            Ok(None) => continue,
            Ok(Some(slot)) => {
                let spare = returned.try_recv().ok().or_else(|| {
                    (allocated < SPARES).then(|| {
                        allocated += 1;
                        vec![0; DATAGRAM_SIZE]
                    })
                });
                let datagram = match spare {
                    Some(spare) => Datagram {
                        id,
                        remote,
                        length,
                        data: std::mem::replace(&mut buffer, spare),
                        recycle: Some(recycle.clone()),
                    },
                    // Bound the number of full-size buffers per socket when the queue backs up.
                    None => Datagram::owned(id, remote, buffer[..length].to_vec()),
                };
                slot.send(datagram);
            }
        }
    }
}

impl WireTransport for DatagramTransport {
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<IncomingPacket> {
        let mut incoming = self.incoming.lock().await;
        while let Some(datagram) = incoming.recv().await {
            let Datagram {
                id, remote, length, ..
            } = datagram;
            if !self.underlay.policy().allows_address(remote.ip()) {
                continue;
            }
            let socket = {
                let relay = self.relay.read().unwrap();
                // The shared queue may still contain packets from retired sockets
                // or a relay generation superseded by a live reconfiguration.
                if id < 0 {
                    if relay.socket() != Some(id) {
                        continue;
                    }
                    id
                } else {
                    let bindings = self.bindings.read().unwrap();
                    if relay.forced()
                        || !bindings.by_id(id).is_some_and(|(binding, _)| {
                            self.underlay.policy().retains_binding(&binding.site)
                        })
                    {
                        continue;
                    }
                    relay.record_direct(remote, length);
                    id
                }
            };
            let dest = buffer.get_mut(..length).ok_or(io::ErrorKind::InvalidData)?;
            dest.copy_from_slice(&datagram.data[..length]);
            return Ok(IncomingPacket {
                socket,
                remote,
                length,
            });
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        self.send_datagram(packet, true).await
    }

    async fn send_direct(&self, packet: OutgoingPacket) -> io::Result<()> {
        self.send_datagram(packet, false).await
    }

    async fn send_group(&self, packets: Vec<OutgoingPacket>) -> io::Result<()> {
        if packets.is_empty() {
            return Ok(());
        }
        for packet in &packets {
            if !self.underlay.policy().allows_address(packet.remote.ip()) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        let (relayed, forced) = {
            let relay = self.relay.read().unwrap();
            let first = &packets[0];
            if first.socket < -1 && relay.socket() != Some(first.socket) {
                return Err(io::ErrorKind::NotConnected.into());
            }
            let relayed = relay.enqueue_group(&packets);
            (relayed, relay.forced())
        };
        if forced {
            return relayed;
        }
        let mut result = Ok(());
        for packet in packets {
            let next = self.send_direct(packet).await;
            if next.is_err() && result.is_ok() {
                result = next;
            }
        }
        if relayed.is_ok() { Ok(()) } else { result }
    }

    fn allow_path(&self, peer: Option<NodeId>, socket: i64, remote: SocketAddr) -> bool {
        (socket >= -1 || self.relay.read().unwrap().socket() == Some(socket))
            && self.underlay.allows_peer(peer, remote.ip())
    }

    fn path_hint(&self, peer: NodeId, family: PathFamily) -> Option<SocketAddr> {
        self.underlay.policy().path_hint(peer, family)
    }

    fn socket_info(&self, socket: u64) -> Option<SocketInfo> {
        let socket = i64::try_from(socket).ok()?;
        let bindings = self.bindings.read().unwrap();
        let (binding, _) = bindings.by_id(socket)?;
        Some(SocketInfo {
            interface: binding.site.name.clone(),
            local_port: binding.port,
        })
    }
}

impl DatagramTransport {
    async fn send_datagram(&self, packet: OutgoingPacket, can_relay: bool) -> io::Result<()> {
        if !self.underlay.policy().allows_address(packet.remote.ip()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (relayed, selected, candidates) = {
            let relay = self.relay.read().unwrap();
            if packet.socket < -1 && (!can_relay || relay.socket() != Some(packet.socket)) {
                return Err(io::ErrorKind::NotConnected.into());
            }
            let relayed = if can_relay {
                relay.enqueue(&packet)
            } else {
                Err(io::ErrorKind::NotConnected.into())
            };
            if relay.forced() {
                return relayed;
            }
            let bindings = self.bindings.read().unwrap();
            let policy = self.underlay.policy();
            let can_send = |binding: &SocketBinding| {
                binding.site.address.is_ipv4() == packet.remote.is_ipv4()
                    && policy.retains_binding(&binding.site)
            };
            if packet.socket < 0 {
                let candidates: Vec<_> = bindings
                    .entries()
                    .iter()
                    .filter(|(binding, _)| can_send(binding))
                    .map(|(_, socket)| socket.socket.clone())
                    .collect();
                (relayed, None, candidates)
            } else {
                let selected = bindings
                    .by_id(packet.socket)
                    .filter(|(binding, _)| can_send(binding))
                    .map(|(_, socket)| socket.socket.clone());
                (relayed, selected, Vec::new())
            }
        };
        let mut result = Err(io::ErrorKind::NotConnected.into());
        for socket in selected.into_iter().chain(candidates) {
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
        if relayed.is_ok() { Ok(()) } else { result }
    }
}
