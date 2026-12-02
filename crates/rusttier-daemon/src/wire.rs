mod relay;

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use getifaddrs::InterfaceFlags;
use rusttier::{IncomingPacket, NodeHandle, OutgoingPacket, WireTransport};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::tap::TapStates;
pub use relay::{RelaySettings, RelayStatus};

const INCOMING_CAPACITY: usize = 256;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Binding {
    index: u32,
    name: String,
    address: IpAddr,
}

struct BoundSocket {
    id: i64,
    socket: Arc<UdpSocket>,
    reader: JoinHandle<()>,
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct Datagram {
    id: i64,
    remote: SocketAddr,
    data: Vec<u8>,
}

type Bindings = Arc<RwLock<HashMap<Binding, BoundSocket>>>;

pub struct LinuxTransport {
    incoming: Mutex<mpsc::Receiver<Datagram>>,
    bindings: Bindings,
    relay: relay::Relay,
}

pub struct Interfaces {
    port: u16,
    address: IpAddr,
    next_socket: i64,
    incoming: mpsc::Sender<Datagram>,
    bindings: Bindings,
    taps: TapStates,
    force_tcp_relay: bool,
}

impl Interfaces {
    pub fn bind(
        address: IpAddr,
        port: u16,
        taps: TapStates,
        relay: RelaySettings,
    ) -> io::Result<(Self, LinuxTransport, RelayStatus)> {
        let port = if port == 0 {
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?
                .local_addr()?
                .port()
        } else {
            port
        };
        let bindings = Bindings::default();
        let (incoming, datagrams) = mpsc::channel(INCOMING_CAPACITY);
        let mut interfaces = Self {
            port,
            address,
            next_socket: 0,
            incoming,
            bindings: bindings.clone(),
            taps: taps.clone(),
            force_tcp_relay: relay.forced,
        };
        match interfaces.refresh() {
            Err(error)
                if address.is_unspecified() && error.kind() == io::ErrorKind::AddrNotAvailable => {}
            result => result?,
        }
        if !relay.forced && !address.is_unspecified() && bindings.read().unwrap().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no usable underlay interface for {address}"),
            ));
        }
        let (relay, status) =
            relay::Relay::start(relay, interfaces.incoming.clone(), address, taps);
        Ok((
            interfaces,
            LinuxTransport {
                incoming: Mutex::new(datagrams),
                bindings,
                relay,
            },
            status,
        ))
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub async fn run(mut self, node: NodeHandle) {
        let mut poll = tokio::time::interval(Duration::from_secs(5));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut published = None;
        let mut last_error = None;
        loop {
            poll.tick().await;
            let error = self.refresh().err().map(|error| error.to_string());
            if error != last_error {
                if let Some(error) = &error {
                    eprintln!("rusttierd could not refresh underlay interfaces: {error}");
                }
                last_error = error;
            }
            let current = self.endpoints();
            if published.as_ref() != Some(&current) {
                if node.set_local_endpoints(current.clone()).await.is_err() {
                    return;
                }
                published = Some(current);
            }
        }
    }

    fn endpoints(&self) -> Vec<SocketAddr> {
        self.bindings
            .read()
            .unwrap()
            .keys()
            .map(|binding| SocketAddr::new(binding.address, self.port))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn refresh(&mut self) -> io::Result<()> {
        if self.force_tcp_relay {
            return Ok(());
        }
        let candidates = candidates(self.address, &self.taps)?;
        let mut bindings = self.bindings.write().unwrap();
        bindings
            .retain(|binding, socket| candidates.contains(binding) && !socket.reader.is_finished());
        let mut last_error = None;
        for binding in candidates {
            if bindings.contains_key(&binding) {
                continue;
            }
            let socket = match bind_socket(&binding, self.port) {
                Ok(socket) => Arc::new(socket),
                Err(error) => {
                    last_error = Some(io::Error::new(
                        error.kind(),
                        format!(
                            "could not bind {} on {}: {error}",
                            SocketAddr::new(binding.address, self.port),
                            binding.name,
                        ),
                    ));
                    continue;
                }
            };
            let id = self.next_socket;
            self.next_socket += 1;
            let reader = tokio::spawn(read_socket(socket.clone(), id, self.incoming.clone()));
            bindings.insert(binding, BoundSocket { id, socket, reader });
        }
        if bindings.is_empty()
            && let Some(error) = last_error
        {
            return Err(error);
        }
        Ok(())
    }
}

fn candidates(address: IpAddr, taps: &TapStates) -> io::Result<BTreeSet<Binding>> {
    Ok(getifaddrs::getifaddrs()?
        .filter_map(|interface| {
            let ip = interface.address.ip_addr()?;
            let name = interface.name.split(':').next()?;
            let index = interface
                .index
                .or_else(|| getifaddrs::if_nametoindex(name).ok())?;
            if !interface.flags.contains(InterfaceFlags::UP)
                || taps.contains_interface(index)
                || name.starts_with("zt")
            {
                return None;
            }
            if address.is_unspecified() {
                if ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unspecified()
                    || matches!(ip, IpAddr::V4(ip) if ip.is_link_local())
                    || matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
                {
                    return None;
                }
            } else if ip != address {
                return None;
            }
            Some(Binding {
                index,
                name: name.to_owned(),
                address: ip,
            })
        })
        .collect())
}

fn bind_socket(binding: &Binding, port: u16) -> io::Result<UdpSocket> {
    let addr = SocketAddr::new(binding.address, port);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind_device(Some(binding.name.as_bytes()))?;
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

async fn read_socket(socket: Arc<UdpSocket>, id: i64, incoming: mpsc::Sender<Datagram>) {
    let mut buffer = vec![0; 65_536];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((length, remote)) => {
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
            if id != relay::SOCKET_ID {
                if !self
                    .bindings
                    .read()
                    .unwrap()
                    .values()
                    .any(|binding| binding.id == id)
                {
                    continue;
                }
                self.relay.record_direct(remote, data.len());
            }
            let dest = buffer
                .get_mut(..data.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            dest.copy_from_slice(&data);
            return Ok(IncomingPacket {
                socket: id,
                remote,
                length: data.len(),
            });
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }

    async fn send(&self, packet: OutgoingPacket) -> io::Result<()> {
        let relayed = self.relay.enqueue(&packet);
        if self.relay.forced() {
            return Ok(());
        }
        let sockets: Vec<_> = self
            .bindings
            .read()
            .unwrap()
            .iter()
            .filter(|(binding, socket)| {
                binding.address.is_ipv4() == packet.remote.is_ipv4()
                    && (packet.socket == -1 || socket.id == packet.socket)
            })
            .map(|(_, socket)| socket.socket.clone())
            .collect();
        let mut result = Err(io::ErrorKind::NotConnected.into());
        for socket in sockets {
            let next = send_packet(&socket, &packet).await;
            if result.is_err() {
                result = next;
            }
        }
        if relayed { Ok(()) } else { result }
    }
}

async fn send_packet(socket: &UdpSocket, packet: &OutgoingPacket) -> io::Result<()> {
    let options = SockRef::from(socket);
    let old_ttl = if packet.ttl > 0 && packet.remote.is_ipv4() {
        let old_ttl = options.ttl_v4()?;
        options.set_ttl_v4(packet.ttl)?;
        Some(old_ttl)
    } else {
        None
    };
    let result = socket.send_to(&packet.payload, packet.remote).await;
    if let Some(ttl) = old_ttl {
        options.set_ttl_v4(ttl)?;
    }
    if result? != packet.payload.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}
