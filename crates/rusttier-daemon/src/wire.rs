mod nat;
mod relay;
mod underlay;

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use route_manager::{AsyncRouteManager, RouteKind};
use rusttier::{
    IncomingPacket, NodeHandle, NodeId, OutgoingPacket, PathFamily, SocketInfo, WireTransport,
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::metrics::Traffic;
use crate::tap::TapStates;
pub use relay::RelaySettings;
use underlay::Underlay;
pub use underlay::{PeerPaths, UnderlayPolicy};

const INCOMING_CAPACITY: usize = 256;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Binding {
    index: u32,
    name: String,
    address: IpAddr,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SocketBinding {
    site: Binding,
    port: u16,
}

#[derive(Default)]
pub struct PortOptions {
    pub secondary: Option<u16>,
    pub mapped: Option<u16>,
}

#[derive(Clone, Copy)]
struct Ports {
    primary: u16,
    secondary: Option<u16>,
    mapped: Option<u16>,
}

impl Ports {
    fn select(primary: u16, options: PortOptions) -> io::Result<Self> {
        let primary = select_port(primary, &[options.secondary, options.mapped])?;
        let secondary = options
            .secondary
            .map(|port| select_port(port, &[Some(primary), options.mapped]))
            .transpose()?;
        let mapped = options
            .mapped
            .map(|port| select_port(port, &[Some(primary), secondary]))
            .transpose()?;
        Ok(Self {
            primary,
            secondary,
            mapped,
        })
    }

    fn all(self) -> impl Iterator<Item = u16> {
        [Some(self.primary), self.secondary, self.mapped]
            .into_iter()
            .flatten()
    }
}

fn select_port(configured: u16, excluded: &[Option<u16>]) -> io::Result<u16> {
    if configured != 0 {
        return Ok(configured);
    }
    for _ in 0..16 {
        let port = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?
            .local_addr()?
            .port();
        if !excluded.contains(&Some(port)) {
            return Ok(port);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "could not allocate a distinct UDP port",
    ))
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

type Bindings = Arc<RwLock<HashMap<SocketBinding, BoundSocket>>>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalEndpoints {
    pub listening: Vec<SocketAddr>,
    pub mapped: Option<SocketAddrV4>,
}

#[derive(Clone)]
pub struct TransportStatus {
    ports: Ports,
    pub relay: relay::RelayStatus,
    pub traffic: Arc<Traffic>,
    endpoints: watch::Receiver<LocalEndpoints>,
    underlay: Underlay,
}

impl TransportStatus {
    pub fn set_policy(&self, policy: UnderlayPolicy) {
        self.underlay.update(policy);
    }

    pub fn config(&self) -> serde_json::Value {
        let endpoints = self.endpoints.borrow();
        let listening: Vec<_> = endpoints
            .listening
            .iter()
            .map(|addr| format!("{}/{}", addr.ip(), addr.port()))
            .collect();
        let mapped = endpoints
            .mapped
            .map(|addr| format!("{}/{}", addr.ip(), addr.port()));
        serde_json::json!({
            "primaryPort": self.ports.primary,
            "secondaryPort": self.ports.secondary.unwrap_or(0),
            "tertiaryPort": self.ports.mapped.unwrap_or(0),
            "portMappingEnabled": self.ports.mapped.is_some(),
            "listeningOn": listening,
            "portMappedAddress": mapped,
            "allowTcpFallbackRelay": self.relay.settings.allowed,
            "forceTcpRelay": self.relay.settings.forced,
            "tcpFallbackRelay": self.relay.settings.option_value()
        })
    }
}

#[cfg(test)]
impl TransportStatus {
    pub fn test_fixture(port: u16) -> Self {
        Self {
            ports: Ports {
                primary: port,
                secondary: None,
                mapped: None,
            },
            relay: relay::RelayStatus::default(),
            traffic: Arc::default(),
            endpoints: watch::channel(LocalEndpoints::default()).1,
            underlay: Underlay::new(UnderlayPolicy::default(), TapStates::default()),
        }
    }
}

pub struct LinuxTransport {
    incoming: Mutex<mpsc::Receiver<Datagram>>,
    bindings: Bindings,
    relay: relay::Relay,
    underlay: Underlay,
    traffic: Arc<Traffic>,
}

pub struct Interfaces {
    ports: Ports,
    next_socket: i64,
    incoming: mpsc::Sender<Datagram>,
    bindings: Bindings,
    underlay: Underlay,
    force_tcp_relay: bool,
    published: watch::Sender<LocalEndpoints>,
    traffic: Arc<Traffic>,
}

impl Interfaces {
    pub fn bind(
        policy: UnderlayPolicy,
        port: u16,
        taps: TapStates,
        relay: RelaySettings,
        options: PortOptions,
    ) -> io::Result<(Self, LinuxTransport, TransportStatus)> {
        let ports = Ports::select(
            port,
            if relay.forced {
                PortOptions::default()
            } else {
                options
            },
        )?;
        let bindings = Bindings::default();
        let (incoming, datagrams) = mpsc::channel(INCOMING_CAPACITY);
        let (published, endpoints) = watch::channel(LocalEndpoints::default());
        let underlay = Underlay::new(policy, taps);
        let traffic = Arc::<Traffic>::default();
        let mut interfaces = Self {
            ports,
            next_socket: 0,
            incoming,
            bindings: bindings.clone(),
            underlay: underlay.clone(),
            force_tcp_relay: relay.forced,
            published,
            traffic: traffic.clone(),
        };
        match interfaces.refresh() {
            Err(error)
                if !underlay.policy().requires_binding()
                    && error.kind() == io::ErrorKind::AddrNotAvailable => {}
            result => result?,
        }
        if !relay.forced
            && underlay.policy().requires_binding()
            && bindings.read().unwrap().is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no usable underlay interface for the configured bind addresses",
            ));
        }
        let (relay, relay_status) = relay::Relay::start(
            relay,
            interfaces.incoming.clone(),
            underlay.clone(),
            traffic.clone(),
        );
        interfaces.published.send_replace(LocalEndpoints {
            listening: interfaces.endpoints(),
            mapped: None,
        });
        Ok((
            interfaces,
            LinuxTransport {
                incoming: Mutex::new(datagrams),
                bindings,
                relay,
                underlay: underlay.clone(),
                traffic: traffic.clone(),
            },
            TransportStatus {
                ports,
                relay: relay_status,
                traffic,
                endpoints,
                underlay,
            },
        ))
    }

    pub fn port(&self) -> u16 {
        self.ports.primary
    }

    pub async fn run(
        mut self,
        node: NodeHandle,
        identity: NodeId,
        mut stop: oneshot::Receiver<()>,
    ) {
        let mut poll = tokio::time::interval(Duration::from_secs(5));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut policy = self.underlay.subscribe();
        let mut published = None;
        let mut last_error = None;
        let mut routes = self
            .ports
            .mapped
            .and_then(|_| AsyncRouteManager::new().ok());
        let (mut mapper, mut mapping) = nat::Mapper::new(self.ports.mapped, identity);
        let mut mapping_updates = self.ports.mapped.is_some();
        loop {
            tokio::select! {
                _ = &mut stop => break,
                result = mapping.changed(), if mapping_updates => mapping_updates = result.is_ok(),
                _ = async { tokio::select! { _ = poll.tick() => {}, _ = policy.changed() => {} } } => {
                    let error = self.refresh().err().map(|error| error.to_string());
                    if error != last_error {
                        if let Some(error) = &error {
                            eprintln!("rusttierd could not refresh underlay interfaces: {error}");
                        }
                        last_error = error;
                    }
                    if let Some(routes) = &mut routes {
                        mapper.set_target(self.mapping_target(routes).await);
                    }
                }
            }
            let listening = self.endpoints();
            let mapped = mapper.endpoint(mapping.borrow_and_update().as_ref());
            let status = LocalEndpoints { listening, mapped };
            let current: Vec<_> = mapped
                .map(Into::into)
                .into_iter()
                .chain(status.listening.iter().copied())
                .collect();
            if published.as_ref() != Some(&current) {
                if node.set_local_endpoints(current.clone()).await.is_err() {
                    break;
                }
                published = Some(current);
            }
            self.published.send_if_modified(|previous| {
                if *previous == status {
                    return false;
                };
                *previous = status;
                true
            });
        }
        mapper.stop().await;
    }

    async fn mapping_target(&self, routes: &mut AsyncRouteManager) -> Option<nat::Target> {
        let port = self.ports.mapped?;
        let routes = routes.list().await.ok()?;
        let bindings = self.bindings.read().unwrap();
        routes
            .iter()
            .filter_map(|route| {
                if route.prefix() != 0
                    || route.table() != libc::RT_TABLE_MAIN
                    || route.kind() != RouteKind::Unicast
                {
                    return None;
                }
                let IpAddr::V4(gateway) = route.gateway()? else {
                    return None;
                };
                if !self.underlay.policy().allows_address(gateway.into()) {
                    return None;
                }
                let index = route.if_index()?;
                let preferred = route.pref_source();
                let site = bindings
                    .keys()
                    .filter_map(|binding| {
                        let site = &binding.site;
                        if binding.port == port && site.index == index && site.address.is_ipv4() {
                            Some(site)
                        } else {
                            None
                        }
                    })
                    .max_by_key(|site| {
                        let IpAddr::V4(address) = site.address else {
                            unreachable!()
                        };
                        let matching_bits =
                            (u32::from(address) ^ u32::from(gateway)).leading_zeros();
                        (Some(site.address) == preferred, matching_bits, address)
                    })?;
                let IpAddr::V4(local) = site.address else {
                    unreachable!()
                };
                Some((
                    (route.metric().unwrap_or_default(), index, gateway),
                    nat::Target {
                        gateway,
                        local: SocketAddrV4::new(local, port),
                        device: site.name.clone(),
                    },
                ))
            })
            .min_by_key(|(priority, _)| *priority)
            .map(|(_, target)| target)
    }

    fn endpoints(&self) -> Vec<SocketAddr> {
        self.bindings
            .read()
            .unwrap()
            .keys()
            .map(|binding| SocketAddr::new(binding.site.address, binding.port))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn refresh(&mut self) -> io::Result<()> {
        if self.force_tcp_relay {
            return Ok(());
        }
        let candidates = self.underlay.bindings()?;
        let mut bindings = self.bindings.write().unwrap();
        bindings.retain(|binding, socket| {
            candidates.contains(&binding.site) && !socket.reader.is_finished()
        });
        let mut last_error = None;
        for binding in candidates.into_iter().flat_map(|site| {
            self.ports.all().map(move |port| SocketBinding {
                site: site.clone(),
                port,
            })
        }) {
            if bindings.contains_key(&binding) {
                continue;
            }
            let socket = match bind_socket(&binding.site, binding.port) {
                Ok(socket) => Arc::new(socket),
                Err(error) => {
                    if binding.port == self.ports.primary {
                        last_error = Some(io::Error::new(
                            error.kind(),
                            format!(
                                "could not bind {} on {}: {error}",
                                SocketAddr::new(binding.site.address, binding.port),
                                binding.site.name,
                            ),
                        ));
                    }
                    continue;
                }
            };
            let id = self.next_socket;
            self.next_socket += 1;
            let reader = tokio::spawn(read_socket(
                socket.clone(),
                id,
                self.incoming.clone(),
                self.traffic.clone(),
            ));
            bindings.insert(binding, BoundSocket { id, socket, reader });
        }
        if !bindings
            .keys()
            .any(|binding| binding.port == self.ports.primary)
            && let Some(error) = last_error
        {
            return Err(error);
        }
        Ok(())
    }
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

async fn read_socket(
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
        if !self.underlay.policy().allows_address(packet.remote.ip()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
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
                binding.site.address.is_ipv4() == packet.remote.is_ipv4()
                    && (packet.socket == -1 || socket.id == packet.socket)
            })
            .map(|(_, socket)| socket.socket.clone())
            .collect();
        let mut result = Err(io::ErrorKind::NotConnected.into());
        for socket in sockets {
            let next = send_packet(&socket, &packet, &self.traffic).await;
            if result.is_err() {
                result = next;
            }
        }
        if relayed { Ok(()) } else { result }
    }

    fn allow_path(&self, peer: Option<NodeId>, _socket: i64, remote: SocketAddr) -> bool {
        self.underlay.policy().allows_peer(peer, remote.ip())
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

async fn send_packet(
    socket: &UdpSocket,
    packet: &OutgoingPacket,
    traffic: &Traffic,
) -> io::Result<()> {
    let options = SockRef::from(socket);
    let old_ttl = if packet.ttl > 0 && packet.remote.is_ipv4() {
        let old_ttl = options.ttl_v4()?;
        options.set_ttl_v4(packet.ttl)?;
        Some(old_ttl)
    } else {
        None
    };
    let result = socket.send_to(&packet.payload, packet.remote).await;
    if let Ok(length) = &result {
        traffic
            .udp_sent
            .fetch_add(*length as u64, Ordering::Relaxed);
    }
    if let Some(ttl) = old_ttl {
        options.set_ttl_v4(ttl)?;
    }
    if result? != packet.payload.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}
