//! Manage the standalone node's UDP underlay, TCP fallback, and published transport state.

mod datagram;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod interfaces;
#[cfg(any(windows, target_os = "macos"))]
#[path = "wire/poll_interfaces.rs"]
mod interfaces;
#[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
mod moon_udp;
mod nat;
mod ports;
mod relay;
mod status;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod topology;
mod underlay;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::pending;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

#[cfg(any(target_os = "macos", windows))]
use route_manager::AsyncRouteManager;
use rusttier::{NodeHandle, NodeId};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::metrics::Traffic;
use datagram::{Bindings, BoundSocket, Datagram, SocketBinding, bind_socket, read_socket};
use ports::{Ports, SecondaryRecovery};
use status::PublishedTransport;

pub use datagram::DatagramTransport;
#[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
pub(crate) use moon_udp::MoonUdpBinding;
pub use ports::{PortOptions, TransportOptions};
pub use relay::RelaySettings;
pub use status::TransportStatus;
pub(crate) use underlay::Underlay;
pub use underlay::{PeerPaths, UnderlayPolicy};

const INCOMING_CAPACITY: usize = 256;
const INTERFACE_POLL_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "linux", target_os = "android"))]
const ROUTE_DEBOUNCE: Duration = Duration::from_millis(150);
const RESUME_DELAY: Duration = Duration::from_secs(10);

pub(super) fn is_transient_interface_error(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.kind() == io::ErrorKind::AddrNotAvailable
            || matches!(
                error.raw_os_error(),
                Some(
                    libc::EADDRNOTAVAIL
                        | libc::ENODEV
                        | libc::ENETDOWN
                        | libc::ENETUNREACH
                        | libc::ENXIO
                )
            )
    }
    #[cfg(not(unix))]
    {
        error.kind() == io::ErrorKind::AddrNotAvailable
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Binding {
    index: u32,
    name: String,
    address: IpAddr,
}

type SharedRelay = Arc<RwLock<relay::Relay>>;

#[cfg(feature = "moon-endpoints")]
pub(crate) struct MoonTcpBinding(Option<Binding>);

#[cfg(feature = "moon-endpoints")]
impl MoonTcpBinding {
    pub(crate) fn is_usable(
        &self,
        underlay: &Underlay,
        remote: SocketAddr,
        current_bindings: Option<&BTreeSet<Binding>>,
    ) -> bool {
        if !underlay.allows_peer(None, remote.ip())
            || !underlay.policy().allows_relay(remote, self.0.as_ref())
        {
            return false;
        }
        if let Some(binding) = &self.0 {
            if current_bindings.is_some_and(|bindings| !bindings.contains(binding)) {
                return false;
            }
            if !underlay.allows_active_binding(binding, remote) {
                return false;
            }
        }
        true
    }
}

#[cfg(feature = "moon-endpoints")]
pub(crate) async fn connect_moon_tcp(
    remote: SocketAddr,
    underlay: &Underlay,
) -> io::Result<(tokio::net::TcpStream, MoonTcpBinding)> {
    if !underlay.allows_peer(None, remote.ip()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (stream, binding) = relay::connect(remote, underlay).await?;
    Ok((stream, MoonTcpBinding(binding)))
}

pub struct Interfaces {
    ports: Ports,
    next_socket: i64,
    incoming: mpsc::Sender<Datagram>,
    bindings: Bindings,
    underlay: Underlay,
    relay: SharedRelay,
    monitor: Option<interfaces::Monitor>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    route_monitor: Option<interfaces::RouteMonitor>,
    options: TransportOptions,
    requested: watch::Receiver<TransportOptions>,
    published: watch::Sender<PublishedTransport>,
    traffic: Arc<Traffic>,
}

impl Interfaces {
    pub fn bind(
        underlay: Underlay,
        port: u16,
        options: TransportOptions,
    ) -> io::Result<(Self, DatagramTransport, TransportStatus)> {
        let ports = Ports::select(port, options.ports)?;
        let bindings = Bindings::default();
        let (incoming, datagrams) = mpsc::channel(INCOMING_CAPACITY);
        let (published, status) = watch::channel(PublishedTransport {
            ports: ports.active(options.relay.forced),
            relay: options.relay,
            listening: Vec::new(),
            mapped: None,
        });
        let (desired, requested) = watch::channel(options);
        let traffic = Arc::<Traffic>::default();
        let relay = Arc::new(RwLock::new(relay::Relay::start(
            options.relay,
            incoming.clone(),
            underlay.clone(),
            traffic.clone(),
            None,
        )));
        let mut interfaces = Self {
            ports,
            next_socket: 0,
            incoming,
            bindings: bindings.clone(),
            underlay: underlay.clone(),
            relay: relay.clone(),
            monitor: interfaces::Monitor::new()
                .inspect_err(|error| {
                    eprintln!("rusttier-one could not monitor underlay changes: {error}")
                })
                .ok(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            route_monitor: interfaces::RouteMonitor::new()
                .inspect_err(|error| {
                    eprintln!("rusttier-one could not monitor routing changes: {error}")
                })
                .ok(),
            options,
            requested,
            published,
            traffic: traffic.clone(),
        };
        match interfaces.refresh(ports, options.relay.forced, false) {
            // A configured address can arrive after startup (DHCP/DAD) or an
            // interface can vanish mid-bind on mobile networks.
            Err(error) if is_transient_interface_error(&error) => {}
            result => result?,
        }
        interfaces
            .published
            .send_modify(|status| status.listening = interfaces.endpoints());
        Ok((
            interfaces,
            DatagramTransport {
                incoming: Mutex::new(datagrams),
                bindings: bindings.clone(),
                relay: relay.clone(),
                underlay: underlay.clone(),
                traffic: traffic.clone(),
            },
            TransportStatus {
                #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
                bindings: Arc::downgrade(&bindings),
                relay,
                traffic,
                published: status,
                underlay,
                desired,
            },
        ))
    }

    pub async fn run(
        mut self,
        node: NodeHandle,
        identity: NodeId,
        mapping_journal: std::path::PathBuf,
        mut stop: oneshot::Receiver<()>,
    ) {
        let mut poll = tokio::time::interval(INTERFACE_POLL_INTERVAL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut recovery = SecondaryRecovery::new(Instant::now());
        let mut policy = self.underlay.subscribe();
        let mut published = None;
        let mut advertised_sockets = self.socket_ids(None);
        let mut previous_relay = None;
        let mut last_error = None;
        #[cfg(any(target_os = "macos", windows))]
        let mut routes = None;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let mut route_refresh_at: Option<Instant> = None;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let mut topology_changed_once = {
            let changed = self.refresh_topology().await;
            if changed {
                let _ = self.apply_requested();
            }
            changed
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let mut topology_changed_once = false;
        let mut mapping_expiry = None;
        let (mapper, mut mapping) = nat::Mapper::new(identity, mapping_journal);
        loop {
            let mut policy_changed = std::mem::take(&mut topology_changed_once);
            let mut refresh_topology_now = false;
            let change = tokio::select! {
                _ = &mut stop => break,
                result = mapping.changed() => { if result.is_err() { break; } None },
                _ = async {
                    match mapping_expiry {
                        Some(expiry) => tokio::time::sleep_until(expiry).await,
                        None => pending().await,
                    }
                } => None,
                _ = poll.tick() => {
                    refresh_topology_now = true;
                    Some((interfaces::Changes::default(), true))
                },
                Ok(()) = policy.changed() => {
                    policy_changed = true;
                    Some((interfaces::Changes::default(), false))
                },
                Ok(()) = self.requested.changed() => Some((interfaces::Changes::default(), false)),
                event = async {
                    match self.monitor.as_mut() {
                        Some(monitor) => monitor.changed().await,
                        None => pending().await,
                    }
                } => {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if route_refresh_at.is_none() {
                        route_refresh_at = Some(Instant::now() + ROUTE_DEBOUNCE);
                    }
                    match event {
                        Ok(changes) => Some((changes, false)),
                        Err(error) => {
                            eprintln!("rusttier-one underlay monitor stopped: {error}");
                            self.monitor = None;
                            Some((interfaces::Changes::default(), false))
                        }
                    }
                }
                event = async {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    {
                        match self.route_monitor.as_mut() {
                            Some(monitor) => monitor.changed().await,
                            None => pending().await,
                        }
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    {
                        pending::<io::Result<()>>().await
                    }
                } => {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    match event {
                        Ok(()) => {
                            // A gateway or rule can change without changing any socket
                            // or the set of preferred interfaces.
                            #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
                            self.underlay.moon_udp_changed();
                            if route_refresh_at.is_none() {
                                route_refresh_at = Some(Instant::now() + ROUTE_DEBOUNCE);
                            }
                        }
                        Err(error) => {
                            eprintln!("rusttier-one route monitor stopped: {error}");
                            self.route_monitor = None;
                        }
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    let _ = event;
                    None
                }
                _ = async {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    {
                        match route_refresh_at {
                            Some(deadline) => tokio::time::sleep_until(deadline).await,
                            None => pending().await,
                        }
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    {
                        pending::<()>().await
                    }
                } => {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    {
                        route_refresh_at = None;
                        refresh_topology_now = true;
                    }
                    None
                }
            };
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let topology_updated = if refresh_topology_now {
                route_refresh_at = None;
                self.refresh_topology().await
            } else {
                false
            };
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let topology_updated = {
                let _ = refresh_topology_now;
                false
            };
            if topology_updated {
                policy_changed = true;
            }
            let effective_change = change
                .or_else(|| topology_updated.then_some((interfaces::Changes::default(), false)));
            if let Some((change, periodic)) = effective_change {
                self.invalidate(&change).await;
                if !topology_updated && (!periodic || !change.is_empty()) {
                    self.underlay.interfaces_changed();
                }
                let was_automatic = self.options.automatic_secondary();
                let mut result = self.apply_requested();
                let automatic = self.options.automatic_secondary();
                let now = Instant::now();
                if automatic != was_automatic {
                    recovery = SecondaryRecovery::new(now);
                }
                if periodic {
                    let resumed = self.relay.read().unwrap().poll(now, SystemTime::now());
                    #[cfg(all(feature = "moon-endpoints", feature = "peer-speed-test"))]
                    if resumed {
                        self.underlay.moon_udp_changed();
                    }
                    let online = if automatic && result.is_ok() {
                        match node.is_online().await {
                            Ok(online) => online,
                            Err(_) => break,
                        }
                    } else {
                        true
                    };
                    if recovery.poll(now, online, resumed)
                        && !self.bindings.read().unwrap().entries().is_empty()
                    {
                        recovery.defer(now);
                        result = self.rotate_secondary();
                    }
                }
                let error = result.err().map(|error| error.to_string());
                if error != last_error {
                    if let Some(error) = &error {
                        eprintln!("rusttier-one could not refresh underlay interfaces: {error}");
                    }
                    last_error = error;
                }
                if self.ports.mapped.is_some() && !self.options.relay.forced {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    mapper.set_target(self.mapping_target().await);
                    #[cfg(any(target_os = "macos", windows))]
                    {
                        if routes.is_none() {
                            routes = AsyncRouteManager::new().ok();
                        }
                        if let Some(routes) = &mut routes {
                            mapper.set_target(self.mapping_target(routes).await);
                        }
                    }
                } else {
                    mapper.set_target(None);
                }
            }
            let listening = self.endpoints();
            let mapped = mapper.endpoint(mapping.borrow_and_update().as_ref());
            mapping_expiry = mapped.map(|endpoint| endpoint.expiry);
            let status = PublishedTransport {
                ports: self.ports.active(self.options.relay.forced),
                relay: self.options.relay,
                listening,
                mapped,
            };
            let current: Vec<_> = mapped
                .map(|endpoint| endpoint.address.into())
                .into_iter()
                .chain(status.listening.iter().copied())
                .collect();
            let relay_socket = self.relay.read().unwrap().socket();
            let sockets = self.socket_ids(relay_socket);
            let retired: Vec<_> = advertised_sockets.difference(&sockets).copied().collect();
            advertised_sockets = sockets;
            if policy_changed
                || previous_relay != relay_socket
                || published.as_ref() != Some(&current)
                || !retired.is_empty()
            {
                let mut endpoints = current.clone();
                if relay_socket.is_some() {
                    // Loopback signals IPv4 reachability for peer reprobes
                    // without advertising the proxy as a local endpoint.
                    endpoints.push((std::net::Ipv4Addr::LOCALHOST, 0).into());
                }
                if node
                    .update_wire_endpoints(endpoints, retired)
                    .await
                    .is_err()
                {
                    break;
                }
                published = Some(current);
                previous_relay = relay_socket;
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

    fn apply_requested(&mut self) -> io::Result<()> {
        let next = *self.requested.borrow_and_update();
        if next == self.options {
            return self.refresh(self.ports, self.options.relay.forced, false);
        }
        // An automatic port that was released in forced mode may have been taken by another process.
        let reusable = self
            .ports
            .active(self.options.relay.forced && !next.relay.forced);
        let reconfigure = reusable.reconfigure(next.ports);
        let ports = match reconfigure {
            Ok(ports) => ports,
            Err(error) => {
                let _ = self.refresh(self.ports, self.options.relay.forced, false);
                return Err(error);
            }
        };
        let handle = self.relay.clone();
        let mut relay = handle.write().unwrap();
        let strict = self.ports != ports || self.options.relay.forced;
        self.refresh(ports, next.relay.forced, strict)?;
        if next.relay != self.options.relay {
            *relay = relay::Relay::start(
                next.relay,
                self.incoming.clone(),
                self.underlay.clone(),
                self.traffic.clone(),
                Some(&relay),
            );
        }
        self.ports = ports;
        self.options = next;
        Ok(())
    }

    fn rotate_secondary(&mut self) -> io::Result<()> {
        let next = self.ports.reallocate_secondary()?;
        self.refresh(next, false, true)?;
        self.ports = next;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn refresh_topology(&self) -> bool {
        let ignored_tables = self.underlay.ignored_route_tables();
        let ignored_ifaces = self.underlay.ignored_route_ifaces();
        match topology::read_routing_topology(&ignored_tables, &ignored_ifaces).await {
            Ok(next) => self.underlay.update_topology(next),
            Err(error) => {
                eprintln!("rusttier-one could not inspect routing tables: {error}");
                false
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn mapping_target(&self) -> Option<nat::Target> {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteType};

        let port = self.ports.mapped?;
        let routes = rusttier_linux::netlink::dump_routes().await.ok()?;
        let bindings = self.bindings.read().unwrap();
        routes
            .iter()
            .filter_map(|route| {
                if route.header.address_family != AddressFamily::Inet
                    || route.header.destination_prefix_length != 0
                    || route.header.kind != RouteType::Unicast
                {
                    return None;
                }
                let table = route
                    .attributes
                    .iter()
                    .find_map(|attr| match attr {
                        RouteAttribute::Table(table) => Some(*table),
                        _ => None,
                    })
                    .unwrap_or_else(|| u32::from(route.header.table));
                if table != u32::from(libc::RT_TABLE_MAIN) {
                    return None;
                }
                let gateway = route.attributes.iter().find_map(|attr| match attr {
                    RouteAttribute::Gateway(RouteAddress::Inet(ip)) => Some(*ip),
                    _ => None,
                })?;
                if !self.underlay.policy().allows_address(gateway.into()) {
                    return None;
                }
                let index = route.attributes.iter().find_map(|attr| match attr {
                    RouteAttribute::Oif(index) => Some(*index),
                    _ => None,
                })?;
                let preferred = route.attributes.iter().find_map(|attr| match attr {
                    RouteAttribute::PrefSource(RouteAddress::Inet(ip)) => Some(IpAddr::V4(*ip)),
                    _ => None,
                });
                let (site, socket_id) = bindings
                    .entries()
                    .iter()
                    .filter_map(|(binding, socket)| {
                        let site = &binding.site;
                        if binding.port == port && site.index == index && site.address.is_ipv4() {
                            Some((site, socket.id))
                        } else {
                            None
                        }
                    })
                    .max_by_key(|(site, _)| {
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
                let priority = route
                    .attributes
                    .iter()
                    .find_map(|attr| match attr {
                        RouteAttribute::Priority(metric) => Some(*metric),
                        _ => None,
                    })
                    .unwrap_or_default();
                Some((
                    (priority, index, gateway),
                    nat::Target {
                        gateway,
                        local: SocketAddrV4::new(local, port),
                        device: site.name.clone(),
                        socket_id,
                    },
                ))
            })
            .min_by_key(|(priority, _)| *priority)
            .map(|(_, target)| target)
    }

    #[cfg(any(target_os = "macos", windows))]
    async fn mapping_target(&self, routes: &mut AsyncRouteManager) -> Option<nat::Target> {
        let port = self.ports.mapped?;
        let routes = routes.list().await.ok()?;
        let bindings = self.bindings.read().unwrap();
        routes
            .iter()
            .filter_map(|route| {
                if route.prefix() != 0 {
                    return None;
                }
                let IpAddr::V4(gateway) = route.gateway()? else {
                    return None;
                };
                if !self.underlay.policy().allows_address(gateway.into()) {
                    return None;
                }
                let index = route.if_index()?;
                let preferred: Option<IpAddr> = None;
                let (site, socket_id) = bindings
                    .entries()
                    .iter()
                    .filter_map(|(binding, socket)| {
                        let site = &binding.site;
                        if binding.port == port && site.index == index && site.address.is_ipv4() {
                            Some((site, socket.id))
                        } else {
                            None
                        }
                    })
                    .max_by_key(|(site, _)| {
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
                #[cfg(not(target_os = "macos"))]
                let priority = route.metric().unwrap_or_default();
                #[cfg(target_os = "macos")]
                let priority = u32::from(route.if_scope());
                Some((
                    (priority, index, gateway),
                    nat::Target {
                        gateway,
                        local: SocketAddrV4::new(local, port),
                        index,
                        socket_id,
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
            .entries()
            .keys()
            .map(|binding| SocketAddr::new(binding.site.address, binding.port))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn socket_ids(&self, relay_socket: Option<i64>) -> BTreeSet<i64> {
        self.bindings
            .read()
            .unwrap()
            .entries()
            .values()
            .map(|binding| binding.id)
            .chain(relay_socket)
            .collect()
    }

    async fn invalidate(&self, changes: &interfaces::Changes) {
        let retired: Vec<_> = self.bindings.write().unwrap().edit(|bindings| {
            bindings
                .extract_if(|binding, _| changes.invalidates(&binding.site))
                .map(|(_, socket)| socket)
                .collect()
        });
        for mut socket in retired {
            socket.reader.abort();
            let _ = (&mut socket.reader).await;
        }
    }

    fn refresh(&mut self, ports: Ports, forced: bool, strict: bool) -> io::Result<()> {
        if forced {
            let retired: Vec<BoundSocket> = self
                .bindings
                .write()
                .unwrap()
                .edit(|bindings| bindings.drain().map(|(_, socket)| socket).collect());
            drop(retired);
            return Ok(());
        }
        let candidates = match self.underlay.bindings() {
            Ok(candidates) => candidates,
            Err(error) => {
                let policy = self.underlay.policy();
                let retired: Vec<BoundSocket> = self.bindings.write().unwrap().edit(|bindings| {
                    bindings
                        .extract_if(|binding, _| !policy.retains_binding(&binding.site))
                        .map(|(_, socket)| socket)
                        .collect()
                });
                drop(retired);
                return Err(error);
            }
        };
        let (existing, mut retired): (HashSet<SocketBinding>, Vec<BoundSocket>) =
            self.bindings.write().unwrap().edit(|bindings| {
                let retired = bindings
                    .extract_if(|binding, socket| {
                        socket.reader.is_finished() || !candidates.contains(&binding.site)
                    })
                    .map(|(_, socket)| socket)
                    .collect();
                let existing = bindings.keys().cloned().collect();
                (existing, retired)
            });
        // Bind new sockets outside the bindings lock so concurrent TX/RX lookups never stall.
        let mut staged = HashMap::new();
        let mut failures = HashMap::new();
        for binding in candidates.iter().flat_map(|site| {
            ports.all().map(move |port| SocketBinding {
                site: site.clone(),
                port,
            })
        }) {
            if existing.contains(&binding) || staged.contains_key(&binding) {
                continue;
            }
            match bind_socket(&binding.site, binding.port) {
                Ok(socket) => {
                    staged.insert(binding, socket);
                }
                Err(error) if !strict && is_transient_interface_error(&error) => {}
                Err(error) => {
                    failures.insert(
                        binding.port,
                        crate::session::port_error_context(
                            format!(
                                "could not bind {} on {}",
                                SocketAddr::new(binding.site.address, binding.port),
                                binding.site.name,
                            ),
                            error,
                        ),
                    );
                }
            }
        }
        let result = self.bindings.write().unwrap().edit(|bindings| {
            let would_listen = |port| {
                staged
                    .keys()
                    .chain(bindings.keys())
                    .any(|binding| binding.port == port && candidates.contains(&binding.site))
            };
            let failed = strict
                .then(|| {
                    ports
                        .all()
                        .find(|port| !would_listen(*port) && failures.contains_key(port))
                })
                .flatten()
                .and_then(|port| failures.remove(&port));
            let active_ports = if failed.is_some() { self.ports } else { ports };
            retired.extend(
                bindings
                    .extract_if(|binding, _| !active_ports.all().any(|port| port == binding.port))
                    .map(|(_, socket)| socket),
            );
            for (binding, socket) in staged {
                if !active_ports.all().any(|port| port == binding.port)
                    || bindings.contains_key(&binding)
                {
                    continue;
                }
                let socket = Arc::new(socket);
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
            if let Some(error) = failed {
                return Err(error);
            }
            if !bindings.keys().any(|binding| binding.port == ports.primary)
                && let Some(error) = failures.remove(&ports.primary)
            {
                return Err(error);
            }
            Ok(())
        });
        drop(retired);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tap::TapStates;

    #[test]
    fn classifies_transient_interface_errors() {
        assert!(is_transient_interface_error(
            &io::ErrorKind::AddrNotAvailable.into()
        ));
        assert!(!is_transient_interface_error(
            &io::ErrorKind::AddrInUse.into()
        ));
        assert!(!is_transient_interface_error(
            &io::ErrorKind::PermissionDenied.into()
        ));
        #[cfg(unix)]
        {
            for raw in [
                libc::EADDRNOTAVAIL,
                libc::ENODEV,
                libc::ENETDOWN,
                libc::ENETUNREACH,
                libc::ENXIO,
            ] {
                let error = io::Error::from_raw_os_error(raw);
                assert!(is_transient_interface_error(&error), "raw={raw}");
            }
            for raw in [libc::EADDRINUSE, libc::EACCES, libc::EPERM, libc::EINVAL] {
                let error = io::Error::from_raw_os_error(raw);
                assert!(!is_transient_interface_error(&error), "raw={raw}");
            }
        }
    }

    #[tokio::test]
    async fn binds_cleanly_with_zero_eligible_interfaces() {
        let policy = UnderlayPolicy::new(
            vec!["198.51.100.254".parse().unwrap()],
            Vec::new(),
            Vec::new(),
            Default::default(),
        );
        let underlay = Underlay::new(policy, TapStates::default());
        let (interfaces, _transport, status) = Interfaces::bind(
            underlay,
            0,
            TransportOptions {
                ports: PortOptions {
                    secondary: None,
                    mapped: None,
                },
                relay: RelaySettings {
                    allowed: false,
                    ..RelaySettings::default()
                },
                bonding_enabled: false,
            },
        )
        .unwrap();
        assert!(interfaces.endpoints().is_empty());
        assert!(
            status.config()["listeningOn"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(feature = "moon-endpoints")]
    #[test]
    fn moon_tcp_binding_rejects_vanished_and_superseded_bindings() {
        let underlay = Underlay::new(UnderlayPolicy::default(), TapStates::default());
        let wifi = Binding {
            index: 10,
            name: "wlan0".into(),
            address: "198.51.100.2".parse().unwrap(),
        };
        let tcp = MoonTcpBinding(Some(wifi.clone()));
        let remote: SocketAddr = "203.0.113.10:18443".parse().unwrap();

        assert!(tcp.is_usable(&underlay, remote, Some(&BTreeSet::from([wifi.clone()]))));
        assert!(!tcp.is_usable(&underlay, remote, Some(&BTreeSet::new())));

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use netlink_packet_route::AddressFamily;
            use netlink_packet_route::route::{RouteAttribute, RouteMessage, RouteType};
            use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};

            let mut route = RouteMessage::default();
            route.header.address_family = AddressFamily::Inet;
            route.header.kind = RouteType::Unicast;
            route.header.destination_prefix_length = 0;
            route.attributes.push(RouteAttribute::Table(1008));
            route.attributes.push(RouteAttribute::Oif(12));
            let mut rule = RuleMessage::default();
            rule.header.family = AddressFamily::Inet;
            rule.header.action = RuleAction::ToTable;
            rule.attributes.push(RuleAttribute::Priority(22000));
            rule.attributes.push(RuleAttribute::Table(1008));
            let cell =
                topology::analyze_routing(&[route], &[rule], &BTreeSet::new(), &BTreeSet::new());
            assert!(underlay.update_topology(cell));
            assert_eq!(
                tcp.is_usable(&underlay, remote, Some(&BTreeSet::from([wifi]))),
                !crate::config::mobile_underlay_enabled()
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN in an isolated loopback namespace"]
    async fn kernel_route_monitor_observes_policy_rule_default_switch() {
        use netlink_packet_route::AddressFamily;
        use netlink_packet_route::RouteNetlinkMessage;
        use netlink_packet_route::route::{RouteAttribute, RouteMessage, RouteScope, RouteType};
        use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
        use rusttier_linux::netlink;

        let mut monitor = interfaces::RouteMonitor::new().unwrap();
        let lo = rusttier_linux::link::if_index("lo").unwrap();
        let add_default = |table: u8| {
            let mut msg = RouteMessage::default();
            msg.header.address_family = AddressFamily::Inet;
            msg.header.kind = RouteType::Unicast;
            msg.header.scope = RouteScope::Link;
            msg.header.table = table;
            msg.header.destination_prefix_length = 0;
            msg.attributes.push(RouteAttribute::Oif(lo));
            msg
        };
        let rule_msg = |table: u8, priority: u32| {
            let mut msg = RuleMessage::default();
            msg.header.family = AddressFamily::Inet;
            msg.header.action = RuleAction::ToTable;
            msg.header.table = table;
            msg.attributes.push(RuleAttribute::Priority(priority));
            msg
        };

        netlink::change(RouteNetlinkMessage::NewRoute(add_default(201)), true)
            .await
            .unwrap();
        netlink::change(RouteNetlinkMessage::NewRoute(add_default(202)), true)
            .await
            .unwrap();
        netlink::change(RouteNetlinkMessage::NewRoute(add_default(250)), true)
            .await
            .unwrap();
        netlink::change(RouteNetlinkMessage::NewRule(rule_msg(250, 9500)), true)
            .await
            .unwrap();
        netlink::change(RouteNetlinkMessage::NewRule(rule_msg(201, 22000)), true)
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), monitor.changed())
            .await
            .unwrap()
            .unwrap();
        let ignored = BTreeSet::from([250]);
        let topo = topology::read_routing_topology(&ignored, &BTreeSet::new())
            .await
            .unwrap();
        assert!(topo.has_policy_default_table());
        assert!(topo.is_preferred(topology::AddressFamilyKey::Ipv4, lo));

        netlink::change(RouteNetlinkMessage::DelRule(rule_msg(201, 22000)), false)
            .await
            .unwrap();
        netlink::change(RouteNetlinkMessage::NewRule(rule_msg(202, 22000)), true)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), monitor.changed())
            .await
            .unwrap()
            .unwrap();
        let switched = topology::read_routing_topology(&ignored, &BTreeSet::new())
            .await
            .unwrap();
        assert!(switched.has_policy_default_table());
        assert!(switched.is_preferred(topology::AddressFamilyKey::Ipv4, lo));
    }
}
