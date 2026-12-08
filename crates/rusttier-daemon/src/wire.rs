//! Manage the standalone node's UDP underlay, TCP fallback, and published transport state.

mod datagram;
#[cfg(target_os = "linux")]
mod interfaces;
#[cfg(any(windows, target_os = "macos"))]
#[path = "wire/poll_interfaces.rs"]
mod interfaces;
mod nat;
mod ports;
mod relay;
mod status;
mod underlay;

use std::collections::{BTreeSet, HashMap};
use std::future::pending;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use route_manager::AsyncRouteManager;
#[cfg(target_os = "linux")]
use route_manager::RouteKind;
use rusttier::{NodeHandle, NodeId};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::metrics::Traffic;
use datagram::{Bindings, BoundSocket, Datagram, SocketBinding, bind_socket, read_socket};
use ports::{Ports, SecondaryRecovery};
use status::PublishedTransport;

pub use datagram::DatagramTransport;
pub use ports::{PortOptions, TransportOptions};
pub use relay::RelaySettings;
pub use status::TransportStatus;
pub(crate) use underlay::Underlay;
pub use underlay::{PeerPaths, UnderlayPolicy};

const INCOMING_CAPACITY: usize = 256;
const INTERFACE_POLL_INTERVAL: Duration = Duration::from_secs(5);
const RESUME_DELAY: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Binding {
    index: u32,
    name: String,
    address: IpAddr,
}

type SharedRelay = Arc<RwLock<relay::Relay>>;

#[cfg(feature = "moon-endpoints")]
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct MoonTcpBinding(Option<Binding>);

#[cfg(feature = "moon-endpoints")]
impl MoonTcpBinding {
    pub(crate) fn allowed(&self, underlay: &Underlay, remote: SocketAddr) -> bool {
        underlay.allows_peer(None, remote.ip())
            && underlay.policy().allows_relay(remote, self.0.as_ref())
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
            options,
            requested,
            published,
            traffic: traffic.clone(),
        };
        match interfaces.refresh(ports, options.relay.forced, false) {
            // A configured address can arrive after startup, for example when
            // DHCP or IPv6 duplicate address detection is still in progress.
            Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {}
            result => result?,
        }
        interfaces
            .published
            .send_modify(|status| status.listening = interfaces.endpoints());
        Ok((
            interfaces,
            DatagramTransport {
                incoming: Mutex::new(datagrams),
                bindings,
                relay: relay.clone(),
                underlay: underlay.clone(),
                traffic: traffic.clone(),
            },
            TransportStatus {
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
        let mut routes = None;
        let mut mapping_expiry = None;
        let (mapper, mut mapping) = nat::Mapper::new(identity, mapping_journal);
        loop {
            let mut policy_changed = false;
            let change = tokio::select! {
                _ = &mut stop => break,
                result = mapping.changed() => { if result.is_err() { break; } None },
                _ = async {
                    match mapping_expiry {
                        Some(expiry) => tokio::time::sleep_until(expiry).await,
                        None => pending().await,
                    }
                } => None,
                _ = poll.tick() => Some((interfaces::Changes::default(), true)),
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
                    match event {
                        Ok(changes) => Some((changes, false)),
                        Err(error) => {
                            eprintln!("rusttier-one underlay monitor stopped: {error}");
                            self.monitor = None;
                            Some((interfaces::Changes::default(), false))
                        }
                    }
                }
            };
            if let Some((change, periodic)) = change {
                #[cfg(feature = "moon-endpoints")]
                if !periodic {
                    self.underlay.mark_path_changed();
                }
                self.invalidate(&change).await;
                self.underlay.interfaces_changed();
                let was_automatic = self.options.automatic_secondary();
                let mut result = self.apply_requested();
                let automatic = self.options.automatic_secondary();
                let now = Instant::now();
                if automatic != was_automatic {
                    recovery = SecondaryRecovery::new(now);
                }
                if periodic {
                    let resumed = self.relay.read().unwrap().poll(now, SystemTime::now());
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
                    if routes.is_none() {
                        routes = AsyncRouteManager::new().ok();
                    }
                    if let Some(routes) = &mut routes {
                        mapper.set_target(self.mapping_target(routes).await);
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
                #[cfg(feature = "moon-endpoints")]
                self.underlay.mark_path_changed();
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
                #[cfg(target_os = "linux")]
                if route.table() != libc::RT_TABLE_MAIN || route.kind() != RouteKind::Unicast {
                    return None;
                }
                let IpAddr::V4(gateway) = route.gateway()? else {
                    return None;
                };
                if !self.underlay.policy().allows_address(gateway.into()) {
                    return None;
                }
                let index = route.if_index()?;
                #[cfg(target_os = "linux")]
                let preferred = route.pref_source();
                #[cfg(not(target_os = "linux"))]
                let preferred = None;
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
                        #[cfg(target_os = "linux")]
                        device: site.name.clone(),
                        #[cfg(not(target_os = "linux"))]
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
            self.bindings.write().unwrap().edit(HashMap::clear);
            return Ok(());
        }
        let candidates = match self.underlay.bindings() {
            Ok(candidates) => candidates,
            Err(error) => {
                let policy = self.underlay.policy();
                self.bindings.write().unwrap().edit(|bindings| {
                    bindings.retain(|binding, _| policy.retains_binding(&binding.site));
                });
                return Err(error);
            }
        };
        self.bindings.write().unwrap().edit(|bindings| {
            bindings.retain(|binding, socket| {
                !socket.reader.is_finished() && candidates.contains(&binding.site)
            });
            // Keep allowed sockets on the old ports if replacements cannot bind.
            let mut staged = HashMap::new();
            let mut failures = HashMap::new();
            for binding in candidates.iter().flat_map(|site| {
                ports.all().map(move |port| SocketBinding {
                    site: site.clone(),
                    port,
                })
            }) {
                if bindings.contains_key(&binding) || staged.contains_key(&binding) {
                    continue;
                }
                match bind_socket(&binding.site, binding.port) {
                    Ok(socket) => {
                        staged.insert(binding, socket);
                    }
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
            bindings.retain(|binding, _| active_ports.all().any(|port| port == binding.port));
            for (binding, socket) in staged {
                if !active_ports.all().any(|port| port == binding.port) {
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
        })
    }
}
