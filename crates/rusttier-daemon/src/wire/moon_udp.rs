//! Choose an existing direct UDP path for an independent Moon measurement.
//! Route selection only orders candidates. The caller must authenticate the
//! endpoint on the selected socket before using it for a measurement.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "android"))]
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteType};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::watch;

use super::{Binding, TransportStatus, datagram};

#[derive(Clone)]
pub(crate) struct MoonUdpBinding {
    pub(crate) remote: SocketAddr,
    pub(crate) local: SocketAddr,
    pub(crate) socket_id: i64,
    pub(crate) interface: String,
    pub(crate) interface_index: u32,
    root: u64,
    changes: watch::Receiver<()>,
    route: Route,
}

#[derive(Clone, Eq, PartialEq)]
struct Route {
    preferred_source: Option<IpAddr>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    interface_routes: Vec<RouteMessage>,
    #[cfg(any(windows, target_os = "macos"))]
    interface_route: route_manager::Route,
}

// UDP connect asks the kernel for its route without sending any payload.
// Never connect the daemon's shared sockets: they must receive from all peers.
fn route_source(remote: SocketAddr, site: Option<&Binding>) -> io::Result<IpAddr> {
    let socket = Socket::new(
        Domain::for_address(remote),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if remote.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if let Some(site) = site {
        let index = NonZeroU32::new(site.index).ok_or(io::ErrorKind::AddrNotAvailable)?;
        datagram::bind_egress(&socket, site, index)?;
        socket.bind(&SocketAddr::new(site.address, 0).into())?;
    }
    socket.connect(&remote.into())?;
    socket
        .local_addr()?
        .as_socket()
        .map(|addr| addr.ip())
        .ok_or(io::ErrorKind::AddrNotAvailable.into())
}

struct Routes {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    entries: Vec<RouteMessage>,
    #[cfg(any(windows, target_os = "macos"))]
    entries: Vec<route_manager::Route>,
}

impl Routes {
    async fn current() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            entries: rusttier_linux::netlink::dump_routes()
                .await
                .unwrap_or_default(),
            #[cfg(any(windows, target_os = "macos"))]
            entries: tokio::task::spawn_blocking(|| {
                route_manager::RouteManager::new().and_then(|mut routes| routes.list())
            })
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default(),
        }
    }

    fn via(
        &self,
        remote: SocketAddr,
        site: &Binding,
        preferred_source: Option<IpAddr>,
    ) -> Option<Route> {
        if remote.is_ipv4() != site.address.is_ipv4() {
            return None;
        }
        // A virtual adapter with only an on-link subnet isn't an egress
        // for an arbitrary Internet destination. A device-bound UDP connect
        // alone can succeed even in the absence of a matching Linux route.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let interface_routes = matching_routes(&self.entries, site.index, remote.ip())?;
        #[cfg(any(windows, target_os = "macos"))]
        let interface_route = self
            .entries
            .iter()
            .filter(|route| route.if_index() == Some(site.index) && route.contains(&remote.ip()))
            .max()?
            .clone();
        if route_source(remote, Some(site)).ok()? != site.address {
            return None;
        }
        Some(Route {
            preferred_source,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            interface_routes,
            #[cfg(any(windows, target_os = "macos"))]
            interface_route,
        })
    }
}

// Keep stable next-hop and policy-table data so polling still detects a
// gateway replacement if the kernel route-event listener was unavailable.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn matching_routes(
    entries: &[RouteMessage],
    index: u32,
    remote: IpAddr,
) -> Option<Vec<RouteMessage>> {
    let matching: Vec<_> = entries
        .iter()
        .filter(|entry| covers(entry, index, remote))
        .cloned()
        .map(|mut entry| {
            entry.attributes.retain(|attr| {
                matches!(
                    attr,
                    RouteAttribute::Destination(_)
                        | RouteAttribute::Gateway(_)
                        | RouteAttribute::Oif(_)
                        | RouteAttribute::Table(_)
                        | RouteAttribute::Priority(_)
                        | RouteAttribute::MultiPath(_)
                        | RouteAttribute::PrefSource(_)
                        | RouteAttribute::Source(_)
                        | RouteAttribute::Via(_)
                )
            });
            entry
        })
        .collect();
    (!matching.is_empty()).then_some(matching)
}

// Include policy routing tables. This is only a coverage check: the scoped
// kernel lookup applies the current rules and chooses the actual route.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn covers(route: &RouteMessage, index: u32, remote: IpAddr) -> bool {
    use netlink_packet_route::AddressFamily;
    let family = if remote.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    if !matches!(route.header.kind, RouteType::Unicast | RouteType::Local)
        || route.header.address_family != family
    {
        return false;
    }
    let on_interface = route.attributes.iter().any(|attr| match attr {
        RouteAttribute::Oif(oif) => *oif == index,
        RouteAttribute::MultiPath(hops) => hops.iter().any(|hop| hop.interface_index == index),
        _ => false,
    });
    let prefix = route.header.destination_prefix_length;
    on_interface
        && (prefix == 0
            || route.attributes.iter().any(|attr| {
                let destination = match attr {
                    RouteAttribute::Destination(RouteAddress::Inet(ip)) => IpAddr::V4(*ip),
                    RouteAttribute::Destination(RouteAddress::Inet6(ip)) => IpAddr::V6(*ip),
                    _ => return false,
                };
                ipnet::IpNet::new(destination, prefix).is_ok_and(|net| net.contains(&remote))
            }))
}

impl TransportStatus {
    fn direct_allowed(&self) -> bool {
        !self.desired.borrow().relay.forced && !self.relay.read().unwrap().forced()
    }

    pub(crate) async fn moon_udp_candidates(
        &self,
        root: u64,
        addresses: &[SocketAddr],
    ) -> Vec<MoonUdpBinding> {
        let changes = self.underlay.moon_udp_events.subscribe();
        if !self.direct_allowed() {
            return Vec::new();
        }
        let Some(table) = self.bindings.upgrade() else {
            return Vec::new();
        };
        let Ok(active) = self.underlay.bindings() else {
            return Vec::new();
        };
        // Copy only metadata. Do not hold the socket lock over OS route queries
        // or keep any retired socket/reader alive during qualification.
        let mut sites: BTreeMap<Binding, Vec<(u16, i64)>> = BTreeMap::new();
        for (binding, socket) in table.read().unwrap().entries() {
            if socket.id >= 0 && !socket.reader.is_finished() && active.contains(&binding.site) {
                sites
                    .entry(binding.site.clone())
                    .or_default()
                    .push((binding.port, socket.id));
            }
        }
        drop(table);
        let routes = Routes::current().await;
        let primary = self.published.borrow().ports.primary;
        let mut candidates = Vec::new();
        let mut seen = BTreeSet::new();
        for (order, &remote) in addresses.iter().enumerate() {
            if !seen.insert(remote)
                || remote.port() == 0
                || remote.ip().is_unspecified()
                || remote.ip().is_multicast()
                || !self.underlay.allows_peer_id(Some(root), remote.ip())
            {
                continue;
            }
            let preferred_source = route_source(remote, None).ok();
            for (site, ports) in &sites {
                let Some(route) = routes.via(remote, site, preferred_source) else {
                    continue;
                };
                if !self.underlay.allows_active_binding(site, remote) {
                    continue;
                }
                let preferred_site = self.underlay.is_preferred_binding(site);
                for &(port, socket_id) in ports {
                    let rank = (
                        preferred_source != Some(site.address),
                        !preferred_site,
                        primary != port,
                        order,
                        socket_id,
                    );
                    candidates.push((
                        rank,
                        MoonUdpBinding {
                            remote,
                            local: SocketAddr::new(site.address, port),
                            socket_id,
                            interface: site.name.clone(),
                            interface_index: site.index,
                            root,
                            changes: changes.clone(),
                            route: route.clone(),
                        },
                    ));
                }
            }
        }
        candidates.sort_unstable_by_key(|(rank, _)| *rank);
        candidates.into_iter().map(|(_, binding)| binding).collect()
    }
}

impl MoonUdpBinding {
    pub(crate) async fn is_usable(&self, status: &TransportStatus) -> bool {
        if self.changes.has_changed().unwrap_or(true) {
            return false;
        }
        // Read the socket table after asynchronous route enumeration. An
        // interface can disappear and its address be reused while awaiting it.
        let routes = Routes::current().await;
        if self.changes.has_changed().unwrap_or(true)
            || !status.direct_allowed()
            || !status
                .underlay
                .allows_peer_id(Some(self.root), self.remote.ip())
        {
            return false;
        }
        let Some(table) = status.bindings.upgrade() else {
            return false;
        };
        let site = Binding {
            index: self.interface_index,
            name: self.interface.clone(),
            address: self.local.ip(),
        };
        let alive = table
            .read()
            .unwrap()
            .by_id(self.socket_id)
            .is_some_and(|(binding, socket)| {
                binding.site == site
                    && binding.port == self.local.port()
                    && !socket.reader.is_finished()
            });
        alive
            && status
                .underlay
                .bindings()
                .is_ok_and(|active| active.contains(&site))
            && status.underlay.allows_active_binding(&site, self.remote)
            && routes
                .via(self.remote, &site, route_source(self.remote, None).ok())
                .as_ref()
                == Some(&self.route)
            && !self.changes.has_changed().unwrap_or(true)
    }

    /// Observe invalidation even if the policy changes back before this future
    /// next runs. Poll for reader exit and route changes without notifications.
    pub(crate) async fn lost(&self, status: &TransportStatus) {
        let mut changes = self.changes.clone();
        tokio::select! {
            _ = changes.changed() => {}
            _ = async {
                while self.is_usable(status).await {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            } => {}
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use rusttier::{OutgoingPacket, WireTransport};
    use tokio::{net::UdpSocket, time::timeout};

    use super::*;
    use crate::tap::TapStates;
    use crate::wire::{
        DatagramTransport, Interfaces, PeerPaths, PortOptions, RelaySettings, TransportOptions,
        Underlay, UnderlayPolicy,
    };

    const ROOT: u64 = 0x0012_3456_7890;

    #[test]
    fn policy_route_requires_matching_interface_prefix_family_and_kind() {
        use netlink_packet_route::AddressFamily;

        let mut entry = RouteMessage::default();
        entry.header.address_family = AddressFamily::Inet;
        entry.header.kind = RouteType::Unicast;
        entry.header.destination_prefix_length = 24;
        entry.attributes = vec![
            RouteAttribute::Table(1008),
            RouteAttribute::Oif(8),
            RouteAttribute::Destination(RouteAddress::Inet(Ipv4Addr::new(192, 0, 2, 0))),
        ];
        let local = "192.0.2.10".parse().unwrap();
        let other = "198.51.100.20".parse().unwrap();
        assert!(covers(&entry, 8, local));
        assert!(!covers(&entry, 7, local));
        assert!(!covers(&entry, 8, other));
        entry.header.destination_prefix_length = 0;
        entry.attributes.pop();
        assert!(covers(&entry, 8, other));
        let before = matching_routes(std::slice::from_ref(&entry), 8, other);
        entry
            .attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(
                192, 0, 2, 1,
            ))));
        assert_ne!(
            before,
            matching_routes(std::slice::from_ref(&entry), 8, other)
        );
        assert!(!covers(&entry, 8, Ipv6Addr::LOCALHOST.into()));
        entry.header.kind = RouteType::BlackHole;
        assert!(!covers(&entry, 8, local));
    }

    fn loopback_policy(blocked: bool) -> UnderlayPolicy {
        let mut peers = BTreeMap::new();
        if blocked {
            peers.insert(
                ROOT,
                PeerPaths::new(vec!["127.0.0.0/8".parse().unwrap()], Vec::new()),
            );
        }
        UnderlayPolicy::new(
            vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
            vec![],
            vec![],
            peers,
        )
    }

    fn loopback() -> (Interfaces, DatagramTransport, TransportStatus) {
        Interfaces::bind(
            Underlay::new(loopback_policy(false), TapStates::default()),
            0,
            TransportOptions {
                ports: PortOptions {
                    secondary: Some(0),
                    mapped: None,
                },
                relay: RelaySettings {
                    allowed: false,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap()
    }

    async fn received(socket: &UdpSocket, expected: u8) -> SocketAddr {
        let mut buf = [0; 16];
        let (length, source) = timeout(Duration::from_secs(1), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..length], &[expected]);
        source
    }

    #[tokio::test]
    #[ignore = "requires isolated dual-stack loopback"]
    async fn discovery_fans_out_but_direct_measurement_uses_only_selected_socket() {
        let (_interfaces, transport, status) = loopback();
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let remote = receiver.local_addr().unwrap();
        let remote6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), remote.port());
        let paths = status
            .moon_udp_candidates(ROOT, &[remote, remote6, remote])
            .await;
        assert_eq!(paths.len(), 4);
        assert_eq!(
            paths.iter().map(|p| p.remote).collect::<Vec<_>>(),
            [remote, remote6, remote, remote6]
        );
        for p in &paths {
            assert!(p.socket_id >= 0 && p.local.is_ipv4() == p.remote.is_ipv4());
            assert!(p.is_usable(&status).await);
        }
        let selected = &paths[0];
        assert_eq!(
            selected.local.port(),
            status.published.borrow().ports.primary
        );
        let packet = |socket, byte| OutgoingPacket {
            socket,
            remote,
            ttl: 0,
            payload: vec![byte],
        };
        transport.send_direct(packet(-1, 0)).await.unwrap();
        let discovery =
            BTreeSet::from([received(&receiver, 0).await, received(&receiver, 0).await]);
        assert_eq!(discovery, BTreeSet::from([selected.local, paths[2].local]));
        for byte in 1..=6 {
            transport
                .send_direct(packet(selected.socket_id, byte))
                .await
                .unwrap();
            assert_eq!(received(&receiver, byte).await, selected.local);
        }
        assert!(transport.send_direct(packet(i64::MAX, 7)).await.is_err());
        assert!(
            timeout(Duration::from_millis(50), receiver.recv_from(&mut [0; 1]))
                .await
                .is_err()
        );
        println!(
            "unbound UDP sources {discovery:?}, 6/6 pinned packets from {} (socket {})",
            selected.local, selected.socket_id
        );
    }

    #[tokio::test]
    #[ignore = "requires isolated loopback"]
    async fn retired_socket_route_and_policy_do_not_revalidate_old_candidates() {
        let (interfaces, transport, status) = loopback();
        let addr = "127.0.0.1:9993".parse().unwrap();
        let current = || async { status.moon_udp_candidates(ROOT, &[addr]).await.remove(0) };
        let selected = current().await;
        status.set_policy(loopback_policy(true));
        assert!(status.moon_udp_candidates(ROOT, &[addr]).await.is_empty());
        assert_eq!(status.moon_udp_candidates(ROOT + 1, &[addr]).await.len(), 2);
        status.set_policy(loopback_policy(false));
        assert!(!selected.is_usable(&status).await);
        let selected = current().await;
        let loss = selected.lost(&status);
        let changed = async {
            tokio::task::yield_now().await;
            status.underlay.moon_udp_changed();
        };
        let (lost, ()) = tokio::join!(timeout(Duration::from_secs(1), loss), changed);
        lost.unwrap();
        assert!(!selected.is_usable(&status).await);
        let selected = current().await;
        interfaces.bindings.write().unwrap().edit(|entries| {
            entries.retain(|_, socket| socket.id != selected.socket_id);
        });
        assert!(!selected.is_usable(&status).await);
        assert_eq!(status.moon_udp_candidates(ROOT, &[addr]).await.len(), 1);
        let selected = current().await;
        drop(interfaces);
        drop(transport);
        assert!(!selected.is_usable(&status).await);
        assert!(status.moon_udp_candidates(ROOT, &[addr]).await.is_empty());
    }
}
