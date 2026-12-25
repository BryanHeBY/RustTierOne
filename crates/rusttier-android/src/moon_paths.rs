//! Resolve and maintain authenticated Moon paths on Android's protected underlay.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rusttier::{
    Moon, MoonEndpoint, MoonEndpointHost, MoonTcpStreams, MoonTransport, NodeHandle,
    ResolvedMoonEndpoint, RuntimeError,
};
use serde::Deserialize;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use super::wire::Binding;

pub(super) trait MoonHost: Send + Sync + 'static {
    fn protect_moon(&self, fd: std::os::fd::RawFd, binding: i64) -> io::Result<()>;
    fn resolve_moon(&self, name: &str, binding: i64) -> io::Result<Vec<std::net::IpAddr>>;
}

impl MoonHost for super::bridge::Host {
    fn protect_moon(&self, fd: std::os::fd::RawFd, binding: i64) -> io::Result<()> {
        self.protect_moon(fd, binding)
    }

    fn resolve_moon(&self, name: &str, binding: i64) -> io::Result<Vec<std::net::IpAddr>> {
        self.resolve_moon(name, binding)
    }
}

impl<T: MoonHost + ?Sized> MoonHost for Arc<T> {
    fn protect_moon(&self, fd: std::os::fd::RawFd, binding: i64) -> io::Result<()> {
        (**self).protect_moon(fd, binding)
    }

    fn resolve_moon(&self, name: &str, binding: i64) -> io::Result<Vec<std::net::IpAddr>> {
        (**self).resolve_moon(name, binding)
    }
}

const RETRY: Duration = Duration::from_secs(5);
const DNS_REFRESH: Duration = Duration::from_secs(15);
const DNS_STALE: Duration = Duration::from_secs(60);
const AUTH_TIMEOUT: Duration = Duration::from_secs(4);
const PATH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ENDPOINTS: usize = 32;

#[derive(Deserialize)]
struct Preference {
    world: String,
    root: String,
    endpoint: String,
}

type Choices = BTreeMap<u64, (u64, MoonEndpoint)>;
type Configured = (u64, u64, MoonEndpoint);

fn preferences(encoded: &str) -> Choices {
    serde_json::from_str::<Vec<Preference>>(encoded)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|choice| {
            Some((
                super::moons::hex_id(&choice.world, 16).ok()?,
                (
                    super::moons::hex_id(&choice.root, 10).ok()?,
                    choice.endpoint.parse().ok()?,
                ),
            ))
        })
        .collect()
}

fn configured(moons: &[Moon], choices: &Choices) -> BTreeMap<Configured, bool> {
    let listed = moons.iter().flat_map(|moon| {
        let choice = choices.get(&moon.id);
        moon.endpoint_candidates()
            .into_iter()
            .filter_map(move |(root, endpoint)| {
                let preferred = choice.is_some_and(|(selected_root, selected)| {
                    *selected_root == root && *selected == endpoint
                });
                // Native Moon handling already supplies legacy static UDP paths.
                (preferred || moon.has_endpoint_attachment)
                    .then_some(((moon.id, root, endpoint), preferred))
            })
    });
    let (preferred, other): (Vec<_>, Vec<_>) = listed.partition(|(_, preferred)| *preferred);
    preferred
        .into_iter()
        .chain(other)
        .take(MAX_ENDPOINTS)
        .collect()
}

pub(super) async fn resolve_addresses<H: MoonHost>(
    host: &Arc<H>,
    binding: i64,
    endpoint: &MoonEndpoint,
) -> io::Result<Vec<SocketAddr>> {
    let MoonEndpointHost::Name(name) = endpoint.host() else {
        return Ok(endpoint
            .numeric_address()
            .filter(|address| MoonEndpoint::accepts_address(*address))
            .into_iter()
            .collect());
    };
    let host = Arc::clone(host);
    let name = name.clone();
    let addresses = tokio::task::spawn_blocking(move || host.resolve_moon(&name, binding))
        .await
        .map_err(io::Error::other)??;
    Ok(MoonEndpoint::diagnostic_addresses(
        addresses
            .into_iter()
            .map(|address| SocketAddr::new(address, endpoint.port())),
    ))
}

pub(super) async fn connect<H: MoonHost + ?Sized>(
    host: &H,
    binding: i64,
    address: SocketAddr,
) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    host.protect_moon(socket.as_raw_fd(), binding)?;
    socket.connect(address).await
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Candidate {
    world: u64,
    root: u64,
    address: SocketAddr,
    transport: MoonTransport,
}

#[derive(Default)]
pub(super) struct ActiveStreams(RefCell<BTreeSet<i64>>);

impl ActiveStreams {
    pub(super) fn retire(&self, streams: &MoonTcpStreams) -> Vec<i64> {
        std::mem::take(&mut *self.0.borrow_mut())
            .into_iter()
            .inspect(|&id| streams.close(id))
            .collect()
    }
}

struct Attached {
    endpoint: ResolvedMoonEndpoint,
    streams: MoonTcpStreams,
    active: Rc<ActiveStreams>,
    started: Instant,
    received: Option<(u64, Instant)>,
}

impl Attached {
    fn socket(&self) -> i64 {
        self.endpoint.stream_socket().expect("attached TCP stream")
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        self.streams.close(self.socket());
        self.active.0.borrow_mut().remove(&self.socket());
    }
}

#[derive(Default)]
struct Paths {
    generation: i64,
    resolved: BTreeMap<Configured, (Instant, Vec<SocketAddr>)>,
    attempted: BTreeMap<Configured, Instant>,
    dialing: BTreeMap<Candidate, Instant>,
    attached: BTreeMap<Candidate, Attached>,
    installed: BTreeSet<ResolvedMoonEndpoint>,
}

impl Paths {
    fn reset(&mut self, generation: i64) -> bool {
        if self.generation == generation {
            return false;
        }
        *self = Self {
            generation,
            ..Self::default()
        };
        true
    }

    fn candidates(
        &self,
        wanted: &BTreeMap<Configured, bool>,
        now: Instant,
    ) -> BTreeMap<Candidate, bool> {
        let mut candidates = BTreeMap::new();
        for ((world, root, endpoint), preferred) in wanted {
            let key = (*world, *root, endpoint.clone());
            let cached = self
                .resolved
                .get(&key)
                .filter(|(found, _)| now - *found < DNS_STALE);
            for address in endpoint
                .numeric_address()
                .filter(|address| MoonEndpoint::accepts_address(*address))
                .into_iter()
                .chain(
                    cached
                        .into_iter()
                        .flat_map(|(_, addresses)| addresses.iter().copied()),
                )
            {
                let candidate = Candidate {
                    world: *world,
                    root: *root,
                    address,
                    transport: endpoint.transport(),
                };
                candidates
                    .entry(candidate)
                    .and_modify(|value| *value |= *preferred)
                    .or_insert(*preferred);
            }
        }
        candidates
    }
}

type DnsTask = (i64, Configured, io::Result<Vec<SocketAddr>>);
type TcpTask = (i64, Candidate, io::Result<TcpStream>);

pub(super) async fn run<H: MoonHost>(
    host: Arc<H>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    mut bindings: watch::Receiver<Arc<Binding>>,
    mut choices: watch::Receiver<String>,
    active: Rc<ActiveStreams>,
) -> Result<(), RuntimeError> {
    let mut paths = Paths::default();
    let mut dns = JoinSet::<DnsTask>::new();
    let mut tcp = JoinSet::<TcpTask>::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut next_probe = Instant::now();
    let mut selected = preferences(&choices.borrow_and_update());

    loop {
        let generation = bindings.borrow_and_update().id();
        if paths.reset(generation) {
            dns.abort_all();
            tcp.abort_all();
            node.replace_moon_endpoints(Vec::new()).await?;
            next_probe = Instant::now();
        }
        let moons = node.moons().await?;
        let wanted = configured(&moons, &selected);
        paths.resolved.retain(|key, _| wanted.contains_key(key));
        paths.attempted.retain(|key, _| wanted.contains_key(key));
        let now = Instant::now();
        for key in wanted
            .keys()
            .filter(|key| key.2.numeric_address().is_none())
        {
            if dns.len() >= 4 {
                break;
            }
            if paths
                .attempted
                .get(key)
                .is_some_and(|last| now - *last < DNS_REFRESH)
            {
                continue;
            }
            let (host, key) = (Arc::clone(&host), key.clone());
            paths.attempted.insert(key.clone(), now);
            dns.spawn(async move {
                let result = timeout(AUTH_TIMEOUT, resolve_addresses(&host, generation, &key.2))
                    .await
                    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                (generation, key, result)
            });
        }
        let candidates = paths.candidates(&wanted, now);
        let mut authenticated = BTreeSet::new();
        let mut udp = BTreeSet::new();
        for root in candidates
            .keys()
            .map(|candidate| candidate.root)
            .collect::<BTreeSet<_>>()
        {
            if let Some(peer) = node.peer(root).await? {
                for path in peer
                    .paths
                    .into_iter()
                    .filter(|path| !path.expired && path.last_receive != 0)
                {
                    if path.local_socket == generation as u64
                        && !candidates.iter().any(|(candidate, preferred)| {
                            *preferred
                                && candidate.root == root
                                && candidate.transport == MoonTransport::Udp
                                && candidate.address == path.remote
                        })
                    {
                        udp.insert(root);
                    }
                    if let Ok(socket) = i64::try_from(path.local_socket) {
                        authenticated.insert((socket, path.last_receive));
                    }
                }
            }
        }
        let mut retired = Vec::new();
        let mut occupied = BTreeSet::new();
        paths.attached.retain(|candidate, stream| {
            let socket = stream.socket();
            if let Some(&(_, timestamp)) =
                authenticated.range((socket, 0)..=(socket, u64::MAX)).next()
                && stream
                    .received
                    .is_none_or(|(previous, _)| previous != timestamp)
            {
                stream.received = Some((timestamp, now));
            }
            let valid = streams.is_connected(socket)
                && candidates.contains_key(candidate)
                && stream
                    .received
                    .map_or(now - stream.started < AUTH_TIMEOUT, |(_, when)| {
                        now - when < PATH_TIMEOUT
                    })
                && occupied.insert((candidate.world, candidate.root, candidates[candidate]));
            if !valid {
                retired.push(socket);
            }
            valid
        });
        if !retired.is_empty() {
            node.retire_moon_streams(retired).await?;
        }
        let next =
            candidates
                .iter()
                .filter(|(candidate, _)| candidate.transport == MoonTransport::Udp)
                .map(|(candidate, preferred)| {
                    ResolvedMoonEndpoint::udp(candidate.world, candidate.root, candidate.address)
                        .with_preference(*preferred)
                })
                .chain(paths.attached.iter().map(|(candidate, stream)| {
                    stream.endpoint.with_preference(candidates[candidate])
                }))
                .collect::<BTreeSet<_>>();
        if generation != bindings.borrow().id() {
            continue;
        }
        if next != paths.installed {
            node.replace_moon_endpoints(next.iter().copied().collect())
                .await?;
            for endpoint in next.difference(&paths.installed) {
                node.probe_moon_endpoint(*endpoint).await?;
            }
            paths.installed = next;
        }
        if now >= next_probe {
            for endpoint in &paths.installed {
                node.probe_moon_endpoint(*endpoint).await?;
            }
            next_probe = now + RETRY;
        }
        paths
            .dialing
            .retain(|candidate, _| candidates.contains_key(candidate));
        if tcp.is_empty()
            && let Some((&candidate, _)) = candidates
                .iter()
                .filter(|&(candidate, preferred)| {
                    candidate.transport == MoonTransport::Tcp
                        && (*preferred || !udp.contains(&candidate.root))
                        && !occupied.contains(&(candidate.world, candidate.root, *preferred))
                        && paths
                            .dialing
                            .get(candidate)
                            .is_none_or(|last| now - *last >= RETRY)
                })
                .min_by_key(|&(candidate, preferred)| (!*preferred, paths.dialing.get(candidate)))
        {
            paths.dialing.insert(candidate, now);
            let host = Arc::clone(&host);
            tcp.spawn(async move {
                let result = timeout(AUTH_TIMEOUT, connect(&host, generation, candidate.address))
                    .await
                    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                (generation, candidate, result)
            });
        }
        tokio::select! {
            biased;
            result = bindings.changed() => if result.is_err() { return Ok(()); },
            result = choices.changed() => {
                if result.is_err() { return Ok(()); }
                selected = preferences(&choices.borrow_and_update());
            },
            Some(result) = dns.join_next(), if !dns.is_empty() => {
                if let Ok((resolved_on, key, Ok(addresses))) = result
                    && resolved_on == generation
                    && generation == bindings.borrow().id()
                    && wanted.contains_key(&key)
                {
                    paths.resolved.insert(key, (Instant::now(), addresses));
                }
            }
            Some(result) = tcp.join_next(), if !tcp.is_empty() => {
                if let Ok((connected_on, candidate, Ok(stream))) = result
                    && connected_on == generation
                    && generation == bindings.borrow().id()
                {
                    let connecting = streams.connect(stream, candidate.world, candidate.root);
                    let endpoint = tokio::select! {
                        biased;
                        _ = bindings.changed() => continue,
                        endpoint = connecting => endpoint,
                    };
                    if let Ok(endpoint) = endpoint {
                        active.0.borrow_mut().insert(endpoint.stream_socket().expect("attached TCP stream"));
                        paths.attached.insert(candidate, Attached {
                            endpoint, streams: streams.clone(), active: active.clone(),
                            started: Instant::now(), received: None,
                        });
                    }
                }
            }
            _ = tick.tick() => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusttier::MoonRoot;

    #[test]
    fn preference_requires_a_current_signed_endpoint_and_reset_restores_automatic() {
        let world = 1;
        let root = 2;
        let tcp: MoonEndpoint = "tcp://moon.example:8443".parse().unwrap();
        let udp = MoonEndpoint::udp("192.0.2.3:9993".parse().unwrap());
        let moon = Moon {
            id: world,
            timestamp: 1,
            signature: Vec::new(),
            updates_must_be_signed_by: Vec::new(),
            roots: vec![MoonRoot {
                public_identity: format!("{root:010x}:0"),
                stable_endpoints: vec![udp.numeric_address().unwrap()],
            }],
            extended_endpoints: BTreeMap::from([(root, vec![tcp.clone()])]),
            has_endpoint_attachment: true,
        };
        let encoded =
            format!(r#"[{{"world":"{world:016x}","root":"{root:010x}","endpoint":"{tcp}"}}]"#);
        let automatic = configured(std::slice::from_ref(&moon), &preferences("[]"));
        assert_eq!(
            automatic,
            BTreeMap::from([
                ((world, root, tcp.clone()), false),
                ((world, root, udp.clone()), false),
            ])
        );
        let selected = configured(std::slice::from_ref(&moon), &preferences(&encoded));
        assert!(selected[&(world, root, tcp.clone())]);
        assert!(!selected[&(world, root, udp)]);
        let forged = Choices::from([(world, (root + 1, tcp))]);
        assert_eq!(configured(&[moon], &forged), automatic);
    }

    #[test]
    fn a_new_binding_discards_cached_dns_and_installed_candidates() {
        let endpoint: MoonEndpoint = "udp://moon.example:9993".parse().unwrap();
        let key = (1, 2, endpoint);
        let address = "192.0.2.3:9993".parse().unwrap();
        let now = Instant::now();
        let mut paths = Paths {
            generation: 1,
            ..Paths::default()
        };
        paths.resolved.insert(key.clone(), (now, vec![address]));
        paths.attempted.insert(key.clone(), now);
        paths
            .installed
            .insert(ResolvedMoonEndpoint::udp(1, 2, address).with_preference(true));
        let wanted = BTreeMap::from([(key.clone(), true)]);

        assert!(!paths.reset(1));
        assert_eq!(paths.candidates(&wanted, now).len(), 1);
        assert!(paths.reset(2));
        assert!(paths.candidates(&wanted, now).is_empty());
        assert!(paths.installed.is_empty());
        assert!(!paths.attempted.contains_key(&key));
    }
}
