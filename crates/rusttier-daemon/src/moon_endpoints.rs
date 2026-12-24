//! Resolve configured Moon roots and manage their optional direct TCP paths.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{StreamExt, stream};
use rusttier::{
    Moon, MoonEndpoint, MoonTcpStreams, MoonTransport, NodeHandle, ResolvedMoonEndpoint,
    RuntimeError,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use crate::moon_preferences::Choices;
use crate::wire::{MoonTcpBinding, Underlay, connect_moon_tcp};

const DNS_REFRESH: Duration = Duration::from_secs(15);
const DNS_STALE: Duration = Duration::from_secs(60);
const DNS_SWITCH_DEBOUNCE: Duration = Duration::from_millis(250);
const RETRY: Duration = Duration::from_secs(5);
const AUTH_TIMEOUT: Duration = Duration::from_secs(4);
const STAGGER: Duration = Duration::from_millis(250);
const PATH_REFRESH: Duration = Duration::from_secs(1);
const PREFERRED_PATH_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ENDPOINTS: usize = 32;
const MAX_RESOLVED_ENDPOINTS: usize = 256;
const ADDRESSES_PER_FAMILY: usize = 4;
const MAX_CONNECTING: usize = 4;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Config {
    endpoints: Vec<ConfiguredEndpoint>,
    listen: BTreeSet<SocketAddr>,
    preferred: BTreeSet<ConfiguredEndpoint>,
}

type ConfiguredEndpoint = (u64, u64, MoonEndpoint);
type LastAnswers = BTreeMap<ConfiguredEndpoint, (Instant, Vec<SocketAddr>)>;

impl Config {
    pub(super) fn parse(
        moons: &BTreeMap<String, BTreeMap<String, Vec<String>>>,
        listen: &[SocketAddr],
    ) -> io::Result<Self> {
        let mut entries = BTreeSet::new();
        for (world, roots) in moons {
            let world = id(world, 16)?;
            for (root, endpoints) in roots {
                let root = id(root, 10)?;
                for endpoint in endpoints {
                    entries.insert((world, root, endpoint.parse::<MoonEndpoint>()?));
                }
            }
        }
        if entries.len() > MAX_ENDPOINTS || listen.len() > MAX_ENDPOINTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many Moon endpoints",
            ));
        }
        if listen.iter().any(|address| address.port() == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Moon TCP listeners require an explicit port",
            ));
        }
        Ok(Self {
            endpoints: entries.into_iter().collect(),
            listen: listen.iter().copied().collect(),
            preferred: BTreeSet::new(),
        })
    }

    pub(super) fn with_signed_endpoints(&self, moons: &[Moon]) -> Self {
        let mut current = self.clone();
        for moon in moons.iter().filter(|moon| moon.has_endpoint_attachment) {
            current.endpoints.retain(|(world, _, _)| *world != moon.id);
            current
                .endpoints
                .extend(
                    moon.extended_endpoints
                        .iter()
                        .flat_map(|(&root, endpoints)| {
                            endpoints
                                .iter()
                                .cloned()
                                .map(move |endpoint| (moon.id, root, endpoint))
                        }),
                );
        }
        current
    }

    pub(super) fn candidates_for(&self, moon: &Moon) -> BTreeSet<(u64, MoonEndpoint)> {
        moon.endpoint_candidates()
            .into_iter()
            .chain(
                self.endpoints
                    .iter()
                    .filter(|(world, root, _)| {
                        *world == moon.id
                            && moon
                                .roots
                                .iter()
                                .any(|item| item.node_address() == Some(*root))
                    })
                    .map(|(_, root, endpoint)| (*root, endpoint.clone())),
            )
            .collect()
    }

    fn with_preferences(mut self, moons: &[Moon], choices: &Choices) -> Self {
        for moon in moons {
            let Some(choice) = choices.get(&moon.id) else {
                continue;
            };
            let candidates = self.candidates_for(moon);
            if candidates.contains(choice) {
                self.preferred.insert((moon.id, choice.0, choice.1.clone()));
                // Keep the root's stable UDP alternatives warm too. A preferred
                // UDP path can otherwise hide the failure until its native path expires.
                for (root, endpoint) in candidates.into_iter().filter(|(root, _)| *root == choice.0)
                {
                    let candidate = (moon.id, root, endpoint);
                    if !self.endpoints.contains(&candidate) {
                        self.endpoints.push(candidate);
                    }
                }
            }
        }
        self
    }

    #[cfg(test)]
    async fn resolve(&self, previous: &mut LastAnswers) -> Plan {
        self.resolve_with(previous, |endpoint| async move { endpoint.resolve().await })
            .await
    }

    async fn resolve_with<F: Future<Output = io::Result<Vec<SocketAddr>>>>(
        &self,
        previous: &mut LastAnswers,
        lookup: impl Fn(MoonEndpoint) -> F,
    ) -> Plan {
        let answers: Vec<_> = stream::iter(self.endpoints.clone())
            .map(|key| {
                let result = lookup(key.2.clone());
                async move { (key, result.await) }
            })
            .buffered(8)
            .collect()
            .await;

        let mut cache = BTreeMap::new();
        let mut endpoints = BTreeSet::new();
        let mut preferred = BTreeSet::new();
        for (key, result) in answers {
            let now = Instant::now();
            let answer = match result {
                Ok(addresses) => Some((now, addresses)),
                Err(_) => previous
                    .remove(&key)
                    .filter(|(observed, _)| now - *observed < DNS_STALE),
            };
            let Some((observed, addresses)) = answer else {
                continue;
            };
            let (world, root, endpoint) = &key;
            let usable = addresses
                .iter()
                .copied()
                .filter(|address| MoonEndpoint::accepts_address(*address));
            let ipv4 = usable.clone().filter(SocketAddr::is_ipv4);
            let ipv6 = usable.filter(SocketAddr::is_ipv6);
            for address in ipv4
                .take(ADDRESSES_PER_FAMILY)
                .chain(ipv6.take(ADDRESSES_PER_FAMILY))
            {
                let candidate = Candidate {
                    world: *world,
                    root: *root,
                    address,
                    transport: endpoint.transport(),
                };
                endpoints.insert(candidate);
                if self.preferred.contains(&key) {
                    preferred.insert(candidate);
                }
            }
            cache.insert(key, (observed, addresses));
        }
        *previous = cache;
        if endpoints.len() > MAX_RESOLVED_ENDPOINTS {
            endpoints = preferred
                .iter()
                .chain(endpoints.difference(&preferred))
                .take(MAX_RESOLVED_ENDPOINTS)
                .copied()
                .collect();
            preferred.retain(|candidate| endpoints.contains(candidate));
        }
        Plan {
            endpoints,
            preferred,
            listen: self.listen.clone(),
        }
    }
}

fn id(value: &str, length: usize) -> io::Result<u64> {
    if value.len() <= length
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && let Ok(id) = u64::from_str_radix(value, 16)
        && id != 0
    {
        return Ok(id);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Moon world or root ID",
    ))
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Candidate {
    world: u64,
    root: u64,
    transport: MoonTransport,
    address: SocketAddr,
}

impl Candidate {
    fn key(self) -> (u64, u64) {
        (self.world, self.root)
    }
}

fn next_dial<'a>(
    eligible: impl Iterator<Item = &'a Candidate>,
    attempts: &BTreeMap<Candidate, Instant>,
    now: Instant,
) -> Option<Candidate> {
    eligible
        .filter_map(|candidate| {
            let last = attempts.get(candidate).copied();
            last.is_none_or(|last| now - last >= RETRY)
                .then_some((last, *candidate))
        })
        .min()
        .map(|(_, candidate)| candidate)
}

#[derive(Debug, Default, Eq, PartialEq)]
struct Plan {
    endpoints: BTreeSet<Candidate>,
    preferred: BTreeSet<Candidate>,
    listen: BTreeSet<SocketAddr>,
}

impl Plan {
    fn stream_slot(&self, candidate: Candidate) -> (u64, u64, bool) {
        (
            candidate.world,
            candidate.root,
            self.preferred.contains(&candidate),
        )
    }

    fn has_preference_for(&self, candidate: Candidate) -> bool {
        self.preferred
            .iter()
            .any(|preferred| preferred.key() == candidate.key())
    }
}

struct Stream {
    endpoint: ResolvedMoonEndpoint,
    binding: MoonTcpBinding,
    started: Instant,
}

type DialResult = (
    Candidate,
    io::Result<(ResolvedMoonEndpoint, MoonTcpBinding)>,
);

pub(super) async fn run(
    node: NodeHandle,
    config: watch::Receiver<Config>,
    preferences: watch::Receiver<Choices>,
    streams: MoonTcpStreams,
    underlay: Underlay,
) {
    let (resolved, plans) = watch::channel(Arc::new(Plan::default()));
    let interface_changes = underlay.subscribe_interfaces();
    tokio::select! {
        _ = resolve(node.clone(), config, preferences, interface_changes, resolved) => {},
        result = supervise(node, plans, streams, underlay) => {
            if let Err(error) = result {
                eprintln!("rusttier-one Moon endpoint service stopped: {error}");
            }
        },
    }
}

async fn resolve(
    node: NodeHandle,
    mut config: watch::Receiver<Config>,
    mut preferences: watch::Receiver<Choices>,
    mut interface_changes: watch::Receiver<()>,
    resolved: watch::Sender<Arc<Plan>>,
) {
    resolve_with(
        node,
        &mut config,
        &mut preferences,
        &mut interface_changes,
        resolved,
        |endpoint| async move { endpoint.resolve().await },
    )
    .await;
}

async fn resolve_with<F, Fut>(
    node: NodeHandle,
    config: &mut watch::Receiver<Config>,
    preferences: &mut watch::Receiver<Choices>,
    interface_changes: &mut watch::Receiver<()>,
    resolved: watch::Sender<Arc<Plan>>,
    lookup: F,
) where
    F: Fn(MoonEndpoint) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let mut answers = LastAnswers::new();
    let mut revision = 0;
    let mut moons = Vec::new();
    let mut active = None;
    let mut refresh = Instant::now();
    let mut switch_refresh_at: Option<Instant> = None;
    let mut request_definitions = Instant::now();
    let mut tick = tokio::time::interval(PATH_REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let Ok((current, _)) = node.moon_roots(revision).await else {
            return;
        };
        if revision != current {
            let Ok(current_moons) = node.moons().await else {
                return;
            };
            moons = current_moons;
            revision = current;
        }
        let desired = config
            .borrow_and_update()
            .with_signed_endpoints(&moons)
            .with_preferences(&moons, &preferences.borrow_and_update());
        if Instant::now() >= request_definitions {
            if !moons.is_empty() && node.refresh_moons().await.is_err() {
                return;
            }
            request_definitions = Instant::now() + DNS_REFRESH;
        }
        if active.as_ref() != Some(&desired) || Instant::now() >= refresh {
            let next = tokio::select! {
                plan = desired.resolve_with(&mut answers, &lookup) => plan,
                update = config.changed() => {
                    if update.is_err() { return; }
                    continue;
                }
                update = preferences.changed() => {
                    if update.is_err() { return; }
                    continue;
                }
                update = interface_changes.changed() => {
                    if update.is_ok() {
                        switch_refresh_at.get_or_insert_with(|| Instant::now() + DNS_SWITCH_DEBOUNCE);
                    }
                    continue;
                }
            };
            resolved.send_if_modified(|previous| {
                if **previous == next {
                    return false;
                }
                *previous = Arc::new(next);
                true
            });
            refresh = Instant::now() + DNS_REFRESH;
            active = Some(desired);
        }
        tokio::select! {
            _ = tick.tick() => {},
            update = config.changed() => {
                if update.is_err() { return; }
            }
            update = preferences.changed() => {
                if update.is_err() { return; }
            }
            update = interface_changes.changed() => {
                if update.is_ok() {
                    switch_refresh_at.get_or_insert_with(|| Instant::now() + DNS_SWITCH_DEBOUNCE);
                }
            }
            _ = async {
                match switch_refresh_at {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                switch_refresh_at = None;
                refresh = Instant::now();
            }
        }
    }
}

async fn supervise(
    node: NodeHandle,
    mut plans: watch::Receiver<Arc<Plan>>,
    streams: MoonTcpStreams,
    underlay: Underlay,
) -> Result<(), RuntimeError> {
    let mut dial = JoinSet::<DialResult>::new();
    let mut closed = streams.closed_streams();
    let mut interface_changes = underlay.subscribe_interfaces();
    let mut attempts = BTreeMap::<Candidate, Instant>::new();
    let mut connecting = BTreeSet::new();
    let mut sessions = BTreeMap::<Candidate, Stream>::new();
    let mut installed = BTreeSet::new();
    let mut listeners = JoinSet::new();
    let mut listening = BTreeMap::<SocketAddr, AbortHandle>::new();
    let mut retry_listening = Instant::now();
    let mut retry_probes = Instant::now();
    let mut next_path_refresh = Instant::now();
    let mut root_revision = 0;
    let mut approved = BTreeSet::new();
    let mut udp_active = BTreeSet::new();
    let mut verified = BTreeMap::<i64, (u64, Instant)>::new();
    let mut tick = tokio::time::interval(STAGGER);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let enabled = {
            let plan = plans.borrow();
            !plan.endpoints.is_empty() || !plan.listen.is_empty()
        };
        let may_dial = tokio::select! {
            result = plans.changed() => {
                if result.is_err() { return Ok(()); }
                next_path_refresh = Instant::now();
                false
            }
            Some(Ok((candidate, result))) = dial.join_next(), if !dial.is_empty() => {
                connecting.remove(&candidate);
                if let Ok((endpoint, binding)) = result {
                    sessions.insert(candidate, Stream { endpoint, binding, started: Instant::now() });
                }
                false
            }
            result = closed.recv() => {
                match result {
                    Ok(socket) => node.retire_moon_streams(vec![socket]).await?,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => node.retire_moon_streams(Vec::new()).await?,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
                }
                false
            }
            Ok(()) = interface_changes.changed() => true,
            _ = tick.tick(), if enabled || !listeners.is_empty() || !sessions.is_empty() => true,
        };
        let plan = plans.borrow_and_update().clone();
        let now = Instant::now();
        if !plan.endpoints.is_empty() || !plan.listen.is_empty() {
            let (revision, roots) = node.moon_roots(root_revision).await?;
            if revision != root_revision {
                root_revision = revision;
                approved = roots.into_iter().collect();
                next_path_refresh = now;
            }
        }

        let empty_listeners = BTreeSet::new();
        let requested_listeners = if approved.iter().any(|(_, root)| *root == node.id().as_u64()) {
            &plan.listen
        } else {
            &empty_listeners
        };
        let mut retired = Vec::new();
        listening.retain(|address, handle| {
            if handle.is_finished() || !requested_listeners.contains(address) {
                handle.abort();
                retired.extend(streams.close_listener(*address));
                false
            } else {
                true
            }
        });
        if !retired.is_empty() {
            node.retire_moon_streams(retired).await?;
        }
        if now >= retry_listening {
            for address in requested_listeners {
                if let std::collections::btree_map::Entry::Vacant(entry) = listening.entry(*address)
                {
                    match bind_listener(*address) {
                        Ok(listener) => {
                            entry.insert(start_listener(&mut listeners, &streams, listener));
                        }
                        Err(error) => {
                            eprintln!(
                                "rusttier-one could not bind Moon TCP listener {address}: {error}"
                            );
                            retry_listening = now + RETRY;
                        }
                    }
                }
            }
            while listeners.try_join_next().is_some() {}
        }

        if now >= next_path_refresh {
            udp_active.clear();
            let previous = std::mem::take(&mut verified);
            let mut inspected = BTreeSet::new();
            for candidate in &plan.endpoints {
                if approved.contains(&candidate.key())
                    && inspected.insert(candidate.root)
                    && let Some(peer) = node.peer(candidate.root).await?
                {
                    for path in peer.paths.into_iter().filter(|path| !path.expired) {
                        if path.local_socket < (1 << 62) {
                            if !plan.preferred.iter().any(|preferred| {
                                preferred.root == candidate.root
                                    && preferred.address == path.remote
                                    && preferred.transport == MoonTransport::Udp
                            }) {
                                udp_active.insert(candidate.root);
                            }
                        } else if path.last_receive != 0
                            && let Ok(socket) = i64::try_from(path.local_socket)
                        {
                            let observed = previous
                                .get(&socket)
                                .filter(|(timestamp, _)| *timestamp == path.last_receive)
                                .map_or(now, |(_, observed)| *observed);
                            verified.insert(socket, (path.last_receive, observed));
                        }
                    }
                }
            }
            next_path_refresh = now + PATH_REFRESH;
        }

        let stream_verified = |candidate: Candidate, socket| {
            verified.get(&socket).is_some_and(|(_, observed)| {
                !plan.has_preference_for(candidate) || now - *observed < PREFERRED_PATH_TIMEOUT
            })
        };
        let mut usable_streams = BTreeSet::new();
        let winners: BTreeMap<_, _> = sessions
            .iter()
            .filter_map(|(candidate, session)| {
                let socket = session.endpoint.stream_socket()?;
                (stream_verified(*candidate, socket) && streams.is_connected(socket))
                    .then_some((plan.stream_slot(*candidate), socket))
            })
            .collect();
        let current_bindings = underlay.bindings().ok();
        let mut retired = Vec::new();
        sessions.retain(|candidate, session| {
            let socket = session.endpoint.stream_socket().unwrap();
            let authenticated = stream_verified(*candidate, socket);
            let connected = plan.endpoints.contains(candidate)
                && approved.contains(&candidate.key())
                && streams.is_connected(socket)
                && session.binding.is_usable(
                    &underlay,
                    candidate.address,
                    current_bindings.as_ref(),
                )
                && winners
                    .get(&plan.stream_slot(*candidate))
                    .is_none_or(|winner| *winner == socket)
                && (authenticated || now - session.started < AUTH_TIMEOUT);
            if connected {
                if authenticated {
                    usable_streams.insert(plan.stream_slot(*candidate));
                }
            } else {
                streams.close(socket);
                retired.push(socket);
            }
            connected
        });
        if !retired.is_empty() {
            node.retire_moon_streams(retired).await?;
        }
        let udp = plan
            .endpoints
            .iter()
            .filter(|candidate| {
                candidate.transport == MoonTransport::Udp && approved.contains(&candidate.key())
            })
            .map(|entry| {
                ResolvedMoonEndpoint::udp(entry.world, entry.root, entry.address)
                    .with_preference(plan.preferred.contains(entry))
            });
        let next: BTreeSet<_> = udp
            .chain(sessions.iter().map(|(candidate, session)| {
                session
                    .endpoint
                    .with_preference(plan.preferred.contains(candidate))
            }))
            .collect();
        if next != installed {
            node.replace_moon_endpoints(next.iter().copied().collect())
                .await?;
            for endpoint in next.difference(&installed).copied() {
                node.probe_moon_endpoint(endpoint).await?;
            }
            installed = next;
        }
        if now >= retry_probes {
            for endpoint in installed.iter().filter(|endpoint| {
                let transport = if endpoint.stream_socket().is_some() {
                    MoonTransport::Tcp
                } else {
                    MoonTransport::Udp
                };
                let candidate = Candidate {
                    world: endpoint.world,
                    root: endpoint.root,
                    address: endpoint.address,
                    transport,
                };
                plan.has_preference_for(candidate)
                    || (transport == MoonTransport::Udp && !udp_active.contains(&endpoint.root))
            }) {
                node.probe_moon_endpoint(*endpoint).await?;
            }
            retry_probes = now + RETRY;
        }

        attempts.retain(|candidate, _| plan.endpoints.contains(candidate));
        if may_dial
            && dial.len() < MAX_CONNECTING
            && let Some(candidate) = next_dial(
                plan.endpoints.iter().filter(|candidate| {
                    candidate.transport == MoonTransport::Tcp
                        && approved.contains(&candidate.key())
                        && (plan.preferred.contains(candidate)
                            || !udp_active.contains(&candidate.root))
                        && !usable_streams.contains(&plan.stream_slot(**candidate))
                        && !sessions.contains_key(candidate)
                        && !connecting.contains(*candidate)
                }),
                &attempts,
                now,
            )
        {
            attempts.insert(candidate, now);
            connecting.insert(candidate);
            let (streams, underlay) = (streams.clone(), underlay.clone());
            dial.spawn(async move {
                let result = async {
                    let (stream, binding) = tokio::time::timeout(
                        AUTH_TIMEOUT,
                        connect_moon_tcp(candidate.address, &underlay),
                    )
                    .await??;
                    let endpoint = streams
                        .connect(stream, candidate.world, candidate.root)
                        .await?;
                    Ok((endpoint, binding))
                }
                .await;
                (candidate, result)
            });
        }
    }
}

fn bind_listener(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = if address.is_ipv6() {
        let socket = tokio::net::TcpSocket::new_v6()?;
        socket2::SockRef::from(&socket).set_only_v6(true)?;
        socket
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(64)
}

fn start_listener(
    listeners: &mut JoinSet<io::Result<()>>,
    streams: &MoonTcpStreams,
    listener: TcpListener,
) -> AbortHandle {
    let streams = streams.clone();
    listeners.spawn(async move { streams.listen(listener).await })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prefers_only_candidates_in_the_current_moon_definition() {
        let root = 3;
        let stable = "192.0.2.3:9993".parse().unwrap();
        let preferred: MoonEndpoint = "tcp://192.0.2.4:8443".parse().unwrap();
        let mut moon = Moon {
            id: 1,
            timestamp: 1,
            roots: vec![rusttier::MoonRoot {
                public_identity: "0000000003:0:".into(),
                stable_endpoints: vec![stable],
            }],
            signature: vec![],
            updates_must_be_signed_by: vec![],
            extended_endpoints: BTreeMap::from([(root, vec![preferred.clone()])]),
            has_endpoint_attachment: true,
        };
        let config = Config::default();
        let choices = Choices::from([(moon.id, (root, preferred))]);
        let mut cache = LastAnswers::new();
        let moons = std::slice::from_ref(&moon);
        let plan = config
            .with_signed_endpoints(moons)
            .with_preferences(moons, &choices)
            .resolve(&mut cache)
            .await;
        assert_eq!(plan.endpoints.len(), 2);
        assert_eq!(plan.preferred.len(), 1);
        assert!(
            plan.endpoints
                .iter()
                .any(|candidate| candidate.address == stable)
        );

        moon.extended_endpoints.clear();
        let moons = std::slice::from_ref(&moon);
        let plan = config
            .with_signed_endpoints(moons)
            .with_preferences(moons, &choices)
            .resolve(&mut cache)
            .await;
        assert!(plan.preferred.is_empty());
        assert!(plan.endpoints.is_empty());
    }

    #[tokio::test]
    async fn resolves_and_deduplicates_mixed_ports_for_one_root() {
        let endpoints = [
            "udp://192.0.2.3:9993",
            "udp://192.0.2.3:19993",
            "udp://[2001:db8::3]:9993",
            "tcp://192.0.2.3:9993",
            "udp://192.0.2.3:9993",
        ];
        let config = Config::parse(
            &BTreeMap::from([(
                "0123".into(),
                BTreeMap::from([("0000000003".into(), endpoints.map(String::from).into())]),
            )]),
            &[],
        )
        .unwrap();
        let resolved = config.resolve(&mut LastAnswers::new()).await;
        assert_eq!(resolved.endpoints.len(), 4);
        assert!(resolved.endpoints.contains(&Candidate {
            world: 0x123,
            root: 3,
            transport: MoonTransport::Tcp,
            address: "192.0.2.3:9993".parse().unwrap(),
        }));
    }

    #[tokio::test(start_paused = true)]
    async fn refreshes_moon_dns_without_discarding_fixed_or_recent_addresses() {
        let config = Config::parse(
            &BTreeMap::from([(
                "0000000123456789".into(),
                BTreeMap::from([(
                    "0123456789".into(),
                    vec![
                        "tcp://moon.example.net:8443".into(),
                        "udp://192.0.2.3:19993".into(),
                    ],
                )]),
            )]),
            &[],
        )
        .unwrap();
        let lookup = |endpoint: MoonEndpoint, answer: Option<SocketAddr>| async move {
            if matches!(endpoint.host(), rusttier::MoonEndpointHost::Ip(_)) {
                endpoint.resolve().await
            } else {
                answer
                    .map(|address| vec![address])
                    .ok_or(io::ErrorKind::TimedOut.into())
            }
        };
        let old = "192.0.2.5:8443".parse().unwrap();
        let new = "[2001:db8::5]:8443".parse().unwrap();
        let mut cache = LastAnswers::new();
        let first = config
            .resolve_with(&mut cache, |ep| lookup(ep, Some(old)))
            .await;
        assert_eq!(first.endpoints.len(), 2);
        tokio::time::advance(DNS_REFRESH).await;
        let temporarily_unavailable = config.resolve_with(&mut cache, |ep| lookup(ep, None)).await;
        assert_eq!(first, temporarily_unavailable);
        tokio::time::advance(DNS_STALE).await;
        let expired = config.resolve_with(&mut cache, |ep| lookup(ep, None)).await;
        assert_eq!(expired.endpoints.len(), 1);
        let recovered = config
            .resolve_with(&mut cache, |ep| lookup(ep, Some(new)))
            .await;
        assert_eq!(recovered.endpoints.len(), 2);
        assert!(recovered.endpoints.iter().any(|ep| ep.address == new));
        assert!(!recovered.endpoints.iter().any(|ep| ep.address == old));
    }

    #[tokio::test]
    async fn discards_unusable_dns_answers_before_limiting_candidates() {
        let config = Config::parse(
            &BTreeMap::from([(
                "1".into(),
                BTreeMap::from([("2".into(), vec!["udp://moon.example:9993".into()])]),
            )]),
            &[],
        )
        .unwrap();
        let blocked = "[2001:470::3]:9993".parse().unwrap();
        let v4 = "192.0.2.3:9993".parse().unwrap();
        let v6 = "[fd22::3]:9993".parse().unwrap();
        let mut previous = LastAnswers::new();
        let plan = config
            .resolve_with(&mut previous, |_| async { Ok(vec![v4, blocked]) })
            .await;
        assert_eq!(
            plan.endpoints
                .iter()
                .map(|ep| ep.address)
                .collect::<Vec<_>>(),
            [v4]
        );
        let refreshed = config
            .resolve_with(&mut previous, |_| async {
                let mut answers = vec![blocked; ADDRESSES_PER_FAMILY];
                answers.extend([v4, v6]);
                Ok(answers)
            })
            .await;
        assert_eq!(
            refreshed
                .endpoints
                .iter()
                .map(|ep| ep.address)
                .collect::<Vec<_>>(),
            [v4, v6]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_candidates_all_get_a_turn_when_earlier_dials_fail_fast() {
        let candidates: BTreeSet<_> = (1..=32)
            .map(|port| Candidate {
                world: 1,
                root: 2,
                transport: MoonTransport::Tcp,
                address: ([192, 0, 2, 3], port).into(),
            })
            .collect();
        let mut attempts = BTreeMap::new();
        for _ in 0..candidates.len() {
            let now = Instant::now();
            let candidate = next_dial(candidates.iter(), &attempts, now).unwrap();
            assert!(attempts.insert(candidate, now).is_none());
            tokio::time::advance(STAGGER).await;
        }
        assert_eq!(attempts.keys().next_back(), candidates.last());
        assert_eq!(
            next_dial(candidates.iter(), &attempts, Instant::now()).as_ref(),
            candidates.first()
        );
    }

    #[tokio::test]
    async fn interface_change_triggers_immediate_moon_dns_refresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let home = tempfile::tempdir().unwrap();
        let store = rusttier::DirectoryStateStore::open(home.path()).unwrap();
        let (transport, _) = rusttier::MoonTcpTransport::new(IdleTransport);
        let runtime = rusttier::NodeRuntime::start(
            store.try_clone().unwrap(),
            transport,
            rusttier::NodeOptions::default(),
        )
        .await
        .unwrap();
        let initial_config = Config::parse(
            &BTreeMap::from([(
                "0000000000000001".into(),
                BTreeMap::from([("0000000002".into(), vec!["udp://moon.example:9993".into()])]),
            )]),
            &[],
        )
        .unwrap();
        let (_config_tx, mut config_rx) = watch::channel(initial_config);
        let (_prefs_tx, mut prefs_rx) = watch::channel(Choices::default());
        let (iface_tx, mut iface_rx) = watch::channel(());
        let (resolved_tx, mut resolved_rx) = watch::channel(Arc::new(Plan::default()));
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let task = tokio::spawn(async move {
            resolve_with(
                runtime.handle(),
                &mut config_rx,
                &mut prefs_rx,
                &mut iface_rx,
                resolved_tx,
                move |_endpoint| {
                    let call = calls_ref.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let ip: SocketAddr = if call == 0 {
                            "192.0.2.10:9993"
                        } else {
                            "192.0.2.20:9993"
                        }
                        .parse()
                        .unwrap();
                        Ok(vec![ip])
                    }
                },
            )
            .await;
            let _ = runtime.shutdown().await;
            drop(store);
        });

        resolved_rx.changed().await.unwrap();
        assert!(
            resolved_rx
                .borrow()
                .endpoints
                .iter()
                .any(|c| c.address == "192.0.2.10:9993".parse().unwrap())
        );

        iface_tx.send_replace(());
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                resolved_rx.changed().await.unwrap();
                if resolved_rx
                    .borrow()
                    .endpoints
                    .iter()
                    .any(|c| c.address == "192.0.2.20:9993".parse().unwrap())
                {
                    break;
                }
            }
        })
        .await
        .unwrap();
        assert!(calls.load(Ordering::SeqCst) >= 2);
        task.abort();
        let _ = task.await;
    }

    struct IdleTransport;

    impl rusttier::WireTransport for IdleTransport {
        async fn receive(&self, _buffer: &mut [u8]) -> io::Result<rusttier::IncomingPacket> {
            std::future::pending().await
        }

        async fn send(&self, _packet: rusttier::OutgoingPacket) -> io::Result<()> {
            Ok(())
        }
    }
}
