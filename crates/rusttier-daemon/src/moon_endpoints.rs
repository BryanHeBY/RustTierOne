//! Resolve configured Moon roots and manage their optional direct TCP paths.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{StreamExt, stream};
use rusttier::{
    MoonEndpoint, MoonTcpStreams, MoonTransport, NodeHandle, ResolvedMoonEndpoint, RuntimeError,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use crate::wire::{MoonTcpBinding, Underlay, connect_moon_tcp};

const DNS_REFRESH: Duration = Duration::from_secs(15);
const DNS_STALE: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(5);
const AUTH_TIMEOUT: Duration = Duration::from_secs(4);
const STAGGER: Duration = Duration::from_millis(250);
const MAX_ENDPOINTS: usize = 32;
const ADDRESSES_PER_FAMILY: usize = 4;
const MAX_CONNECTING: usize = 4;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct Config {
    endpoints: Vec<ConfiguredEndpoint>,
    listen: BTreeSet<SocketAddr>,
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
        })
    }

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
            let ipv4 = addresses.iter().copied().filter(SocketAddr::is_ipv4);
            let ipv6 = addresses.iter().copied().filter(SocketAddr::is_ipv6);
            endpoints.extend(
                ipv4.take(ADDRESSES_PER_FAMILY)
                    .chain(ipv6.take(ADDRESSES_PER_FAMILY))
                    .map(|address| Candidate {
                        world: *world,
                        root: *root,
                        address,
                        transport: endpoint.transport(),
                    }),
            );
            cache.insert(key, (observed, addresses));
        }
        *previous = cache;
        Plan {
            endpoints,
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

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Plan {
    endpoints: BTreeSet<Candidate>,
    listen: BTreeSet<SocketAddr>,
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
    streams: MoonTcpStreams,
    underlay: Underlay,
) {
    let (resolved, plans) = watch::channel(Plan::default());
    tokio::select! {
        _ = resolve(config, resolved) => {},
        result = supervise(node, plans, streams, underlay) => {
            if let Err(error) = result {
                eprintln!("rusttier-one Moon endpoint service stopped: {error}");
            }
        },
    }
}

async fn resolve(mut config: watch::Receiver<Config>, resolved: watch::Sender<Plan>) {
    let mut answers = LastAnswers::new();
    loop {
        let desired = config.borrow_and_update().clone();
        let next = tokio::select! {
            plan = desired.resolve(&mut answers) => plan,
            update = config.changed() => {
                if update.is_err() { return; }
                continue;
            }
        };
        resolved.send_if_modified(|previous| {
            if *previous == next {
                return false;
            }
            *previous = next;
            true
        });
        tokio::select! {
            _ = tokio::time::sleep(DNS_REFRESH), if !desired.endpoints.is_empty() => {},
            update = config.changed() => {
                if update.is_err() { return; }
            }
        }
    }
}

async fn supervise(
    node: NodeHandle,
    mut plans: watch::Receiver<Plan>,
    streams: MoonTcpStreams,
    underlay: Underlay,
) -> Result<(), RuntimeError> {
    let mut dial = JoinSet::<DialResult>::new();
    let mut closed = streams.closed_streams();
    let mut attempts = BTreeMap::<Candidate, Instant>::new();
    let mut connecting = BTreeSet::new();
    let mut sessions = BTreeMap::<Candidate, Stream>::new();
    let mut installed = BTreeSet::new();
    let mut listeners = JoinSet::new();
    let mut listening = BTreeMap::<SocketAddr, AbortHandle>::new();
    let mut retry_listening = Instant::now();
    let mut retry_udp = Instant::now();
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
            _ = tick.tick(), if enabled || !listeners.is_empty() || !sessions.is_empty() => true,
        };
        let plan = plans.borrow_and_update().clone();
        let now = Instant::now();
        let approved: BTreeSet<_> = if enabled {
            node.moons()
                .await?
                .into_iter()
                .flat_map(|moon| {
                    moon.roots.into_iter().filter_map(move |root| {
                        let (root, _) = root.public_identity.split_once(':')?;
                        Some((moon.id, u64::from_str_radix(root, 16).ok()?))
                    })
                })
                .collect()
        } else {
            BTreeSet::new()
        };

        let requested_listeners = if approved.iter().any(|(_, root)| *root == node.id().as_u64()) {
            plan.listen
        } else {
            BTreeSet::new()
        };
        if now >= retry_listening {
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
            for address in &requested_listeners {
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

        let mut udp_active = BTreeSet::new();
        let mut verified = BTreeSet::new();
        let mut inspected = BTreeSet::new();
        for candidate in &plan.endpoints {
            if approved.contains(&candidate.key())
                && inspected.insert(candidate.root)
                && let Some(peer) = node.peer(candidate.root).await?
            {
                for path in peer.paths.into_iter().filter(|path| !path.expired) {
                    if let Some(socket) = sessions.values().find_map(|session| {
                        let socket = session.endpoint.stream_socket()?;
                        (socket as u64 == path.local_socket).then_some(socket)
                    }) {
                        verified.insert(socket);
                    } else if path.local_socket < (1 << 62) {
                        udp_active.insert(candidate.root);
                    }
                }
            }
        }

        let mut usable_streams = BTreeSet::new();
        let winners: BTreeMap<_, _> = sessions
            .iter()
            .filter_map(|(candidate, session)| {
                let socket = session.endpoint.stream_socket()?;
                (verified.contains(&socket) && streams.is_connected(socket))
                    .then_some((candidate.key(), socket))
            })
            .collect();
        let mut retired = Vec::new();
        sessions.retain(|candidate, session| {
            let socket = session.endpoint.stream_socket().unwrap();
            let connected = plan.endpoints.contains(candidate)
                && approved.contains(&candidate.key())
                && streams.is_connected(socket)
                && session.binding.allowed(&underlay, candidate.address)
                && winners
                    .get(&candidate.key())
                    .is_none_or(|winner| *winner == socket)
                && (verified.contains(&socket) || now - session.started < AUTH_TIMEOUT);
            if connected {
                if verified.contains(&socket) {
                    usable_streams.insert(candidate.key());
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
            .map(|entry| ResolvedMoonEndpoint::udp(entry.world, entry.root, entry.address));
        let next: BTreeSet<_> = udp
            .chain(sessions.values().map(|session| session.endpoint))
            .collect();
        if next != installed {
            node.replace_moon_endpoints(next.iter().copied().collect())
                .await?;
            for endpoint in next.difference(&installed).copied() {
                node.probe_moon_endpoint(endpoint).await?;
            }
            installed = next;
        }
        if now >= retry_udp {
            for endpoint in installed.iter().filter(|endpoint| {
                endpoint.stream_socket().is_none() && !udp_active.contains(&endpoint.root)
            }) {
                node.probe_moon_endpoint(*endpoint).await?;
            }
            retry_udp = now + RETRY;
        }

        attempts.retain(|candidate, _| plan.endpoints.contains(candidate));
        if may_dial
            && dial.len() < MAX_CONNECTING
            && let Some(&candidate) = plan.endpoints.iter().find(|candidate| {
                candidate.transport == MoonTransport::Tcp
                    && approved.contains(&candidate.key())
                    && !udp_active.contains(&candidate.root)
                    && !usable_streams.contains(&candidate.key())
                    && !sessions.contains_key(candidate)
                    && !connecting.contains(*candidate)
                    && attempts
                        .get(candidate)
                        .is_none_or(|previous| now.duration_since(*previous) >= RETRY)
            })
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
}
