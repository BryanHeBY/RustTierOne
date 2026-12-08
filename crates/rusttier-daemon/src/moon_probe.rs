//! Validate Moon endpoint choices and run diagnostics without changing the selected path.

use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{StreamExt, stream};
use rusttier::{
    Moon, MoonDiagnosticError, MoonEndpoint, MoonTcpStreams, MoonTransport, NodeHandle,
};
use rusttier_management_client::moon_probe::{
    MoonPathSnapshot, MoonProbeOutcome as Outcome, MoonProbeRequest, MoonProbeResult,
    MoonProbeTransport, MoonRootDefaultPath,
};
use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, timeout_at},
};

use crate::{
    moon_endpoints::Config,
    moon_preferences::Preferences,
    wire::{MoonTcpBinding, Underlay, connect_moon_tcp},
};

mod observations;

use observations::{Epoch, Observations};

const ATTEMPT: Duration = Duration::from_secs(3);
const TOTAL: Duration = Duration::from_secs(24);
const PARALLEL: usize = 8;

// Speed diagnostics are opt-in and intentionally omit endpoints and credentials.
#[cfg(feature = "peer-speed-test")]
struct MeasurementPreflight {
    enabled: bool,
    started: Instant,
    transport: &'static str,
    stage: &'static str,
}

#[cfg(feature = "peer-speed-test")]
impl MeasurementPreflight {
    fn new(transport: MoonTransport) -> Self {
        let transport = match transport {
            MoonTransport::Tcp => "tcp",
            MoonTransport::Udp => "udp",
        };
        Self {
            enabled: std::env::var_os("RUSTTIER_SPEED_DIAGNOSTICS").is_some_and(|v| v == "1"),
            started: Instant::now(),
            transport,
            stage: "slot",
        }
    }

    fn enter(&mut self, stage: &'static str) {
        self.stage = stage;
        self.record("enter");
    }

    fn record(&self, outcome: &str) {
        if self.enabled {
            let utc = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            eprintln!(
                "rusttier-speed: time_ms={utc} event=moon-preflight transport={} stage={} elapsed_ms={} outcome={outcome}",
                self.transport,
                self.stage,
                self.started.elapsed().as_millis()
            );
        }
    }
}

#[cfg(feature = "peer-speed-test")]
impl Drop for MeasurementPreflight {
    fn drop(&mut self) {
        if self.stage != "engine" {
            self.record("stopped-before-engine");
        }
    }
}

#[derive(Clone)]
pub(super) struct MoonProbe {
    config: watch::Receiver<Config>,
    preferences: Arc<Preferences>,
    streams: MoonTcpStreams,
    underlay: Underlay,
    capacity: Arc<Semaphore>,
    observations: Arc<Mutex<Observations>>,
}

impl MoonProbe {
    pub(super) fn new(
        config: watch::Receiver<Config>,
        preferences: Arc<Preferences>,
        streams: MoonTcpStreams,
        underlay: Underlay,
    ) -> Self {
        let observations = Observations::new(config.clone(), underlay.path_revision());
        Self {
            config,
            preferences,
            streams,
            underlay,
            capacity: Arc::new(Semaphore::new(PARALLEL)),
            observations: Arc::new(Mutex::new(observations)),
        }
    }

    pub(super) fn has_candidate(&self, moon: &Moon, choice: &(u64, MoonEndpoint)) -> bool {
        self.config
            .borrow()
            .with_signed_endpoints(std::slice::from_ref(moon))
            .candidates_for(moon)
            .contains(choice)
    }

    pub(super) fn preference(&self, moon: &Moon) -> Option<(u64, MoonEndpoint)> {
        self.preferences
            .get(moon.id)
            .filter(|choice| self.has_candidate(moon, choice))
    }

    pub(super) async fn choose(
        &self,
        world: u64,
        choice: Option<(u64, MoonEndpoint)>,
    ) -> io::Result<()> {
        self.preferences.set(world, choice).await
    }

    #[cfg(feature = "peer-speed-test")]
    pub(super) async fn speed_test(
        &self,
        node: &NodeHandle,
        (world, root, endpoint): (u64, u64, MoonEndpoint),
        requested_address: Option<SocketAddr>,
        network_id: u64,
        options: rusttier::PeerSpeedTestOptions,
        progress: Option<tokio::sync::mpsc::Sender<rusttier::PeerSpeedTestProgress>>,
    ) -> Result<rusttier::MoonSpeedTestResult, rusttier::PeerSpeedTestError> {
        let limits = options.validate()?;
        self.with_measurement_path(
            node,
            (world, root, endpoint),
            requested_address,
            network_id,
            |target, stream, _| async move {
                self.streams
                    .speed_test_moon_path_with_progress(node, target, stream, limits, progress)
                    .await
            },
        )
        .await
    }

    #[cfg(feature = "peer-speed-test")]
    pub(super) async fn measurement(
        &self,
        node: &NodeHandle,
        target: (u64, u64, MoonEndpoint),
        requested_address: Option<SocketAddr>,
        network_id: u64,
        options: rusttier::PeerSpeedTestOptions,
        (mode, observer): (
            rusttier::PeerMeasurementMode,
            rusttier::PeerMeasurementObserver,
        ),
    ) -> Result<rusttier::MoonMeasurementResult, rusttier::PeerSpeedTestError> {
        let limits = options.validate_measurement()?;
        self.with_measurement_path(
            node,
            target,
            requested_address,
            network_id,
            |target, mut stream, binding| async move {
                if let Some(binding) = binding {
                    self.streams
                        .measurement_moon_tcp_with_connector(
                            node,
                            target,
                            (limits, mode),
                            observer,
                            |address| {
                                let first = stream.take();
                                let binding = binding.clone();
                                async move {
                                    if let Some(first) = first {
                                        return Ok(first);
                                    }
                                    let (stream, actual) = tokio::time::timeout(
                                        ATTEMPT,
                                        connect_moon_tcp(address, &self.underlay),
                                    )
                                    .await
                                    .map_err(|_| rusttier::PeerSpeedTestError::Timeout)?
                                    .map_err(|_| rusttier::PeerSpeedTestError::Unavailable)?;
                                    if actual != binding {
                                        return Err(rusttier::PeerSpeedTestError::Unavailable);
                                    }
                                    Ok(stream)
                                }
                            },
                        )
                        .await
                } else {
                    self.streams
                        .measurement_moon_path_with_observer(
                            node, target, None, limits, mode, observer,
                        )
                        .await
                }
            },
        )
        .await
    }

    #[cfg(feature = "peer-speed-test")]
    async fn with_measurement_path<T, F>(
        &self,
        node: &NodeHandle,
        (world, root, endpoint): (u64, u64, MoonEndpoint),
        requested_address: Option<SocketAddr>,
        network_id: u64,
        measure: impl FnOnce(
            rusttier::MoonSpeedTestTarget,
            Option<tokio::net::TcpStream>,
            Option<MoonTcpBinding>,
        ) -> F,
    ) -> Result<T, rusttier::PeerSpeedTestError>
    where
        F: std::future::Future<Output = Result<T, rusttier::PeerSpeedTestError>>,
    {
        use rusttier::PeerSpeedTestError as Error;
        let transport = endpoint.transport();
        let mut trace = MeasurementPreflight::new(transport);
        trace.record("enter");
        let acquire = || async {
            tokio::time::timeout(ATTEMPT, self.capacity.acquire())
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(|_| Error::Unavailable)
        };
        let slot = acquire().await?;
        trace.enter("credentials");
        let peers = node.peer_speed_test_networks(vec![root]).await?;
        let peer_verified = peers
            .get(&root)
            .is_some_and(|networks| networks.contains(&network_id));
        trace.record(if peer_verified {
            "cached"
        } else {
            "not-cached"
        });
        trace.enter("resolve");
        let addresses = tokio::time::timeout(ATTEMPT, endpoint.resolve())
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Unavailable)?;
        let addresses = speed_test_addresses(addresses, requested_address)?;
        trace.enter("verify-config");
        let choice = (root, endpoint);
        let still_configured = || async {
            Ok::<_, rusttier::RuntimeError>(
                node.moons()
                    .await?
                    .iter()
                    .any(|moon| moon.id == world && self.has_candidate(moon, &choice)),
            )
        };
        if !still_configured().await? {
            return Err(Error::Unavailable);
        }
        let (address, _slot) = if let [address] = addresses.as_slice()
            && peer_verified
        {
            (*address, slot)
        } else {
            // Resolve a hostname to one authenticated address before measuring it.
            // The lightweight checks use the same global limit as other probes.
            drop(slot);
            trace.enter("authenticated-path-probe");
            let deadline = Instant::now() + ATTEMPT;
            let probes = stream::iter(addresses)
                .map(|address| {
                    let endpoint = choice.1.clone();
                    let transport = endpoint.transport();
                    retry_speed_path(transport, deadline, move |attempt_deadline| {
                        self.attempt(
                            node,
                            world,
                            root,
                            endpoint.clone(),
                            address,
                            attempt_deadline,
                        )
                    })
                })
                .buffer_unordered(PARALLEL);
            let address = verified_speed_address(probes).await.inspect_err(|error| {
                trace.record(if matches!(error, Error::Timeout) {
                    "timed-out"
                } else {
                    "unavailable"
                });
            })?;
            trace.record("verified");
            trace.enter("reacquire-slot");
            (address, acquire().await?)
        };
        let tcp = if transport == MoonTransport::Tcp {
            trace.enter("tcp-connect");
            Some(
                tokio::time::timeout(ATTEMPT, connect_moon_tcp(address, &self.underlay))
                    .await
                    .map_err(|_| Error::Timeout)?
                    .map_err(|_| Error::Unavailable)?,
            )
        } else {
            None
        };
        let (stream, binding) = tcp.map_or((None, None), |(stream, binding)| {
            (Some(stream), Some(binding))
        });
        let check_path = async {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                if binding
                    .as_ref()
                    .is_some_and(|binding| !binding.allowed(&self.underlay, address))
                {
                    return Err(Error::Unavailable);
                }
                if !still_configured().await? {
                    return Err(Error::Unavailable);
                }
            }
        };
        let target = rusttier::MoonSpeedTestTarget {
            world,
            root,
            address,
            network_id,
        };
        trace.enter("engine");
        let measure = measure(target, stream, binding.clone());
        tokio::select! {
            biased;
            result = check_path => result,
            result = measure => result,
        }
    }

    pub(super) async fn path_snapshot(
        &self,
        node: &NodeHandle,
        moon: &Moon,
    ) -> Result<Option<MoonPathSnapshot>, rusttier::RuntimeError> {
        let epoch = self.observation_epoch();
        let mut core_default_paths = Vec::new();
        for root in moon.roots.iter().filter_map(|root| root.node_address()) {
            let Ok(Some(peer)) = node.peer(root).await else {
                continue;
            };
            // The native preferred bit describes the ordinary non-flow default,
            // not an authenticated probe verdict or the path of a bonded flow.
            if peer.bonded {
                continue;
            }
            let Some(path) = peer
                .paths
                .iter()
                .find(|p| p.preferred && !p.expired && p.last_receive != 0)
            else {
                continue;
            };
            let transport = match self.streams.peer_path_transport(path.local_socket) {
                Some(MoonTransport::Udp) => MoonProbeTransport::Udp,
                Some(MoonTransport::Tcp) => MoonProbeTransport::Tcp,
                None => continue,
            };
            core_default_paths.push(MoonRootDefaultPath {
                root: format!("{root:010x}"),
                address: path.remote,
                transport,
            });
        }
        // A definition update during the asynchronous core reads invalidates the
        // complete response, not just its cached observations.
        if !node
            .moons()
            .await?
            .iter()
            .any(|definition| definition == moon)
        {
            return Ok(None);
        }
        let preferred = self
            .preference(moon)
            .as_ref()
            .map(crate::moon_preferences::to_json);
        let mut cache = self
            .observations
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if cache.epoch(self.underlay.path_revision()) != epoch {
            core_default_paths.clear();
        }
        Ok(Some(MoonPathSnapshot {
            timestamp: moon.timestamp,
            signature: hex::encode(&moon.signature),
            preferred,
            observed: cache.read(moon, Instant::now()),
            core_default_paths,
        }))
    }

    fn observation_epoch(&self) -> Epoch {
        self.observations
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .epoch(self.underlay.path_revision())
    }

    pub(super) async fn run(
        &self,
        node: &NodeHandle,
        moon: Moon,
        selection: MoonProbeRequest,
    ) -> io::Result<Vec<MoonProbeResult>> {
        let root = selection
            .root
            .as_deref()
            .map(|root| {
                let id = u64::from_str_radix(root, 16).unwrap_or(0);
                if root.len() != 10 || !root.bytes().all(|byte| byte.is_ascii_hexdigit()) || id == 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid Moon root ID",
                    ));
                }
                Ok(id)
            })
            .transpose()?;
        let endpoint = selection
            .endpoint
            .as_deref()
            .map(str::parse::<MoonEndpoint>)
            .transpose()?;
        let transport = selection.transport.map(|transport| match transport {
            MoonProbeTransport::Udp => MoonTransport::Udp,
            MoonProbeTransport::Tcp => MoonTransport::Tcp,
        });
        let epoch = self.observation_epoch();
        let candidates = self
            .config
            .borrow()
            .with_signed_endpoints(std::slice::from_ref(&moon))
            .candidates_for(&moon)
            .into_iter()
            .filter(|(id, candidate)| {
                moon.roots
                    .iter()
                    .any(|root| root.node_address() == Some(*id))
                    && root.is_none_or(|root| *id == root)
                    && endpoint
                        .as_ref()
                        .is_none_or(|endpoint| candidate == endpoint)
                    && transport.is_none_or(|transport| candidate.transport() == transport)
            })
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no matching Moon endpoints",
            ));
        }
        let deadline = Instant::now() + TOTAL;
        let mut resolved = stream::iter(candidates)
            .map(|(root, endpoint)| async move {
                let answers = timeout_at(deadline, endpoint.resolve()).await;
                (root, endpoint, answers)
            })
            .buffered(PARALLEL);
        let mut attempts = Vec::new();
        let mut results = Vec::new();
        while let Some((root, endpoint, answers)) = resolved.next().await {
            match answers {
                Ok(Ok(addresses)) if !addresses.is_empty() => {
                    for address in MoonEndpoint::diagnostic_addresses(addresses) {
                        attempts.push((root, endpoint.clone(), address));
                    }
                }
                answers => {
                    let mut result = reply(root, &endpoint, None);
                    result.outcome = Outcome::DnsFailed;
                    result.detail = Some(match answers {
                        Ok(Err(error)) => error.to_string(),
                        Ok(Ok(_)) => "no usable DNS addresses".into(),
                        Err(_) => "diagnostic deadline expired during DNS resolution".into(),
                    });
                    results.push((Instant::now(), result));
                }
            }
        }
        let world = moon.id;
        let mut probes = stream::iter(attempts)
            .map(|(root, endpoint, address)| async move {
                let result = self
                    .attempt(node, world, root, endpoint, address, deadline)
                    .await;
                (Instant::now(), result)
            })
            .buffered(PARALLEL);
        while let Some(result) = probes.next().await {
            results.push(result);
        }
        // Do not publish observations gathered across an underlay/configuration
        // transition or after the signed definition has changed or been removed.
        if node
            .moons()
            .await
            .is_ok_and(|current| current.iter().any(|definition| definition == &moon))
        {
            let mut cache = self
                .observations
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if cache.epoch(self.underlay.path_revision()) == epoch {
                cache.store(&moon, results.iter().cloned(), Instant::now());
            }
        }
        results.sort_by(|(_, a), (_, b)| {
            (&a.root, &a.endpoint, a.address).cmp(&(&b.root, &b.endpoint, b.address))
        });
        Ok(results.into_iter().map(|(_, result)| result).collect())
    }

    async fn attempt(
        &self,
        node: &NodeHandle,
        world: u64,
        root: u64,
        endpoint: MoonEndpoint,
        address: SocketAddr,
        deadline: Instant,
    ) -> MoonProbeResult {
        let mut result = reply(root, &endpoint, Some(address));
        let Ok(Ok(_permit)) = timeout_at(deadline, self.capacity.acquire()).await else {
            result.outcome = Outcome::TimedOut;
            result.detail = Some("diagnostic deadline expired before the attempt".into());
            return result;
        };
        let deadline = deadline.min(Instant::now() + ATTEMPT);
        let attempt = timeout_at(deadline, async {
            let tcp = if endpoint.transport() == MoonTransport::Tcp {
                let (tcp, _) = connect_moon_tcp(address, &self.underlay).await?;
                result.tcp_connected = true;
                Some(tcp)
            } else {
                None
            };
            self.streams
                .probe_moon_path(node, world, root, address, tcp)
                .await
        })
        .await;
        match attempt {
            Ok(Ok(elapsed)) => {
                result.outcome = Outcome::Verified;
                result.elapsed_ms = Some(elapsed);
            }
            Ok(Err(error)) => {
                result.outcome = match &error {
                    MoonDiagnosticError::Transport(io)
                        if io.kind() == io::ErrorKind::ConnectionRefused =>
                    {
                        Outcome::Refused
                    }
                    _ if result.tcp_connected => Outcome::Unverified,
                    _ => Outcome::Unavailable,
                };
                result.detail = Some(error.to_string());
            }
            Err(_) => {
                result.outcome = if result.tcp_connected {
                    Outcome::Unverified
                } else {
                    Outcome::TimedOut
                }
            }
        }
        result
    }
}

#[cfg(feature = "peer-speed-test")]
fn speed_test_addresses(
    addresses: Vec<SocketAddr>,
    requested: Option<SocketAddr>,
) -> Result<Vec<SocketAddr>, rusttier::PeerSpeedTestError> {
    use rusttier::PeerSpeedTestError as Error;
    match requested {
        Some(requested) => addresses
            .into_iter()
            .find(|address| *address == requested)
            .map(|address| vec![address])
            .ok_or(Error::InvalidOptions),
        None if addresses.is_empty() => Err(Error::Unavailable),
        None => Ok(MoonEndpoint::diagnostic_addresses(addresses)),
    }
}

/// A native UDP HELLO is a single datagram. Allow a lost request or reply
/// within the existing preflight budget; each attempt still authenticates
/// the same Moon identity and exact address on a fresh native ticket.
#[cfg(feature = "peer-speed-test")]
async fn retry_speed_path<F>(
    transport: MoonTransport,
    deadline: Instant,
    mut probe: impl FnMut(Instant) -> F,
) -> MoonProbeResult
where
    F: Future<Output = MoonProbeResult>,
{
    if transport == MoonTransport::Udp {
        for _ in 0..2 {
            let now = Instant::now();
            let short = now + Duration::from_millis(750);
            if short >= deadline {
                break;
            }
            let result = probe(short).await;
            if result.outcome != Outcome::TimedOut {
                return result;
            }
        }
    }
    probe(deadline).await
}

#[cfg(feature = "peer-speed-test")]
async fn verified_speed_address(
    attempts: impl futures_util::Stream<Item = MoonProbeResult>,
) -> Result<SocketAddr, rusttier::PeerSpeedTestError> {
    use rusttier::PeerSpeedTestError as Error;
    futures_util::pin_mut!(attempts);
    let mut timed_out = false;
    while let Some(result) = attempts.next().await {
        if result.outcome == Outcome::Verified
            && let Some(address) = result.address
        {
            return Ok(address);
        }
        timed_out |= result.outcome == Outcome::TimedOut;
    }
    if timed_out {
        Err(Error::Timeout)
    } else {
        Err(Error::Unavailable)
    }
}

fn reply(root: u64, endpoint: &MoonEndpoint, address: Option<SocketAddr>) -> MoonProbeResult {
    MoonProbeResult {
        root: format!("{root:010x}"),
        endpoint: endpoint.to_string(),
        address,
        tcp_connected: false,
        outcome: Outcome::Unavailable,
        elapsed_ms: None,
        detail: None,
    }
}

#[cfg(all(test, feature = "peer-speed-test"))]
#[test]
fn moon_speed_test_address_must_match_current_resolution_and_port() {
    use rusttier::PeerSpeedTestError;
    let ipv4 = "192.0.2.3:18443".parse().unwrap();
    let ipv6 = "[fd42::3]:18443".parse().unwrap();
    let supplied = "192.0.2.3:9993".parse().unwrap();
    assert_eq!(
        speed_test_addresses(vec![ipv6, ipv4, ipv4], None).unwrap(),
        vec![ipv4, ipv6]
    );
    assert_eq!(
        speed_test_addresses(vec![ipv4, ipv6], Some(ipv6)).unwrap(),
        vec![ipv6]
    );
    assert!(matches!(
        speed_test_addresses(vec![ipv4, ipv6], Some(supplied)),
        Err(PeerSpeedTestError::InvalidOptions)
    ));
    assert!(matches!(
        speed_test_addresses(Vec::new(), None),
        Err(PeerSpeedTestError::Unavailable)
    ));
}

#[cfg(all(test, feature = "peer-speed-test"))]
#[tokio::test]
async fn moon_speed_test_selects_an_authenticated_address_on_the_same_port() {
    use rusttier::PeerSpeedTestError;
    let endpoint = "tcp://moon.example.net:18443".parse().unwrap();
    let first = "192.0.2.2:18443".parse().unwrap();
    let second = "192.0.2.3:18443".parse().unwrap();
    let mut unreachable = reply(1, &endpoint, Some(first));
    unreachable.outcome = Outcome::Refused;
    let mut reachable = reply(1, &endpoint, Some(second));
    reachable.outcome = Outcome::Verified;
    assert!(matches!(
        verified_speed_address(stream::iter([unreachable.clone()])).await,
        Err(PeerSpeedTestError::Unavailable)
    ));
    assert_eq!(
        verified_speed_address(stream::iter([unreachable, reachable]))
            .await
            .unwrap(),
        second
    );
}

#[cfg(all(test, feature = "peer-speed-test"))]
#[tokio::test]
async fn udp_speed_preflight_retries_lost_reply_without_widening_the_budget() {
    let deadline = Instant::now() + Duration::from_secs(3);
    let endpoint = "udp://moon.example.net:9993".parse().unwrap();
    let address = "192.0.2.1:9993".parse().unwrap();
    let mut calls = Vec::new();
    let result = retry_speed_path(MoonTransport::Udp, deadline, |cutoff| {
        calls.push(cutoff);
        let mut result = reply(7, &endpoint, Some(address));
        result.outcome = if calls.len() == 1 {
            Outcome::TimedOut
        } else {
            Outcome::Verified
        };
        std::future::ready(result)
    })
    .await;
    assert_eq!(result.outcome, Outcome::Verified);
    assert_eq!(result.address, Some(address));
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|&cutoff| cutoff < deadline));

    let mut calls = Vec::new();
    let result = retry_speed_path(MoonTransport::Udp, deadline, |cutoff| {
        calls.push(cutoff);
        let mut result = reply(7, &endpoint, Some(address));
        result.outcome = Outcome::TimedOut;
        std::future::ready(result)
    })
    .await;
    assert_eq!(result.outcome, Outcome::TimedOut);
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2], deadline);
}

#[cfg(all(test, feature = "peer-speed-test"))]
#[tokio::test]
async fn speed_preflight_does_not_retry_unavailable_identity_or_tcp() {
    let deadline = Instant::now() + Duration::from_secs(3);
    for transport in [MoonTransport::Udp, MoonTransport::Tcp] {
        let endpoint = "udp://moon.example.net:9993".parse().unwrap();
        let mut calls = 0;
        let outcome = if transport == MoonTransport::Udp {
            Outcome::Unavailable
        } else {
            Outcome::TimedOut
        };
        let result = retry_speed_path(transport, deadline, |_| {
            calls += 1;
            let mut result = reply(7, &endpoint, None);
            result.outcome = outcome;
            std::future::ready(result)
        })
        .await;
        assert_eq!(calls, 1);
        assert_eq!(result.outcome, outcome);
    }
}
