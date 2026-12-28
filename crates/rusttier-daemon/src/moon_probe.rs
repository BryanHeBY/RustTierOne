//! Validate Moon endpoint choices and run diagnostics without changing the selected path.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use futures_util::{StreamExt, stream};
use rusttier::{
    Moon, MoonDiagnosticError, MoonEndpoint, MoonTcpStreams, MoonTransport, NodeHandle,
};
use rusttier_management_client::moon_probe::{
    MoonProbeOutcome as Outcome, MoonProbeRequest, MoonProbeResult, MoonProbeTransport,
};
use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, timeout_at},
};

use crate::{
    moon_endpoints::Config,
    moon_preferences::Preferences,
    wire::{Underlay, connect_moon_tcp},
};

#[cfg(feature = "peer-speed-test")]
mod measurement;
#[cfg(feature = "peer-speed-test")]
pub(crate) use measurement::MoonTest;

const ATTEMPT: Duration = Duration::from_secs(3);
const TOTAL: Duration = Duration::from_secs(24);
const PARALLEL: usize = 8;

#[derive(Clone)]
pub(super) struct MoonProbe {
    config: watch::Receiver<Config>,
    preferences: Arc<Preferences>,
    streams: MoonTcpStreams,
    underlay: Underlay,
    capacity: Arc<Semaphore>,
    #[cfg(feature = "peer-speed-test")]
    transport: crate::wire::TransportStatus,
}

impl MoonProbe {
    pub(super) fn new(
        config: watch::Receiver<Config>,
        preferences: Arc<Preferences>,
        streams: MoonTcpStreams,
        underlay: Underlay,
        #[cfg(feature = "peer-speed-test")] transport: crate::wire::TransportStatus,
    ) -> Self {
        Self {
            config,
            preferences,
            streams,
            underlay,
            #[cfg(feature = "peer-speed-test")]
            transport,
            capacity: Arc::new(Semaphore::new(PARALLEL)),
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
                    results.push(result);
                }
            }
        }
        let mut probes = stream::iter(attempts)
            .map(|(root, endpoint, address)| {
                self.attempt(node, moon.id, root, endpoint, address, deadline)
            })
            .buffered(PARALLEL);
        while let Some(result) = probes.next().await {
            results.push(result);
        }
        results.sort_by(|a, b| {
            (&a.root, &a.endpoint, a.address).cmp(&(&b.root, &b.endpoint, b.address))
        });
        Ok(results)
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
