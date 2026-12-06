//! Run bounded, authenticated diagnostics independently of Moon path selection.

use std::{collections::BTreeSet, io, net::SocketAddr, sync::Arc, time::Duration};

use futures_util::{StreamExt, stream};
use rusttier::{
    Moon, MoonEndpoint, MoonTcpStreams, MoonTransport, NodeHandle, ResolvedMoonEndpoint,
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
    wire::{Underlay, connect_moon_tcp},
};

const ATTEMPT: Duration = Duration::from_secs(3);
const TOTAL: Duration = Duration::from_secs(24);
const PARALLEL: usize = 8;

#[derive(Clone)]
pub(super) struct MoonProbe {
    config: watch::Receiver<Config>,
    streams: MoonTcpStreams,
    underlay: Underlay,
    capacity: Arc<Semaphore>,
}

impl MoonProbe {
    pub(super) fn new(
        config: watch::Receiver<Config>,
        streams: MoonTcpStreams,
        underlay: Underlay,
    ) -> Self {
        Self {
            config,
            streams,
            underlay,
            capacity: Arc::new(Semaphore::new(PARALLEL)),
        }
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
                    let addresses: BTreeSet<_> = addresses.into_iter().collect();
                    for address in addresses
                        .iter()
                        .filter(|address| address.is_ipv4())
                        .take(4)
                        .chain(addresses.iter().filter(|address| address.is_ipv6()).take(4))
                    {
                        attempts.push((root, endpoint.clone(), *address));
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
        let mut stream = None;
        let attempt = timeout_at(deadline, async {
            let target = if endpoint.transport() == MoonTransport::Tcp {
                let (tcp, _) = connect_moon_tcp(address, &self.underlay).await?;
                result.tcp_connected = true;
                let target = self.streams.connect(tcp, world, root).await?;
                stream = target
                    .stream_socket()
                    .map(|id| TemporaryStream(&self.streams, id));
                target
            } else {
                ResolvedMoonEndpoint::udp(world, root, address)
            };
            let id = node
                .start_moon_diagnostic(target)
                .await
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::other("Moon probe unavailable on the selected path"))?;
            loop {
                if let Some(elapsed) = node
                    .moon_diagnostic_latency(id)
                    .await
                    .map_err(io::Error::other)?
                {
                    return Ok::<_, io::Error>(elapsed);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        match attempt {
            Ok(Ok(elapsed)) => {
                result.outcome = Outcome::Verified;
                result.elapsed_ms = Some(elapsed);
            }
            Ok(Err(error)) => {
                result.outcome = match error.kind() {
                    io::ErrorKind::ConnectionRefused => Outcome::Refused,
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

struct TemporaryStream<'a>(&'a MoonTcpStreams, i64);

impl Drop for TemporaryStream<'_> {
    fn drop(&mut self) {
        self.0.close(self.1);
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
