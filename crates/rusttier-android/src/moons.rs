//! Apply Android Moon edits on the existing VPN session and report their results.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rusttier::{MoonDiagnosticError, MoonEndpoint, MoonTcpStreams, MoonTransport, NodeHandle};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use super::bridge::Host;
use super::{moon_paths, wire::Binding};

#[derive(Deserialize)]
struct Edit {
    token: String,
    id: String,
    seed: Option<String>,
    name: Option<String>,
    definition: Option<String>,
    remove: bool,
}

impl Edit {
    async fn apply(self, node: &NodeHandle) -> Result<(), String> {
        let world = hex_id(&self.id, 16)?;
        if self.remove {
            return node.deorbit(world).await.map_err(|error| error.to_string());
        }
        let seed = self
            .seed
            .as_deref()
            .map(|value| hex_id(value, 10))
            .transpose()?;
        let definition = self
            .definition
            .map(hex::decode)
            .transpose()
            .map_err(|error| error.to_string())?;
        node.configure_moon(world, seed, self.name, definition)
            .await
            .map_err(|error| error.to_string())
    }
}

pub(super) fn hex_id(value: &str, width: usize) -> Result<u64, String> {
    if value.len() == width
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && let Ok(id) = u64::from_str_radix(value, 16)
        && id != 0
    {
        return Ok(id);
    }
    Err("invalid Moon or seed ID".to_owned())
}

#[derive(Deserialize)]
struct ProbeRequest {
    #[serde(rename = "requestId")]
    request_id: Option<String>,
    revision: Option<u64>,
    world: String,
    root: Option<String>,
    endpoint: Option<String>,
}

impl ProbeRequest {
    fn target(&self) -> Result<Option<(u64, MoonEndpoint)>, String> {
        match (&self.root, &self.endpoint) {
            (None, None) => Ok(None),
            (Some(root), Some(endpoint)) => Ok(Some((
                hex_id(root, 10)?,
                endpoint
                    .parse::<MoonEndpoint>()
                    .map_err(|error| error.to_string())?,
            ))),
            _ => Err("Moon probe requires both the root and endpoint".to_owned()),
        }
    }
}

pub(super) async fn probe_requests(
    host: &Arc<Host>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    mut bindings: watch::Receiver<Arc<Binding>>,
    mut requests: watch::Receiver<String>,
) {
    while requests.changed().await.is_ok() {
        let request = requests.borrow_and_update().clone();
        let Ok(request) = serde_json::from_str::<ProbeRequest>(&request) else {
            continue;
        };
        let world = &request.world;
        let result = match hex_id(world, 16) {
            Ok(id) => match node.moons().await {
                Ok(moons) => moons.into_iter().find(|moon| moon.id == id),
                Err(_) => None,
            },
            Err(_) => None,
        };
        let Some(moon) = result else {
            let _ = host.publish_moon_probe(
                &json!({"id": world, "requestId": request.request_id, "results": [], "unavailable": true, "errorStage": "definition"}).to_string(),
            );
            continue;
        };
        let mut endpoints = moon.endpoint_candidates();
        let target = request.target();
        if let Ok(Some(target)) = &target {
            // Restrict network requests to the signed definition for this exact root.
            endpoints.retain(|endpoint| endpoint == target);
        }
        if request
            .revision
            .is_some_and(|revision| revision != moon.timestamp)
            || target.is_err()
            || endpoints.is_empty()
        {
            let _ = host.publish_moon_probe(
                &json!({"id": world, "requestId": request.request_id, "revision": moon.timestamp, "results": [], "unavailable": true, "errorStage": "target"}).to_string(),
            );
            continue;
        }
        let binding = bindings.borrow_and_update().id();
        let deadline = Instant::now() + Duration::from_secs(24);
        let measure = async {
            let mut results = Vec::new();
            for (root, endpoint) in endpoints {
                let addresses = timeout_at(
                    deadline,
                    moon_paths::resolve_addresses(host, binding, &endpoint),
                )
                .await;
                if let Ok(Ok(addresses)) = addresses
                    && !addresses.is_empty()
                {
                    for address in addresses {
                        let result = probe_address(
                            host,
                            node,
                            streams,
                            (moon.id, root),
                            &endpoint,
                            (binding, address),
                            deadline,
                        )
                        .await;
                        results.push(json!({"root": format!("{root:010x}"), "endpoint": endpoint.to_string(),
                            "address": address, "outcome": result.status, "elapsedMs": result.elapsed}));
                    }
                } else {
                    results.push(json!({"root": format!("{root:010x}"), "endpoint": endpoint.to_string(), "outcome": "dns-failed"}));
                }
            }
            json!({"id": world, "requestId": request.request_id, "revision": moon.timestamp, "results": results})
        };
        let result = tokio::select! {
            biased;
            _ = bindings.changed() => json!({"id": world, "requestId": request.request_id, "revision": moon.timestamp, "results": [], "unavailable": true, "errorStage": "binding"}),
            _ = tokio::time::sleep_until(deadline) => json!({"id": world, "requestId": request.request_id, "revision": moon.timestamp, "results": [], "unavailable": true, "errorStage": "timeout"}),
            result = measure => result,
        };
        let _ = host.publish_moon_probe(&result.to_string());
    }
}

pub(super) struct AddressProbe {
    pub(super) status: &'static str,
    elapsed: Option<u64>,
}

pub(super) async fn probe_address<H: moon_paths::MoonHost + ?Sized>(
    host: &H,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    (world, root): (u64, u64),
    endpoint: &MoonEndpoint,
    (binding, address): (i64, SocketAddr),
    deadline: Instant,
) -> AddressProbe {
    let deadline = deadline.min(Instant::now() + Duration::from_secs(3));
    let mut connected = false;
    let outcome = timeout_at(deadline, async {
        if endpoint.transport() == MoonTransport::Tcp {
            let stream = moon_paths::connect(host, binding, address).await?;
            connected = true;
            streams
                .probe_moon_path(node, world, root, address, Some(stream))
                .await
        } else {
            let path = rusttier::ResolvedMoonEndpoint::udp_on_socket(world, root, address, binding)
                .ok_or(MoonDiagnosticError::Unavailable)?;
            node.probe_moon_path(path).await
        }
    })
    .await;
    let (status, elapsed) = match outcome {
        Ok(Ok(elapsed)) => ("verified", Some(elapsed)),
        Ok(Err(MoonDiagnosticError::Transport(error)))
            if error.kind() == std::io::ErrorKind::ConnectionRefused =>
        {
            ("refused", None)
        }
        _ if connected => ("unverified", None),
        Err(_) => ("timed-out", None),
        Ok(Err(_)) => ("unavailable", None),
    };
    AddressProbe { status, elapsed }
}

pub(super) async fn manage(
    host: &Host,
    node: &NodeHandle,
    mut updates: watch::Receiver<String>,
    mut observation: watch::Receiver<bool>,
) {
    let mut results = BTreeMap::new();
    let mut previous = Value::Null;
    let mut refresh = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if Instant::now() >= refresh {
            if let Err(error) = node.refresh_moons().await {
                eprintln!("could not refresh Android Moon status: {error}");
            }
            refresh = Instant::now() + Duration::from_secs(15);
        }
        if updates.has_changed().unwrap_or(false) || previous.is_null() {
            let edits = serde_json::from_str::<Vec<Edit>>(&updates.borrow_and_update());
            match edits {
                Ok(edits) => {
                    results.retain(|token, _| edits.iter().any(|edit| &edit.token == token));
                    for edit in edits {
                        let token = edit.token.clone();
                        if let std::collections::btree_map::Entry::Vacant(entry) =
                            results.entry(token)
                        {
                            entry.insert(edit.apply(node).await.err());
                        }
                    }
                }
                Err(error) => eprintln!("could not read Android Moon edits: {error}"),
            }
        }
        if let Ok(moons) = node.managed_moons().await {
            let entries: Vec<_> = moons
                .into_iter()
                .map(|moon| {
                    let roots: Vec<_> = moon
                        .definition
                        .iter()
                        .flat_map(|definition| {
                            definition.roots.iter().map(move |root| (definition, root))
                        })
                        .map(|(definition, root)| {
                            let id = root.public_identity.split(':').next().unwrap_or_default();
                            let endpoints: BTreeSet<_> = root
                                .stable_endpoints
                                .iter()
                                .copied()
                                .map(MoonEndpoint::udp)
                                .chain(
                                    root.node_address()
                                        .and_then(|id| definition.extended_endpoints.get(&id))
                                        .into_iter()
                                        .flatten()
                                        .cloned(),
                                )
                                .map(|endpoint| endpoint.to_string())
                                .collect();
                            json!({ "id": id, "endpoints": endpoints })
                        })
                        .collect();
                    json!({
                        "id": format!("{:016x}", moon.id),
                        "seed": moon.seed.map(|id| format!("{id:010x}")),
                        "name": moon.name,
                        "waiting": moon.definition.is_none(),
                        "directRootPath": moon.direct_root_path,
                        "revision": moon.definition.as_ref().map(|definition| definition.timestamp),
                        "roots": roots,
                    })
                })
                .collect();
            let status = json!({ "entries": entries, "results": results });
            if status != previous {
                match host.publish_moons(&status.to_string()) {
                    Ok(()) => previous = status,
                    Err(error) => eprintln!("could not publish Android Moon status: {error}"),
                }
            }
        }
        tokio::select! {
            changed = updates.changed() => {
                if changed.is_err() { return; }
                // changed() marks the value as seen. Force this iteration to
                // reconcile it even when the next borrow reports no change.
                previous = Value::Null;
            },
            changed = observation.changed() => {
                if changed.is_err() { return; }
                if *observation.borrow_and_update() {
                    previous = Value::Null;
                }
            },
            _ = tick.tick() => {},
        }
    }
}
