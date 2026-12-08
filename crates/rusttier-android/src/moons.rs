//! Apply Android Moon edits on the existing VPN session and report their results.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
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

// Four borrowed workers, not detached tasks. Dropping the World future on a
// binding change also drops every live socket/probe future and the pending work.
async fn probe_world<T, R, F>(
    endpoints: impl IntoIterator<Item = T>,
    probe: impl Fn(T) -> F,
) -> Vec<R>
where
    F: Future<Output = R>,
{
    let endpoints = Mutex::new(endpoints.into_iter().enumerate());
    let worker = || async {
        let mut completed = Vec::new();
        loop {
            let next = endpoints.lock().unwrap().next();
            let Some((index, endpoint)) = next else {
                return completed;
            };
            completed.push((index, probe(endpoint).await));
        }
    };
    let (a, b, c, d) = tokio::join!(worker(), worker(), worker(), worker());
    let mut completed: Vec<_> = a.into_iter().chain(b).chain(c).chain(d).collect();
    completed.sort_unstable_by_key(|(index, _)| *index);
    completed.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
mod probe_world_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::task::Poll;

    #[tokio::test(flavor = "current_thread")]
    async fn fast_candidates_progress_with_one_slow_candidate_and_failures() {
        let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel();
        let gate = tokio::sync::Semaphore::new(0);
        let live = Cell::new(0);
        let peak = Cell::new(0);
        let order = RefCell::new(Vec::new());
        let scheduler = probe_world(0..9, |i| {
            let gate = &gate;
            let live = &live;
            let peak = &peak;
            let order = &order;
            let entered_tx = &entered_tx;
            async move {
                live.set(live.get() + 1);
                peak.set(peak.get().max(live.get()));
                entered_tx.send(i).unwrap();
                if i < 4 {
                    gate.acquire().await.unwrap().forget();
                }
                order.borrow_mut().push(i);
                live.set(live.get() - 1);
                if i == 2 { Err(i) } else { Ok(i) }
            }
        });
        let control = async {
            for expected in 0..4 {
                assert_eq!(entered_rx.recv().await, Some(expected));
            }
            assert!(matches!(
                entered_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
            gate.add_permits(1);
            for _ in 4..9 {
                assert!(entered_rx.recv().await.is_some());
            }
            assert_eq!(order.borrow().len(), 6);
            assert!(!order.borrow().contains(&3));
            gate.add_permits(3);
        };
        let (results, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(scheduler, control)
        })
        .await
        .expect("blocked candidates must not stall the other workers");
        assert_eq!(peak.get(), 4);
        assert_eq!(
            results,
            (0..9)
                .map(|i| if i == 2 { Err(i) } else { Ok(i) })
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dropping_world_cancels_inflight_without_starting_queued_candidates() {
        struct CountDrop<'a>(&'a Cell<usize>);
        impl Drop for CountDrop<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }

        let started = Cell::new(0);
        let dropped = Cell::new(0);
        let mut scheduler = Box::pin(probe_world(0..10, |_| async {
            started.set(started.get() + 1);
            let _watch = CountDrop(&dropped);
            std::future::pending::<()>().await;
        }));
        std::future::poll_fn(|cx| {
            assert!(scheduler.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(started.get(), 4);
        drop(scheduler);
        assert_eq!(dropped.get(), 4);
        assert_eq!(started.get(), 4);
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
                Err(_) => return,
            },
            Err(_) => None,
        };
        let Some(moon) = result else {
            let _ = host.publish_moon_probe(
                &json!({"id": world, "results": [], "unavailable": true}).to_string(),
            );
            continue;
        };
        let mut endpoints = moon.endpoint_candidates();
        let target = request.target();
        if let Ok(Some(target)) = &target {
            // Restrict network requests to the signed definition for this exact root.
            endpoints.retain(|endpoint| endpoint == target);
        }
        if target.is_err() || endpoints.is_empty() {
            let _ = host.publish_moon_probe(
                &json!({"id": world, "revision": moon.timestamp, "results": [], "unavailable": true}).to_string(),
            );
            continue;
        }
        let binding = bindings.borrow_and_update().id();
        let deadline = Instant::now() + Duration::from_secs(24);
        let measure = async {
            let results: Vec<_> = probe_world(endpoints, |(root, endpoint)| async move {
                let mut results = Vec::new();
                let addresses = if Instant::now() < deadline {
                    timeout_at(
                        deadline,
                        moon_paths::resolve_addresses(host, binding, &endpoint),
                    )
                    .await
                    .ok()
                } else {
                    None
                };
                if let Some(Ok(addresses)) = addresses
                    && !addresses.is_empty()
                {
                    for address in addresses {
                        let result = if Instant::now() < deadline {
                            probe_address(
                                host,
                                node,
                                streams,
                                (moon.id, root),
                                &endpoint,
                                (binding, address),
                                deadline,
                            )
                            .await
                        } else {
                            AddressProbe {
                                status: "timed-out",
                                elapsed: None,
                            }
                        };
                        results.push(json!({"root": format!("{root:010x}"), "endpoint": endpoint.to_string(),
                            "address": address, "outcome": result.status, "elapsedMs": result.elapsed}));
                    }
                } else {
                    results.push(json!({"root": format!("{root:010x}"), "endpoint": endpoint.to_string(), "outcome": "dns-failed"}));
                }
                results
            })
            .await
            .into_iter()
            .flatten()
            .collect();
            json!({"id": world, "revision": moon.timestamp, "results": results})
        };
        let result = tokio::select! {
            biased;
            _ = bindings.changed() => json!({"id": world, "revision": moon.timestamp, "results": [], "unavailable": true}),
            result = measure => result,
        };
        let _ = host.publish_moon_probe(&result.to_string());
    }
}

pub(super) struct AddressProbe {
    pub(super) status: &'static str,
    elapsed: Option<u64>,
}

pub(super) async fn probe_address(
    host: &Host,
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
            if node.refresh_moons().await.is_err() {
                return;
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
