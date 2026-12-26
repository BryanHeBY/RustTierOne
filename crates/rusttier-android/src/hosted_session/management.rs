//! Management command dispatch and JSON protocol encoders for hosted Android sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rusttier::{MoonEndpoint, MoonTcpStreams, NodeHandle, PeerMeasurementMode};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use super::moon_diagnostics::{
    MoonTargetKey, handle_measure_moon, handle_peer, handle_probe_moon, handle_qualify_moon,
};
use super::state::HostedSessionHandle;
use crate::moons::hex_id;
use crate::wire::Binding;

pub(super) struct ActiveManagementRequest {
    pub(super) epoch: i64,
    pub(super) cancel: watch::Sender<bool>,
}

pub(super) struct ManagementCommand {
    pub(super) epoch: i64,
    pub(super) token: i64,
    pub(super) request: Value,
    pub(super) cancel: watch::Receiver<bool>,
}

pub(super) async fn manage_requests(
    handle: Arc<HostedSessionHandle>,
    node: NodeHandle,
    streams: MoonTcpStreams,
    bindings: watch::Receiver<Arc<Binding>>,
    mut rx: mpsc::Receiver<ManagementCommand>,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else {
                    break;
                };
                let handle = handle.clone();
                let node = node.clone();
                let streams = streams.clone();
                let bindings = bindings.clone();
                tasks.spawn(async move {
                    let mut cancelled = cmd.cancel.clone();
                    let run = execute_management(
                        &handle, &node, &streams, &bindings, cmd.epoch, cmd.token,
                        &cmd.request, cmd.cancel,
                    );
                    // Covers multi-address resolution, qualification and both
                    // measurement directions (at most ten seconds each).
                    let deadline = std::time::Duration::from_secs(60);
                    let result = tokio::select! {
                        biased;
                        _ = cancelled.wait_for(|v| *v) => None,
                        answer = tokio::time::timeout(deadline, run) => match answer {
                            Ok(answer) => answer,
                            Err(_) => Some(command_status(cmd.epoch, cmd.token, &cmd.request, "timeout")),
                        },
                    };
                    let Some(cancelled) = handle.state.lock().unwrap().finish_request(cmd.epoch, cmd.token) else {
                        return;
                    };
                    let reply = if cancelled {
                        command_status(cmd.epoch, cmd.token, &cmd.request, "cancelled")
                    } else {
                        result.unwrap_or_else(|| command_status(cmd.epoch, cmd.token, &cmd.request, "unavailable"))
                    };
                    let _ = handle.host.publish_management(&reply.to_string());
                });
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    tasks.abort_all();
}

#[allow(clippy::too_many_arguments)]
fn encode_peers_reply(
    epoch: i64,
    token: i64,
    node_id: &str,
    online: bool,
    peers: &[rusttier::PeerInfo],
    names: &BTreeMap<u64, rusttier::DisplayedPeerName>,
    addresses: &BTreeMap<u64, Vec<rusttier::PeerNetworkIp>>,
    speed_networks: &BTreeMap<u64, Vec<u64>>,
) -> Value {
    let entries: Vec<Value> = peers
        .iter()
        .map(|peer| {
            let direct = peer
                .paths
                .iter()
                .any(|path| path.preferred && !path.expired);
            let paths: Vec<Value> = peer
                .paths
                .iter()
                .map(|path| json!({ "preferred": path.preferred, "expired": path.expired }))
                .collect();
            json!({
                "id": peer.id.to_string(),
                "name": names.get(&peer.id.as_u64()).map(|n| &n.name),
                "role": format!("{:?}", peer.role),
                "latency": peer.latency_ms,
                "latencyMs": peer.latency_ms,
                "direct": direct,
                "paths": paths,
                "speedTestNetworks": speed_networks
                    .get(&peer.id.as_u64())
                    .into_iter()
                    .flatten()
                    .map(|n| format!("{n:016x}"))
                    .collect::<Vec<_>>(),
                "networkIps": addresses
                    .get(&peer.id.as_u64())
                    .into_iter()
                    .flatten()
                    .map(|e| json!({
                        "networkId": format!("{:016x}", e.network_id),
                        "address": e.address,
                    }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "kind": "peers",
        "epoch": epoch.to_string(),
        "token": token.to_string(),
        "state": if peers.is_empty() { "empty" } else { "observed" },
        "nodeId": node_id,
        "online": online,
        "peers": entries,
    })
}

fn encode_moons_reply(epoch: i64, token: i64, moons: Vec<rusttier::ManagedMoon>) -> Value {
    let entries: Vec<Value> = moons
        .into_iter()
        .map(|moon| {
            let roots: Vec<Value> = moon
                .definition
                .iter()
                .flat_map(|def| def.roots.iter().map(move |root| (def, root)))
                .map(|(def, root)| {
                    let id = root.public_identity.split(':').next().unwrap_or_default();
                    let endpoints: BTreeSet<String> = root
                        .stable_endpoints
                        .iter()
                        .copied()
                        .map(MoonEndpoint::udp)
                        .chain(
                            root.node_address()
                                .and_then(|id| def.extended_endpoints.get(&id))
                                .into_iter()
                                .flatten()
                                .cloned(),
                        )
                        .map(|e| e.to_string())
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
                "revision": moon.definition.as_ref().map(|def| def.timestamp),
                "roots": roots,
            })
        })
        .collect();
    json!({
        "kind": "moons",
        "epoch": epoch.to_string(),
        "token": token.to_string(),
        "state": "moons",
        "entries": entries,
    })
}

fn encode_moon_mutation_reply(
    kind: &str,
    epoch: i64,
    token: i64,
    world: &str,
    err: Option<String>,
) -> Value {
    json!({
        "kind": kind,
        "epoch": epoch.to_string(),
        "token": token.to_string(),
        "state": if err.is_none() { "applied" } else { "error" },
        "world": world,
        "error": err,
    })
}

fn encode_moon_diagnostics_reply(epoch: i64, token: i64) -> Value {
    json!({
        "kind": "moon_diagnostics",
        "epoch": epoch.to_string(),
        "token": token.to_string(),
        "state": "supported",
        "version": 1,
        "terminalReceipts": 1,
        "concurrentReads": 1,
        "liveProgress": 1,
        "probeReceipts": 0,
        "phaseReceipts": 0,
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_management(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    request: &Value,
    mut cancel: watch::Receiver<bool>,
) -> Option<Value> {
    if *cancel.borrow() || handle.management_epoch() != epoch {
        return None;
    }
    let kind = request.get("kind")?.as_str()?;
    let epoch_str = epoch.to_string();
    let token_str = token.to_string();
    match kind {
        "capabilities" => Some(json!({
            "kind":"capabilities", "epoch":epoch_str, "token":token_str, "state":"supported", "version":1,
            "observePeers":true, "requestPeerIps":true, "qualifyPeerSpeed":true, "measurePeerSpeed":true,
            "manageMoons":true, "probeMoon":true, "qualifyMoonSpeed":true, "measureMoonSpeed":true,
            "cancel":true, "liveProgress":true, "terminalReceipts":true,
        })),
        "request_peer_ips" | "qualify_peer_speed" | "measure_peer_speed" => {
            handle_peer(handle, node, bindings, epoch, token, request, &mut cancel).await
        }
        "peers" => {
            let peers = node.peers().await.ok()?;
            let ids: Vec<_> = peers.iter().map(|p| p.id).collect();
            let raw_ids: Vec<_> = peers.iter().map(|p| p.id.as_u64()).collect();
            let names = node.peer_display_names(ids).await.unwrap_or_default();
            let addresses = node
                .peer_network_ips(raw_ids.clone())
                .await
                .unwrap_or_default();
            let speed_networks = node
                .peer_speed_test_networks(raw_ids)
                .await
                .unwrap_or_default();
            let online = node.is_online().await.unwrap_or(false);
            Some(encode_peers_reply(
                epoch,
                token,
                &node.id().to_string(),
                online,
                &peers,
                &names,
                &addresses,
                &speed_networks,
            ))
        }
        "moons" => {
            let moons = node.managed_moons().await.ok()?;
            Some(encode_moons_reply(epoch, token, moons))
        }
        "apply" => {
            let world = request
                .get("world")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let err = match hex_id(world, 16) {
                Ok(world_id) => {
                    let seed = request
                        .get("seed")
                        .and_then(Value::as_str)
                        .map(|s| hex_id(s, 10))
                        .transpose();
                    let definition = request
                        .get("definition")
                        .and_then(Value::as_str)
                        .map(hex::decode)
                        .transpose()
                        .map_err(|e| e.to_string());
                    let name = request
                        .get("name")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    match (seed, definition) {
                        (Ok(seed), Ok(definition)) => node
                            .configure_moon(world_id, seed, name, definition)
                            .await
                            .err()
                            .map(|e| e.to_string()),
                        (Err(e), _) | (_, Err(e)) => Some(e),
                    }
                }
                Err(e) => Some(e),
            };
            Some(encode_moon_mutation_reply(
                "apply", epoch, token, world, err,
            ))
        }
        "deorbit" => {
            let world = request
                .get("world")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let err = match hex_id(world, 16) {
                Ok(world_id) => node.deorbit(world_id).await.err().map(|e| e.to_string()),
                Err(e) => Some(e),
            };
            Some(encode_moon_mutation_reply(
                "deorbit", epoch, token, world, err,
            ))
        }
        "moon_diagnostics" => Some(encode_moon_diagnostics_reply(epoch, token)),
        "probe_moon" => {
            let target = MoonTargetKey::from_json(request.get("target")?)?;
            let record_stages = request.get("probeReceipt").and_then(Value::as_u64) == Some(1);
            Some(
                handle_probe_moon(
                    handle,
                    node,
                    streams,
                    bindings,
                    epoch,
                    token,
                    target,
                    record_stages,
                    &mut cancel,
                )
                .await,
            )
        }
        "qualify_moon_speed" => {
            let target = MoonTargetKey::from_json(request.get("target")?)?;
            Some(
                handle_qualify_moon(handle, node, bindings, epoch, token, target, &mut cancel)
                    .await,
            )
        }
        "measure_moon_speed" => {
            let target = MoonTargetKey::from_json(request.get("target")?)?;
            let qualification = request
                .get("qualification")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let duration_ms = request
                .get("durationMs")
                .and_then(Value::as_u64)
                .and_then(|d| u32::try_from(d).ok())
                .unwrap_or(0);
            let mode = match request.get("mode").and_then(Value::as_str) {
                Some("upload") => PeerMeasurementMode::Upload,
                Some("download") => PeerMeasurementMode::Download,
                Some("both") => PeerMeasurementMode::Both,
                _ => {
                    return Some(json!({
                        "kind": "measure_moon_speed",
                        "epoch": epoch_str,
                        "token": token_str,
                        "target": target.json(),
                        "state": "unavailable",
                    }));
                }
            };
            let record_stages = request.get("probeReceipt").and_then(Value::as_u64) == Some(1);
            let live_progress = request.get("liveProgress").and_then(Value::as_u64) == Some(1);
            Some(
                handle_measure_moon(
                    handle,
                    node,
                    streams,
                    bindings,
                    epoch,
                    token,
                    target,
                    qualification,
                    duration_ms,
                    mode,
                    record_stages,
                    live_progress,
                    &mut cancel,
                )
                .await,
            )
        }
        _ => Some(command_status(epoch, token, request, "unsupported")),
    }
}

fn command_status(epoch: i64, token: i64, request: &Value, state: &str) -> Value {
    // Only return the routing fields. A command can contain large signed definitions.
    let mut reply = json!({
        "epoch": epoch.to_string(), "token": token.to_string(),
        "kind": request.get("kind").and_then(Value::as_str).unwrap_or("unknown"), "state": state,
    });
    if let Some(target) = request.get("target").and_then(MoonTargetKey::from_json) {
        reply["target"] = target.json();
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusttier::{
        DisplayedPeerName, Identity, ManagedMoon, Moon, MoonRoot, PeerInfo, PeerNameSource,
        PeerNetworkIp, PeerPath, PeerRole,
    };

    #[test]
    fn fallback_status_retains_ticket_and_target_without_command_data() {
        let target =
            json!({"world":"1","root":"2","network":"3","revision":"4","endpoint":"host/9993"});
        let request = json!({"kind":"probe_moon","target":target,"definition":"private"});
        let reply = command_status(5, 6, &request, "timeout");
        assert_eq!(
            reply,
            json!({"epoch":"5","token":"6","kind":"probe_moon","target":target,"state":"timeout"})
        );
    }

    #[test]
    fn peers_reply_reports_state_latency_ms_and_paths() {
        let empty = encode_peers_reply(
            7,
            42,
            "1122334455",
            false,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert_eq!(empty["kind"], "peers");
        assert_eq!(empty["epoch"], "7");
        assert_eq!(empty["token"], "42");
        assert_eq!(empty["state"], "empty");
        assert_eq!(empty["nodeId"], "1122334455");
        assert_eq!(empty["online"], false);
        assert_eq!(empty["peers"], json!([]));

        let peer_id = Identity::generate(None).unwrap().address();
        let peer_key = peer_id.as_u64();
        let peer = PeerInfo {
            id: peer_id,
            version: Some((1, 16, 2)),
            latency_ms: Some(23),
            role: PeerRole::Leaf,
            bonded: false,
            bond_policy: None,
            bond_details: None,
            alive_links: 0,
            total_links: 0,
            paths: vec![
                PeerPath {
                    remote: "192.0.2.10:9993".parse().unwrap(),
                    last_send: 1,
                    last_receive: 2,
                    local_socket: 1,
                    local_port: 9993,
                    trusted_path_id: 0,
                    preferred: true,
                    expired: false,
                    interface: "wlan0".to_owned(),
                    bonded: false,
                    eligible: false,
                    metrics: None,
                },
                PeerPath {
                    remote: "192.0.2.11:9993".parse().unwrap(),
                    last_send: 1,
                    last_receive: 0,
                    local_socket: 1,
                    local_port: 9993,
                    trusted_path_id: 0,
                    preferred: false,
                    expired: true,
                    interface: "wlan0".to_owned(),
                    bonded: false,
                    eligible: false,
                    metrics: None,
                },
            ],
        };
        let names = BTreeMap::from([(
            peer_key,
            DisplayedPeerName {
                name: "home".to_owned(),
                source: PeerNameSource::LocalAlias,
            },
        )]);
        let addresses = BTreeMap::from([(
            peer_key,
            vec![PeerNetworkIp {
                address: "10.244.4.2".parse().unwrap(),
                network_id: 0x0102_0304_0506_0708,
            }],
        )]);
        let speed_networks = BTreeMap::from([(peer_key, vec![0x0102_0304_0506_0708])]);

        let observed = encode_peers_reply(
            7,
            43,
            "1122334455",
            true,
            &[peer],
            &names,
            &addresses,
            &speed_networks,
        );
        assert_eq!(observed["state"], "observed");
        assert_eq!(observed["online"], true);
        let entry = &observed["peers"][0];
        assert_eq!(entry["id"], peer_id.to_string());
        assert_eq!(entry["name"], "home");
        assert_eq!(entry["role"], "Leaf");
        assert_eq!(entry["latency"], 23);
        assert_eq!(entry["latencyMs"], 23);
        assert_eq!(entry["direct"], true);
        assert_eq!(
            entry["paths"],
            json!([
                { "preferred": true, "expired": false },
                { "preferred": false, "expired": true },
            ])
        );
        assert_eq!(entry["speedTestNetworks"], json!(["0102030405060708"]));
        assert_eq!(
            entry["networkIps"],
            json!([{ "networkId": "0102030405060708", "address": "10.244.4.2" }])
        );
    }

    #[test]
    fn moons_reply_includes_state_and_entries() {
        let root_id = 0x00aa_bbcc_ddee_u64;
        let moon = ManagedMoon {
            id: 0x1122_3344_5566_7788,
            seed: Some(root_id),
            name: "lab".to_owned(),
            definition: Some(Moon {
                id: 0x1122_3344_5566_7788,
                timestamp: 1234,
                signature: Vec::new(),
                updates_must_be_signed_by: Vec::new(),
                roots: vec![MoonRoot {
                    public_identity: format!("{root_id:010x}:0:deadbeef"),
                    stable_endpoints: vec!["192.0.2.5:9993".parse().unwrap()],
                }],
                extended_endpoints: BTreeMap::new(),
                has_endpoint_attachment: false,
            }),
            direct_root_path: true,
        };
        let reply = encode_moons_reply(3, 9, vec![moon]);
        assert_eq!(reply["kind"], "moons");
        assert_eq!(reply["epoch"], "3");
        assert_eq!(reply["token"], "9");
        assert_eq!(reply["state"], "moons");
        assert_eq!(reply["entries"][0]["id"], "1122334455667788");
        assert_eq!(reply["entries"][0]["revision"], 1234);
        assert_eq!(reply["entries"][0]["directRootPath"], true);
        assert_eq!(
            reply["entries"][0]["roots"][0]["endpoints"],
            json!(["udp://192.0.2.5:9993"])
        );
    }

    #[test]
    fn moon_mutation_reply_sets_applied_or_error_state() {
        for kind in ["apply", "deorbit"] {
            let ok = encode_moon_mutation_reply(kind, 4, 10, "1122334455667788", None);
            assert_eq!(ok["kind"], kind);
            assert_eq!(ok["epoch"], "4");
            assert_eq!(ok["token"], "10");
            assert_eq!(ok["state"], "applied");
            assert_eq!(ok["world"], "1122334455667788");
            assert!(ok["error"].is_null());

            let failed = encode_moon_mutation_reply(
                kind,
                4,
                11,
                "1122334455667788",
                Some("invalid Moon".to_owned()),
            );
            assert_eq!(failed["kind"], kind);
            assert_eq!(failed["state"], "error");
            assert_eq!(failed["error"], "invalid Moon");
        }
    }

    #[test]
    fn moon_diagnostics_reply_advertises_exact_capabilities() {
        let reply = encode_moon_diagnostics_reply(5, 12);
        assert_eq!(
            reply,
            json!({
                "kind": "moon_diagnostics",
                "epoch": "5",
                "token": "12",
                "state": "supported",
                "version": 1,
                "terminalReceipts": 1,
                "concurrentReads": 1,
                "liveProgress": 1,
                "probeReceipts": 0,
                "phaseReceipts": 0,
            })
        );
        assert!(reply.get("supported").is_none());
    }
}
