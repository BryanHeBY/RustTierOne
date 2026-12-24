//! Expose peer snapshots and bonding controls in the management API.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "peer-network-ips")]
use axum::extract::DefaultBodyLimit;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusttier::{MAX_BOND_MTU, MIN_BOND_MTU, NodeHandle, PeerInfo, PeerRole};
use serde_json::{Value, json};

use super::{ApiError, Control, Result, hex_id, node_error};

pub(super) fn routes() -> Router<Control> {
    let routes = Router::new()
        .route("/peer", get(peers))
        .route("/peer/{id}", get(peer))
        .route("/bond/show/{id}", get(bond_show))
        .route("/bond/rotate/{id}", post(bond_rotate).put(bond_rotate))
        .route(
            "/bond/setmtu/{mtu}/{interface}/{address}",
            post(bond_set_mtu).put(bond_set_mtu),
        );
    #[cfg(feature = "peer-network-ips")]
    let routes = routes.route(
        "/peer/{id}/network-ips",
        post(request_network_ips).layer(DefaultBodyLimit::max(4096)),
    );
    routes
}

#[cfg(feature = "peer-network-ips")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PeerNetworkIpRequest {
    network_id: String,
}

#[cfg(feature = "peer-network-ips")]
async fn request_network_ips(
    State(control): State<Control>,
    Path(id): Path<String>,
    Json(request): Json<PeerNetworkIpRequest>,
) -> Result {
    let peer_id = hex_id(&id, 10)?;
    if peer_id == 0 {
        return Err(StatusCode::NOT_FOUND.into());
    }
    let network_id = hex_id(&request.network_id, 16)
        .ok()
        .filter(|&id| id != 0)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let requested = control
        .node
        .request_peer_network_credentials(peer_id, network_id)
        .await
        .map_err(node_error)?;
    Ok(Json(json!({ "requested": requested })))
}

#[derive(serde::Deserialize)]
struct PeerQuery {
    #[cfg(feature = "peer-display-names")]
    #[serde(default)]
    names: bool,
    #[cfg(feature = "peer-network-ips")]
    #[serde(default)]
    ips: bool,
    #[cfg(feature = "peer-speed-test")]
    #[serde(default, rename = "speedTestNetworks")]
    speed_test_networks: bool,
}

async fn peers(State(control): State<Control>, Query(query): Query<PeerQuery>) -> Result {
    let peers = control.node.peers().await.map_err(node_error)?;
    Ok(Json(Value::Array(
        peer_views(&control, peers, query).await?,
    )))
}

async fn peer(
    State(control): State<Control>,
    Path(id): Path<String>,
    Query(query): Query<PeerQuery>,
) -> Result {
    let Some(peer) = peer_status(&control.node, &id).await? else {
        return Ok(Json(json!({})));
    };
    let values = peer_views(&control, vec![peer], query).await?;
    Ok(Json(values.into_iter().next().unwrap_or_else(|| json!({}))))
}

async fn peer_views(
    control: &Control,
    peers: Vec<PeerInfo>,
    #[cfg_attr(
        not(any(
            feature = "peer-display-names",
            feature = "peer-network-ips",
            feature = "peer-speed-test"
        )),
        allow(unused_variables)
    )]
    query: PeerQuery,
) -> std::result::Result<Vec<Value>, ApiError> {
    let tunneled = control.transport.relay_active();
    #[cfg(feature = "peer-display-names")]
    let names = if query.names {
        control
            .node
            .peer_display_names(peers.iter().map(|peer| peer.id).collect())
            .await
            .map_err(node_error)?
    } else {
        Default::default()
    };
    #[cfg(feature = "peer-network-ips")]
    let addresses = if query.ips {
        control
            .node
            .peer_network_ips(peers.iter().map(|peer| peer.id.as_u64()).collect())
            .await
            .map_err(node_error)?
    } else {
        Default::default()
    };
    #[cfg(feature = "peer-speed-test")]
    let speed_networks = {
        #[cfg(feature = "peer-network-ips")]
        let needed = query.speed_test_networks || query.ips;
        #[cfg(not(feature = "peer-network-ips"))]
        let needed = query.speed_test_networks;
        if needed && !peers.is_empty() {
            control
                .node
                .peer_speed_test_networks(peers.iter().map(|peer| peer.id.as_u64()).collect())
                .await
                .map_err(node_error)?
        } else {
            Default::default()
        }
    };
    #[cfg(all(feature = "peer-network-ips", feature = "peer-speed-test"))]
    if query.ips {
        let missing = speed_networks.iter().filter_map(|(&peer, networks)| {
            let known = addresses.get(&peer);
            let network = networks.iter().find(|&&network| {
                !known.is_some_and(|ips| ips.iter().any(|entry| entry.network_id == network))
            })?;
            Some((peer, *network))
        });
        for (peer, network) in missing.take(8) {
            let _ = control
                .node
                .request_peer_network_credentials(peer, network)
                .await;
        }
    }

    Ok(peers
        .into_iter()
        .map(|peer| {
            #[cfg(any(
                feature = "peer-display-names",
                feature = "peer-network-ips",
                feature = "peer-speed-test"
            ))]
            let id = peer.id.as_u64();
            #[cfg_attr(
                not(any(
                    feature = "peer-display-names",
                    feature = "peer-network-ips",
                    feature = "peer-speed-test"
                )),
                allow(unused_mut)
            )]
            let mut value = peer_json(peer, tunneled);
            #[cfg(feature = "peer-display-names")]
            if let Some(name) = names.get(&id) {
                value["displayName"] = json!(name.name);
                value["displayNameSource"] = json!(match name.source {
                    rusttier::PeerNameSource::LocalAlias => "localAlias",
                    rusttier::PeerNameSource::PeerReported => "peerReported",
                });
            }
            #[cfg(feature = "peer-network-ips")]
            if query.ips {
                value["networkIps"] = json!(addresses.get(&id).into_iter().flatten().map(|entry| {
                json!({"networkId": format!("{:016x}", entry.network_id), "address": entry.address})
            }).collect::<Vec<_>>());
            }
            #[cfg(feature = "peer-speed-test")]
            if query.speed_test_networks {
                value["speedTestNetworks"] = json!(
                    speed_networks
                        .get(&id)
                        .into_iter()
                        .flatten()
                        .map(|network| format!("{network:016x}"))
                        .collect::<Vec<_>>()
                );
            }
            value
        })
        .collect())
}

async fn peer_status(
    node: &NodeHandle,
    id: &str,
) -> std::result::Result<Option<PeerInfo>, StatusCode> {
    let id = hex_id(id, 10)?;
    node.peer(id).await.map_err(node_error)
}

async fn bond_show(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let peer = peer_status(&control.node, &id)
        .await?
        .filter(|peer| peer.bond_details.is_some())
        .ok_or(ApiError::Empty(StatusCode::BAD_REQUEST))?;
    Ok(Json(peer_json(peer, control.transport.relay_active())))
}

async fn bond_rotate(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let id = hex_id(&id, 10)?;
    if !control.node.rotate_bond(id).await.map_err(node_error)? {
        return Err(if control.transport.bonding_enabled() {
            ApiError::BondRotateFailed
        } else {
            ApiError::Empty(StatusCode::BAD_REQUEST)
        });
    }
    Ok(Json(json!({})))
}

async fn bond_set_mtu(
    State(control): State<Control>,
    Path((mtu, interface, remote)): Path<(u32, String, IpAddr)>,
) -> Result {
    let reject = |message| {
        ApiError::BondMtuRejected(if control.transport.bonding_enabled() {
            message
        } else {
            "Bonding layer isn't active yet"
        })
    };
    let mtu = u16::try_from(mtu)
        .ok()
        .filter(|mtu| (MIN_BOND_MTU..=MAX_BOND_MTU).contains(mtu))
        .ok_or_else(|| reject("Specified MTU is not reasonable"))?;
    if interface.is_empty() || interface.as_bytes().contains(&0) {
        return Err(reject("Specified MTU is not reasonable"));
    }
    if !control
        .node
        .set_bond_mtu(mtu, interface, remote)
        .await
        .map_err(node_error)?
    {
        return Err(reject("Unable to find specified link"));
    }
    Ok(Json(json!({})))
}

fn peer_json(peer: PeerInfo, tunneled: bool) -> Value {
    let (major, minor, revision) = peer
        .version
        .map_or((-1, -1, -1), |(major, minor, revision)| {
            (i64::from(major), i64::from(minor), i64::from(revision))
        });
    let role = match peer.role {
        PeerRole::Leaf => "LEAF",
        PeerRole::Moon => "MOON",
        PeerRole::Planet => "PLANET",
        PeerRole::Unknown(_) => "",
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let paths: Vec<_> = peer
        .paths
        .into_iter()
        .map(|path| {
            let mut json = json!({
                "address": format!("{}/{}", path.remote.ip(), path.remote.port()),
                "lastSend": path.last_send,
                "lastReceive": path.last_receive,
                "trustedPathId": path.trusted_path_id,
                "active": !path.expired,
                "expired": path.expired,
                "preferred": path.preferred,
                "localSocket": path.local_socket,
                "localPort": path.local_port,
            });
            if let Some(metrics) = path.metrics
                && peer.bond_details.is_some()
            {
                json["ifname"] = path.interface.into();
                json["bonded"] = u8::from(path.bonded).into();
                json["eligible"] = u8::from(path.eligible).into();
                json["latencyMean"] = metrics.latency_mean.into();
                json["latencyVariance"] = metrics.latency_variance.into();
                json["packetLossRatio"] = metrics.packet_loss_ratio.into();
                json["packetErrorRatio"] = metrics.packet_error_ratio.into();
                json["assignedFlowCount"] = metrics.assigned_flow_count.into();
                json["lastInAge"] = now.saturating_sub(path.last_receive).into();
                json["lastOutAge"] = now.saturating_sub(path.last_send).into();
                json["givenLinkSpeed"] = metrics.link_speed.into();
                json["relativeQuality"] = metrics.relative_quality.into();
            }
            json
        })
        .collect();
    let mut json = json!({
        "address": peer.id.to_string(),
        "versionMajor": major,
        "versionMinor": minor,
        "versionRev": revision,
        "version": format!("{major}.{minor}.{revision}"),
        "latency": peer.latency_ms.map_or(-1, i64::from),
        "role": role,
        "isBonded": peer.bonded,
        "tunneled": tunneled,
        "paths": paths,
    });
    if let Some(details) = peer.bond_details {
        json["bondingPolicyCode"] = peer.bond_policy.map(|policy| policy as u8).into();
        json["bondingPolicyStr"] = peer.bond_policy.map(|policy| policy.name()).into();
        json["numAliveLinks"] = peer.alive_links.into();
        json["numTotalLinks"] = peer.total_links.into();
        json["linkSelectMethod"] = details.link_select_method.into();
        json["failoverInterval"] = details.failover_interval_ms.into();
        json["upDelay"] = details.up_delay_ms.into();
        json["downDelay"] = details.down_delay_ms.into();
        json["packetsPerLink"] = details.packets_per_link.into();
    }
    json
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_json_uses_stock_bond_field_presence_and_types() {
        let mut peer = PeerInfo {
            id: rusttier::Identity::generate(None).unwrap().address(),
            version: Some((1, 16, 2)),
            latency_ms: Some(1),
            role: PeerRole::Leaf,
            bonded: false,
            bond_policy: None,
            bond_details: None,
            alive_links: 0,
            total_links: 0,
            paths: vec![rusttier::PeerPath {
                remote: "192.0.2.5:9993".parse().unwrap(),
                last_send: 1,
                last_receive: 2,
                local_socket: 1,
                local_port: 9993,
                trusted_path_id: 0,
                preferred: true,
                expired: false,
                interface: "eth0".into(),
                bonded: false,
                eligible: false,
                metrics: None,
            }],
        };
        let direct = peer_json(peer.clone(), false);
        assert_eq!(direct["isBonded"], false);
        assert!(direct.get("bondingPolicyCode").is_none());
        assert!(direct.get("numAliveLinks").is_none());
        assert!(direct["paths"][0].get("eligible").is_none());
        assert!(direct["paths"][0].get("ifname").is_none());
        assert_eq!(direct["paths"][0]["preferred"], true);

        peer.bonded = true;
        peer.bond_policy = Some(rusttier::BondPolicy::ActiveBackup);
        peer.bond_details = Some(rusttier::BondDetails {
            failover_interval_ms: 5000,
            up_delay_ms: 0,
            down_delay_ms: 0,
            packets_per_link: 1,
            link_select_method: 0,
        });
        peer.alive_links = 1;
        peer.total_links = 1;
        peer.paths[0].eligible = true;
        peer.paths[0].metrics = Some(rusttier::BondPathMetrics {
            latency_mean: 1.0,
            latency_variance: 0.0,
            packet_loss_ratio: 0.0,
            packet_error_ratio: 0.0,
            assigned_flow_count: 0,
            link_speed: 1,
            relative_quality: 1.0,
        });
        let bonded = peer_json(peer, false);
        assert_eq!(bonded["isBonded"], true);
        assert_eq!(bonded["bondingPolicyCode"], 1);
        assert_eq!(bonded["numAliveLinks"], 1);
        assert_eq!(bonded["paths"][0]["eligible"], 1);
        assert_eq!(bonded["paths"][0]["bonded"], 0);
        assert_eq!(bonded["paths"][0]["ifname"], "eth0");
    }
}
