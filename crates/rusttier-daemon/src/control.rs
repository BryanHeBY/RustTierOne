use std::borrow::Cow;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusttier::{AddressPrefix, Moon, NetworkConfig, NetworkStatus, NodeHandle, PeerInfo, PeerRole};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

use crate::config::LocalConfig;
use crate::jsonp;
use crate::policy::{NetworkPolicies, PolicyUpdate};
use crate::reload::LiveSettings;
use crate::sso::Sso;
use crate::tap::{TapState, TapStates};
use crate::wire::TransportStatus;

type Result = std::result::Result<Json<Value>, ApiError>;

enum ApiError {
    Status(StatusCode),
    Empty(StatusCode),
    BondRotateFailed,
    BondMtuRejected(&'static str),
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        Self::Status(status)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::Status(status) => status.into_response(),
            Self::Empty(status) => jsonp::empty(status),
            Self::BondRotateFailed => (StatusCode::BAD_REQUEST, Json(json!({}))).into_response(),
            Self::BondMtuRejected(message) => {
                (StatusCode::BAD_REQUEST, Json(json!(message))).into_response()
            }
        }
    }
}

#[derive(Clone)]
struct Control {
    node: NodeHandle,
    version: (i32, i32, i32),
    mutations: Arc<Mutex<()>>,
    taps: TapStates,
    policies: NetworkPolicies,
    transport: TransportStatus,
    home_dir: Arc<PathBuf>,
    local_config: Arc<Mutex<Map<String, Value>>>,
    bind_override: Option<IpAddr>,
    sso: Option<Sso>,
}

pub struct LocalManagement {
    pub home_dir: PathBuf,
    pub config: Arc<Mutex<Map<String, Value>>>,
    pub bind_override: Option<IpAddr>,
    pub sso: Option<Sso>,
}

pub fn router(
    node: NodeHandle,
    token: &str,
    taps: TapStates,
    policies: NetworkPolicies,
    transport: TransportStatus,
    local: LocalManagement,
) -> Router {
    let browser = local.sso.clone().map(Sso::router).unwrap_or_default();
    let membership_limit = DefaultBodyLimit::max(4096);
    Router::new()
        .route("/status", get(status))
        .route("/config", get(configuration))
        .route(
            "/config/settings",
            post(update_settings).put(update_settings),
        )
        .route("/peer", get(peers))
        .route("/peer/{id}", get(peer))
        .route("/bond/show/{id}", get(bond_show))
        .route("/bond/rotate/{id}", post(bond_rotate).put(bond_rotate))
        .route(
            "/bond/setmtu/{mtu}/{interface}/{address}",
            post(bond_set_mtu).put(bond_set_mtu),
        )
        .route("/moon", get(moons))
        .route(
            "/moon/{id}",
            get(moon)
                .post(orbit)
                .put(orbit)
                .delete(deorbit)
                .layer(membership_limit),
        )
        .route("/network", get(networks))
        .route(
            "/network/{id}",
            get(network)
                .post(join)
                .put(join)
                .delete(leave)
                .layer(membership_limit),
        )
        .layer(from_fn_with_state(
            Arc::<[u8]>::from(token.as_bytes()),
            authenticate,
        ))
        .route("/health", get(health))
        .route_layer(from_fn(jsonp::render))
        .with_state(Control {
            node,
            version: rusttier::core_version(),
            mutations: Arc::new(Mutex::new(())),
            taps,
            policies,
            transport,
            home_dir: Arc::new(local.home_dir),
            local_config: local.config,
            bind_override: local.bind_override,
            sso: local.sso,
        })
        .merge(browser)
}

async fn authenticate(State(token): State<Arc<[u8]>>, request: Request, next: Next) -> Response {
    if request_token(&request).is_some_and(|candidate| bool::from(candidate.ct_eq(&token))) {
        next.run(request).await
    } else {
        (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response()
    }
}

pub(crate) fn request_token(request: &Request) -> Option<Cow<'_, [u8]>> {
    let mut presented = request.headers().get_all("x-zt1-auth").iter();
    if let Some(candidate) = presented.next() {
        return presented
            .next()
            .is_none()
            .then_some(Cow::Borrowed(candidate.as_bytes()));
    }
    if let Some(query) = request.uri().query() {
        let mut credential = form_urlencoded::parse(query.as_bytes())
            .filter_map(|(key, value)| (key == "auth").then_some(value));
        if let Some(candidate) = credential.next() {
            return credential.next().is_none().then(|| match candidate {
                Cow::Borrowed(value) => Cow::Borrowed(value.as_bytes()),
                Cow::Owned(value) => Cow::Owned(value.into_bytes()),
            });
        }
    }
    let mut presented = request.headers().get_all(header::AUTHORIZATION).iter();
    let mut parts = presented.next()?.to_str().ok()?.split_ascii_whitespace();
    let scheme = parts.next()?;
    let credential = parts.next()?;
    (scheme.eq_ignore_ascii_case("bearer") && parts.next().is_none() && presented.next().is_none())
        .then_some(Cow::Borrowed(credential.as_bytes()))
}

async fn status(State(control): State<Control>) -> Result {
    let status = control.node.status().await.map_err(node_error)?;
    let topology = control.node.topology_status().await.map_err(node_error)?;
    let mut config = control.local_config.lock().await.clone();
    crate::vault::redact(&mut config);
    let mut settings = match config.remove("settings") {
        Some(Value::Object(settings)) => settings,
        _ => Map::new(),
    };
    if let Value::Object(runtime) = control.transport.config() {
        settings.extend(runtime);
    }
    settings.insert("homeDir".into(), json!(control.home_dir.to_string_lossy()));
    settings.insert(
        "surfaceAddresses".into(),
        json!(
            topology
                .surface_addresses
                .iter()
                .map(|endpoint| { format!("{}/{}", endpoint.ip(), endpoint.port()) })
                .collect::<Vec<_>>()
        ),
    );
    config.insert("settings".into(), Value::Object(settings));
    let mut response = health_json(status.online, control.version);
    response["address"] = json!(status.id.to_string());
    response["publicIdentity"] = json!(status.public_identity);
    response["tcpFallbackActive"] = json!(control.transport.relay_active());
    response["config"] = Value::Object(config);
    response["planetWorldId"] = json!(topology.planet_world_id);
    response["planetWorldTimestamp"] = json!(topology.planet_world_timestamp);
    Ok(Json(response))
}

async fn health(State(control): State<Control>) -> Result {
    let online = control.node.is_online().await.map_err(node_error)?;
    Ok(Json(health_json(online, control.version)))
}

fn health_json(online: bool, (major, minor, revision): (i32, i32, i32)) -> Value {
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    json!({
        "online": online,
        "versionMajor": major,
        "versionMinor": minor,
        "versionRev": revision,
        "versionBuild": 0,
        "version": format!("{major}.{minor}.{revision}"),
        "clock": clock.as_millis() as u64,
    })
}

async fn configuration(State(control): State<Control>) -> Json<Value> {
    let mut config = control.local_config.lock().await.clone();
    crate::vault::redact(&mut config);
    Json(Value::Object(config))
}

async fn update_settings(State(control): State<Control>, body: Bytes) -> Result {
    let changes: Map<String, Value> =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    // Keep the file and memory update together if the HTTP client disconnects.
    let mut current = control.local_config.lock_owned().await;
    tokio::task::spawn_blocking(move || {
        // Merge into the latest on-disk state, including edits made between poll ticks.
        let (_, mut config) =
            LocalConfig::load(&control.home_dir, Some(&current)).map_err(|error| {
                if error.kind() == std::io::ErrorKind::InvalidData {
                    StatusCode::BAD_REQUEST
                } else {
                    config_error(error)
                }
            })?;
        if !changes.is_empty() {
            let settings = config
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or(StatusCode::BAD_REQUEST)?;
            settings.extend(changes);
        }
        let parsed =
            LocalConfig::from_source(config.clone()).map_err(|_| StatusCode::BAD_REQUEST)?;
        LiveSettings::parse(&parsed, &control.home_dir, control.bind_override)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let bytes = serde_json::to_vec_pretty(&config).map_err(config_error)?;
        let path = control.home_dir.join("local.conf");
        let directory = fs::File::open(control.home_dir.as_path()).map_err(config_error)?;
        crate::stage_private(&path, &bytes)
            .map_err(config_error)?
            .persist(path)
            .map_err(config_error)?;
        *current = config;
        directory.sync_all().map_err(config_error)?;
        Ok(Json(json!({})))
    })
    .await
    .map_err(config_error)?
}

fn config_error(error: impl std::fmt::Display) -> StatusCode {
    eprintln!("rusttierd could not persist local.conf: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn peers(State(control): State<Control>) -> Result {
    let peers = control.node.peers().await.map_err(node_error)?;
    let tunneled = control.transport.relay_active();
    Ok(Json(Value::Array(
        peers
            .into_iter()
            .map(|peer| peer_json(peer, tunneled))
            .collect(),
    )))
}

async fn peer(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let peer = peer_status(&control.node, &id).await?;
    Ok(Json(
        peer.map(|peer| peer_json(peer, control.transport.relay_active()))
            .unwrap_or_else(|| json!({})),
    ))
}

async fn peer_status(
    node: &NodeHandle,
    id: &str,
) -> std::result::Result<Option<PeerInfo>, StatusCode> {
    let id = hex_id(id, 10)?;
    let peers = node.peers().await.map_err(node_error)?;
    Ok(peers.into_iter().find(|peer| peer.id.as_u64() == id))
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
        .filter(|&mtu| mtu >= 68)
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

async fn moons(State(control): State<Control>) -> Result {
    let moons = control.node.moons().await.map_err(node_error)?;
    Ok(Json(Value::Array(
        moons.into_iter().map(moon_json).collect(),
    )))
}

async fn moon(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let id = moon_id(&id)?;
    let moon = current_moon(&control.node, id).await?;
    Ok(Json(moon.map(moon_json).unwrap_or_else(|| json!({}))))
}

async fn orbit(State(control): State<Control>, Path(id): Path<String>, body: Bytes) -> Result {
    let id = moon_id(&id)?;
    let seed = if body.is_empty() {
        None
    } else {
        let options: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        let options = options.as_object().ok_or(StatusCode::BAD_REQUEST)?;
        match options.get("seed") {
            None | Some(Value::Null) => None,
            Some(Value::String(seed)) => {
                Some(hex_id(seed, 10).map_err(|_| StatusCode::BAD_REQUEST)?).filter(|&id| id != 0)
            }
            Some(_) => return Err(StatusCode::BAD_REQUEST.into()),
        }
    };
    let _mutation = control.mutations.lock().await;
    control.node.orbit(id, seed).await.map_err(node_error)?;
    let value = match current_moon(&control.node, id).await? {
        Some(moon) => moon_json(moon),
        None if seed.is_some() => json!({
            "id": format!("{id:016x}"), "roots": [], "timestamp": 0, "signature": null,
            "updatesMustBeSignedBy": null, "waiting": true,
        }),
        None => json!({}),
    };
    Ok(Json(value))
}

async fn deorbit(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let id = moon_id(&id)?;
    let _mutation = control.mutations.lock().await;
    control.node.deorbit(id).await.map_err(node_error)?;
    Ok(Json(json!({"result": true})))
}

async fn current_moon(node: &NodeHandle, id: u64) -> std::result::Result<Option<Moon>, StatusCode> {
    let moons = node.moons().await.map_err(node_error)?;
    Ok(moons.into_iter().find(|moon| moon.id == id))
}

fn moon_id(id: &str) -> std::result::Result<u64, StatusCode> {
    match id.len() {
        10 | 16 => {
            hex_id(id, id.len()).and_then(|id| (id != 0).then_some(id).ok_or(StatusCode::NOT_FOUND))
        }
        _ => Err(StatusCode::NOT_FOUND),
    }
}

fn moon_json(moon: Moon) -> Value {
    json!({
        "id": format!("{:016x}", moon.id),
        "timestamp": moon.timestamp,
        "signature": hex::encode(moon.signature),
        "updatesMustBeSignedBy": hex::encode(moon.updates_must_be_signed_by),
        "roots": moon.roots.into_iter().map(|root| json!({
            "identity": root.public_identity,
            "stableEndpoints": root.stable_endpoints.into_iter().map(|addr| format!("{}/{}", addr.ip(), addr.port())).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "waiting": false,
    })
}

async fn networks(State(control): State<Control>) -> Result {
    let networks = control.node.networks().await.map_err(node_error)?;
    Ok(Json(Value::Array(
        networks
            .into_iter()
            .map(|network| network_json(network, &control))
            .collect(),
    )))
}

async fn network(State(control): State<Control>, Path(id): Path<String>) -> Result {
    network_snapshot(&control, hex_id(&id, 16)?).await
}

async fn join(State(control): State<Control>, Path(id): Path<String>, body: Bytes) -> Result {
    let id = hex_id(&id, 16)?;
    let update = if body.is_empty() {
        PolicyUpdate::default()
    } else {
        let value: Value = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
        if !value.is_object() {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        serde_json::from_value(value).map_err(|_| StatusCode::BAD_REQUEST)?
    };
    let _mutation = control.mutations.lock().await;
    control.policies.update(id, update).map_err(policy_error)?;
    control.node.join(id).await.map_err(node_error)?;
    network_snapshot(&control, id).await
}

async fn leave(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let id = hex_id(&id, 16)?;
    let _mutation = control.mutations.lock().await;
    let joined = control
        .node
        .network(id)
        .await
        .map_err(node_error)?
        .is_some();
    control.node.leave(id).await.map_err(node_error)?;
    if let Some(sso) = &control.sso {
        sso.forget(id);
    }
    control.policies.remove(id).map_err(policy_error)?;
    Ok(Json(if joined {
        json!({"result": true})
    } else {
        json!({})
    }))
}

async fn network_snapshot(control: &Control, id: u64) -> Result {
    control
        .node
        .network(id)
        .await
        .map_err(node_error)?
        .map(|config| Json(network_json(config, control)))
        .ok_or(ApiError::Empty(StatusCode::NOT_FOUND))
}

fn hex_id(id: &str, width: usize) -> std::result::Result<u64, StatusCode> {
    if id.len() != width || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(StatusCode::NOT_FOUND);
    }
    u64::from_str_radix(id, 16).map_err(|_| StatusCode::NOT_FOUND)
}

fn node_error(error: rusttier::RuntimeError) -> StatusCode {
    eprintln!("rusttierd control request failed: {error}");
    StatusCode::SERVICE_UNAVAILABLE
}

fn policy_error(error: std::io::Error) -> StatusCode {
    eprintln!("rusttierd could not persist network settings: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn network_json(config: NetworkConfig, control: &Control) -> Value {
    let login = control
        .sso
        .as_ref()
        .map(|sso| sso.view(&config))
        .unwrap_or_default();
    let mut status = match config.status {
        NetworkStatus::RequestingConfiguration => "REQUESTING_CONFIGURATION",
        NetworkStatus::Ok => "OK",
        NetworkStatus::AccessDenied => "ACCESS_DENIED",
        NetworkStatus::NotFound => "NOT_FOUND",
        NetworkStatus::PortError => "PORT_ERROR",
        NetworkStatus::ClientTooOld => "CLIENT_TOO_OLD",
        NetworkStatus::AuthenticationRequired => "AUTHENTICATION_REQUIRED",
        NetworkStatus::Unknown(_) => "",
    };
    let mut device = "-".to_owned();
    let mut port_error = config.port_error;
    if config.status == NetworkStatus::Ok {
        match control.taps.get(config.id) {
            Some(TapState::Ready(name)) => device = name,
            Some(TapState::Failed(error)) => {
                status = "PORT_ERROR";
                port_error = error;
            }
            None => {}
        }
    }
    let policy = control.policies.get(config.id);
    let mut value = json!({
        "id": format!("{:016x}", config.id),
        "nwid": format!("{:016x}", config.id),
        "mac": mac_text(config.mac),
        "name": config.name,
        "status": status,
        "type": if config.public { "PUBLIC" } else { "PRIVATE" },
        "mtu": config.mtu,
        "dhcp": config.dhcp,
        "bridge": config.bridge,
        "broadcastEnabled": config.broadcast_enabled,
        "portError": port_error,
        "netconfRevision": config.revision,
        "portDeviceName": device,
        "allowManaged": policy.managed,
        "allowGlobal": policy.global,
        "allowDefault": policy.default_route,
        "allowDNS": policy.dns,
        "assignedAddresses": config.assigned_addresses.into_iter().map(prefix).collect::<Vec<_>>(),
        "routes": config.routes.into_iter().map(|route| json!({
            "target": prefix(route.target), "via": route.via, "flags": route.flags, "metric": route.metric,
        })).collect::<Vec<_>>(),
        "multicastSubscriptions": config.multicast_subscriptions.into_iter().map(|subscription| json!({
            "mac": mac_text(subscription.mac), "adi": subscription.adi,
        })).collect::<Vec<_>>(),
        "dns": {"domain": config.dns.domain, "servers": config.dns.servers},
    });
    if let Some(sso) = config.sso {
        value["ssoEnabled"] = true.into();
        value["authenticationURL"] = login.login_url.unwrap_or(config.authentication_url).into();
        value["authenticationExpiryTime"] = login.expires_at_ms.unwrap_or(sso.expires_at_ms).into();
    }
    value
}

fn mac_text([a, b, c, d, e, f]: [u8; 6]) -> String {
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

fn prefix(value: AddressPrefix) -> String {
    format!("{}/{}", value.address, value.prefix_len)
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
    use std::{future, io};

    use axum::body::{Body, to_bytes};
    use rusttier::{
        DirectoryStateStore, IncomingPacket, NodeOptions, NodeRuntime, OutgoingPacket,
        WireTransport,
    };
    use tower::ServiceExt;

    use super::*;

    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaa";
    const NETWORK: &str = "/network/123456789a000001";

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

    struct Detached;

    impl WireTransport for Detached {
        async fn receive(&self, _: &mut [u8]) -> io::Result<IncomingPacket> {
            future::pending().await
        }

        async fn send(&self, _: OutgoingPacket) -> io::Result<()> {
            Ok(())
        }
    }

    async fn call(
        app: &Router,
        method: &str,
        path: &str,
        body: &str,
    ) -> (StatusCode, Option<Value>) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-zt1-auth", TOKEN)
            .body(Body::from(body.to_owned()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 8192).await.unwrap();
        (status, serde_json::from_slice(&body).ok())
    }

    #[tokio::test]
    async fn control_authenticates_and_manages_native_membership() {
        let dir = tempfile::tempdir().unwrap();
        let store = DirectoryStateStore::open(dir.path()).unwrap();
        let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
            .await
            .unwrap();
        let node = runtime.handle();
        let policies = NetworkPolicies::open(dir.path()).unwrap();
        let app = router(
            node.clone(),
            TOKEN,
            TapStates::default(),
            policies,
            TransportStatus::test_fixture(9993),
            LocalManagement {
                home_dir: dir.path().to_owned(),
                config: Arc::default(),
                bind_override: None,
                sso: None,
            },
        );

        for candidate in [None, Some("baaaaaaaaaaaaaaaaaaaaaaa")] {
            let mut request = Request::builder().method("POST").uri(NETWORK);
            if let Some(candidate) = candidate {
                request = request.header("x-zt1-auth", candidate);
            }
            let denied = app
                .clone()
                .oneshot(request.body(Body::from("{}")).unwrap())
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            call(&app, "GET", "/network", "").await,
            (StatusCode::OK, Some(json!([])))
        );
        assert_eq!(
            call(&app, "POST", "/network/+23456789a000001", "{}")
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&app, "POST", NETWORK, "{\"allowDefault\":\"true\"}")
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        let (status, body) = call(&app, "GET", "/status", "").await;
        assert_eq!(status, StatusCode::OK);
        let body = body.unwrap();
        assert_eq!(body["address"], node.id().to_string());
        assert_eq!(body["version"], "1.16.2");
        assert_eq!(call(&app, "GET", "/peer", "").await.0, StatusCode::OK);

        let (status, body) = call(&app, "POST", NETWORK, "{}").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.unwrap()["nwid"], "123456789a000001");
        assert_eq!(call(&app, "GET", NETWORK, "").await.0, StatusCode::OK);
        assert_eq!(
            call(&app, "DELETE", NETWORK, "").await,
            (StatusCode::OK, Some(json!({"result": true})))
        );
        assert_eq!(
            call(&app, "GET", NETWORK, "").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&app, "DELETE", NETWORK, "").await,
            (StatusCode::OK, Some(json!({})))
        );

        runtime.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn control_serializes_settings_updates_and_reports_write_errors() {
        let dir = tempfile::tempdir().unwrap();
        let store = DirectoryStateStore::open(dir.path()).unwrap();
        let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
            .await
            .unwrap();
        let app = router(
            runtime.handle(),
            TOKEN,
            TapStates::default(),
            NetworkPolicies::open(dir.path()).unwrap(),
            TransportStatus::test_fixture(9993),
            LocalManagement {
                home_dir: dir.path().to_owned(),
                config: Arc::default(),
                bind_override: None,
                sso: None,
            },
        );
        let path = "/config/settings";
        let file = dir.path().join("local.conf");
        for body in [
            "[",
            "[]",
            r#"{"allowSecondaryPort":[]}"#,
            r#"{"secondaryPort":"65536"}"#,
            r#"{"tcpFallbackRelay":"invalid"}"#,
        ] {
            assert_eq!(
                call(&app, "POST", path, body).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        assert!(!file.exists());

        fs::create_dir(&file).unwrap();
        let secondary = r#"{"allowSecondaryPort":"off"}"#;
        assert_eq!(
            call(&app, "POST", path, secondary).await.0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(call(&app, "GET", "/config", "").await.1, Some(json!({})));
        fs::remove_dir(&file).unwrap();

        let (first, second) = tokio::join!(
            call(&app, "POST", path, secondary),
            call(&app, "PUT", path, r#"{"extension":{"value":1}}"#),
        );
        assert_eq!(first, (StatusCode::OK, Some(json!({}))));
        assert_eq!(second, first);
        let expected =
            json!({"settings": {"allowSecondaryPort": "off", "extension": {"value": 1}}});
        assert_eq!(
            call(&app, "GET", "/config", "").await.1,
            Some(expected.clone())
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap(),
            expected
        );
        runtime.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn moon_operations_report_pending_seed_requests() {
        let dir = tempfile::tempdir().unwrap();
        let policies = NetworkPolicies::open(dir.path()).unwrap();
        let store = DirectoryStateStore::open(dir.path()).unwrap();
        let runtime = NodeRuntime::start(store, Detached, NodeOptions::default())
            .await
            .unwrap();
        let app = router(
            runtime.handle(),
            TOKEN,
            TapStates::default(),
            policies,
            TransportStatus::test_fixture(9993),
            LocalManagement {
                home_dir: dir.path().to_owned(),
                config: Arc::default(),
                bind_override: None,
                sso: None,
            },
        );
        let path = "/moon/0123456789";

        assert_eq!(
            call(&app, "GET", "/moon", "").await,
            (StatusCode::OK, Some(json!([])))
        );
        assert_eq!(
            call(&app, "POST", path, "{\"seed\":7}").await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(&app, "POST", path, "{}").await,
            (StatusCode::OK, Some(json!({})))
        );
        let (status, value) = call(&app, "POST", path, "{\"seed\":\"123456789a\"}").await;
        assert_eq!(status, StatusCode::OK);
        let value = value.unwrap();
        assert_eq!(value["waiting"], true);
        assert_eq!(value["id"], "0000000123456789");
        assert_eq!(
            call(&app, "DELETE", "/moon/0000000123456789", "").await,
            (StatusCode::OK, Some(json!({"result": true})))
        );
        assert_eq!(
            call(&app, "GET", path, "").await,
            (StatusCode::OK, Some(json!({})))
        );
        runtime.shutdown().await.unwrap();
    }
}
