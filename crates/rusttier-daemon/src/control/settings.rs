//! Expose node health and persist validated changes to local.conf.

#[cfg(unix)]
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
#[cfg(any(target_os = "linux", target_os = "android"))]
use axum::http::{HeaderValue, header};
#[cfg(any(target_os = "linux", target_os = "android"))]
use axum::response::IntoResponse;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusttier_management_client::capabilities::Capabilities;
#[cfg(feature = "peer-display-names")]
use rusttier_management_client::peer_names::{PeerNameEdit, PeerNameSettings};
#[cfg(feature = "peer-speed-test")]
use rusttier_management_client::peer_speed_test::SpeedTestResponderSetting;
use rusttier_management_client::per_app_routing::PerAppRoutingConfig;
#[cfg(any(target_os = "linux", target_os = "android"))]
use rusttier_management_client::port_forwarding::PortForwardEditError;
use rusttier_management_client::port_forwarding::{PortForwardConfig, PortForwardEdit};
use serde_json::{Map, Value, json};

use crate::config::LocalConfig;
use crate::credentials::FileVersion;
use crate::reload::LiveSettings;

use super::mutations::Key;
use super::{Control, Result, node_error};

pub(super) fn routes() -> Router<Control> {
    let routes = Router::new()
        .route("/status", get(status))
        .route("/capabilities", get(capabilities))
        .route("/config", get(configuration))
        .route(
            "/config/settings",
            post(update_settings).put(update_settings),
        );
    #[cfg(feature = "peer-display-names")]
    let routes = routes.route("/config/peer-names", get(peer_names).patch(edit_peer_names));
    #[cfg(feature = "peer-speed-test")]
    let routes = routes.route(
        "/config/peer-speed-test-responder",
        get(speed_test_responder).patch(edit_speed_test_responder),
    );
    routes
        .route(
            "/config/per-app-routing",
            get(per_app_routing).put(update_per_app_routing),
        )
        .route(
            "/config/port-forwarding",
            get(port_forwarding)
                .put(update_port_forwarding)
                .patch(edit_port_forwarding),
        )
}

async fn capabilities(State(control): State<Control>) -> Json<Capabilities> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (per_app_routing, port_forwarding) = (
        control.policy_rules.is_some(),
        control.port_forward.is_some(),
    );
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let (per_app_routing, port_forwarding) = {
        let _ = &control;
        (false, false)
    };
    Json(Capabilities {
        moon_file_inspection: true,
        moon_endpoints: cfg!(feature = "moon-endpoints"),
        peer_display_names: cfg!(feature = "peer-display-names"),
        peer_network_ips: cfg!(feature = "peer-network-ips"),
        network_probe: cfg!(feature = "network-probe"),
        peer_speed_test: cfg!(feature = "peer-speed-test"),
        linux_split_dns: cfg!(all(target_os = "linux", feature = "linux-split-dns")),
        per_app_routing,
        port_forwarding,
    })
}

async fn per_app_routing(State(control): State<Control>) -> Result {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(controller) = &control.policy_rules {
        let status = controller.status().await;
        return Ok(Json(json!(status)));
    }
    let _ = &control;
    Err(StatusCode::NOT_IMPLEMENTED.into())
}

async fn update_per_app_routing(
    State(control): State<Control>,
    Json(request): Json<PerAppRoutingConfig>,
) -> Result {
    let normalized = request.normalized().map_err(|_| StatusCode::BAD_REQUEST)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if control.policy_rules.is_none() {
            return Err(StatusCode::NOT_IMPLEMENTED.into());
        }
        let persisted = serde_json::to_value(&normalized).map_err(config_error)?;
        let published = commit_settings(control, move |_, config| {
            settings_mut(config)?.insert("perAppRouting".into(), persisted);
            Ok(())
        })
        .await?;
        Ok(Json(json!(
            published.routing.ok_or(StatusCode::NOT_IMPLEMENTED)?
        )))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (&control, normalized);
        Err(StatusCode::NOT_IMPLEMENTED.into())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn port_forwarding_etag(config: &PortForwardConfig) -> String {
    use sha2::{Digest, Sha256};

    let canonical = config
        .clone()
        .normalized()
        .unwrap_or_else(|_| config.clone());
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    format!("\"{}\"", hex::encode(digest))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn etag_matches(header_value: &str, current: &str) -> bool {
    header_value
        .split(',')
        .map(str::trim)
        .any(|candidate| candidate == "*" || candidate == current)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn port_forwarding_response(
    status: &rusttier_management_client::port_forwarding::PortForwardStatus,
) -> Response {
    let mut response = Json(json!(status)).into_response();
    if let Ok(value) = HeaderValue::from_str(&port_forwarding_etag(&status.config)) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

async fn port_forwarding(
    State(control): State<Control>,
) -> std::result::Result<Response, super::ApiError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(controller) = &control.port_forward {
        let status = controller.status().await;
        return Ok(port_forwarding_response(&status));
    }
    let _ = &control;
    Err(StatusCode::NOT_IMPLEMENTED.into())
}

// Keep wire omissions distinct from an intentional [] even when the client
// replaces the whole config. Missing fields in legacy local.conf still decode.
#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct ForwardingReplacement {
    enabled: bool,
    rules: Vec<rusttier_management_client::port_forwarding::PortForwardRule>,
    #[serde(deserialize_with = "explicit_sources")]
    allowed_sources: Option<Vec<String>>,
}

fn explicit_sources<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    // A present null or wrong type is an error, never an omitted field.
    <Vec<String> as serde::Deserialize>::deserialize(de).map(Some)
}

impl ForwardingReplacement {
    fn merge(self, current: &PortForwardConfig) -> std::result::Result<PortForwardConfig, String> {
        PortForwardConfig {
            enabled: self.enabled,
            rules: self.rules,
            allowed_sources: self
                .allowed_sources
                .unwrap_or_else(|| current.allowed_sources.clone()),
        }
        .normalized()
    }
}

async fn update_port_forwarding(
    State(control): State<Control>,
    headers: HeaderMap,
    Json(request): Json<ForwardingReplacement>,
) -> std::result::Result<Response, super::ApiError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        save_port_forwarding(control, headers, move |current| {
            request
                .merge(current)
                .map_err(PortForwardEditError::Invalid)
        })
        .await
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (&control, headers, request);
        Err(StatusCode::NOT_IMPLEMENTED.into())
    }
}

async fn edit_port_forwarding(
    State(control): State<Control>,
    headers: HeaderMap,
    Json(edit): Json<PortForwardEdit>,
) -> std::result::Result<Response, super::ApiError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        save_port_forwarding(control, headers, move |current| edit.apply_to(current)).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (&control, headers, edit);
        Err(StatusCode::NOT_IMPLEMENTED.into())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn save_port_forwarding(
    control: Control,
    headers: HeaderMap,
    edit: impl FnOnce(
        &PortForwardConfig,
    ) -> std::result::Result<PortForwardConfig, PortForwardEditError>
    + Send
    + 'static,
) -> std::result::Result<Response, super::ApiError> {
    if control.port_forward.is_none() {
        return Err(StatusCode::NOT_IMPLEMENTED.into());
    }
    let published = commit_settings(control, move |previous, config| {
        // A filesystem edit may be newer than both GET and the last reload. Compare
        // the version and apply the delta to the same snapshot that we are staging.
        let current = previous.settings.port_forwarding().map_err(|_| StatusCode::BAD_REQUEST)?;
        if headers.contains_key(header::IF_MATCH) {
            let etag = port_forwarding_etag(&current);
            if !headers.get_all(header::IF_MATCH).iter().any(|v| {
                v.to_str().is_ok_and(|value| etag_matches(value, &etag))
            }) {
                return Err(super::ApiError::JsonStatus(
                    StatusCode::CONFLICT,
                    json!({"error": "port forwarding configuration changed concurrently; reload and retry"}),
                ));
            }
        }
        let next = edit(&current).map_err(|error| {
            let status = match error {
                PortForwardEditError::NotFound(_) => StatusCode::NOT_FOUND,
                PortForwardEditError::Invalid(_) => StatusCode::BAD_REQUEST,
            };
            super::ApiError::JsonStatus(status, json!({"error": error.to_string()}))
        })?;
        settings_mut(config)?.insert("portForwarding".into(), serde_json::to_value(next).map_err(config_error)?);
        Ok(())
    }).await?;
    Ok(port_forwarding_response(
        &published.forwarding.ok_or(StatusCode::NOT_IMPLEMENTED)?,
    ))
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

pub(super) async fn health(State(control): State<Control>) -> Result {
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
    write_settings(control, move |config| {
        if changes.is_empty() {
            return Ok(());
        }
        let mut changes = changes;
        let settings = settings_mut(config)?;
        if let Some(replacement) = changes.get_mut("portForwarding") {
            let previous = settings
                .get("portForwarding")
                .filter(|value| !value.is_null())
                .map(|value| serde_json::from_value::<PortForwardConfig>(value.clone()))
                .transpose()
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .unwrap_or_default();
            let request: ForwardingReplacement =
                serde_json::from_value(replacement.take()).map_err(|_| StatusCode::BAD_REQUEST)?;
            *replacement = serde_json::to_value(
                request
                    .merge(&previous)
                    .map_err(|_| StatusCode::BAD_REQUEST)?,
            )
            .map_err(config_error)?;
        }
        // GET /config omits this credential from the settings clients round-trip.
        if let Some(vault) = changes.get_mut("vault").and_then(Value::as_object_mut) {
            crate::vault::merge_token(
                settings.get("vault").filter(|value| value.is_object()),
                vault,
            )
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        }
        settings.extend(changes);
        Ok(())
    })
    .await
}

#[cfg(feature = "peer-display-names")]
async fn peer_names(State(control): State<Control>) -> Result {
    let config = LocalConfig::from_source(control.local_config.lock().await.clone())
        .map_err(config_error)?;
    let names = config.settings.peer_display_names().map_err(config_error)?;
    Ok(Json(json!(PeerNameSettings {
        display_name: names.display_name().map(str::to_owned),
        peer_aliases: names
            .aliases()
            .iter()
            .map(|(id, name)| (format!("{id:010x}"), name.clone()))
            .collect(),
    })))
}

#[cfg(feature = "peer-display-names")]
async fn edit_peer_names(State(control): State<Control>, Json(edit): Json<PeerNameEdit>) -> Result {
    write_settings(control, move |config| {
        apply_peer_name_edit(settings_mut(config)?, edit)
    })
    .await
}

#[cfg(feature = "peer-display-names")]
fn apply_peer_name_edit(
    settings: &mut Map<String, Value>,
    edit: PeerNameEdit,
) -> std::result::Result<(), StatusCode> {
    match edit {
        PeerNameEdit::DisplayName { name } => {
            if let Some(name) = name {
                settings.insert("displayName".into(), Value::String(name));
            } else {
                settings.remove("displayName");
            }
        }
        PeerNameEdit::PeerAlias { id, name } => {
            if id.len() != 10
                || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
                || id.bytes().all(|byte| byte == b'0')
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let aliases = settings
                .entry("peerAliases")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or(StatusCode::BAD_REQUEST)?;
            aliases.retain(|key, _| !key.eq_ignore_ascii_case(&id));
            if let Some(name) = name {
                aliases.insert(id.to_ascii_lowercase(), Value::String(name));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "peer-speed-test")]
async fn speed_test_responder(State(control): State<Control>) -> Result {
    let config = LocalConfig::from_source(control.local_config.lock().await.clone())
        .map_err(config_error)?;
    Ok(Json(json!(SpeedTestResponderSetting {
        enabled: config.settings.peer_speed_test_responder(),
    })))
}

#[cfg(feature = "peer-speed-test")]
async fn edit_speed_test_responder(
    State(control): State<Control>,
    Json(setting): Json<SpeedTestResponderSetting>,
) -> Result {
    let _ = write_settings(control, move |config| {
        settings_mut(config)?.insert(
            "peerSpeedTestResponder".into(),
            Value::Bool(setting.enabled),
        );
        Ok(())
    })
    .await?;
    Ok(Json(json!(setting)))
}

fn settings_mut(
    config: &mut Map<String, Value>,
) -> std::result::Result<&mut Map<String, Value>, StatusCode> {
    config
        .entry("settings")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or(StatusCode::BAD_REQUEST)
}

async fn write_settings(
    control: Control,
    edit: impl FnOnce(&mut Map<String, Value>) -> std::result::Result<(), StatusCode> + Send + 'static,
) -> Result {
    commit_settings(control, |_, config| edit(config).map_err(Into::into)).await?;
    Ok(Json(json!({})))
}

/// Exact controller snapshots from the commit, before another update can win.
struct Published {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    forwarding: Option<rusttier_management_client::port_forwarding::PortForwardStatus>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    routing: Option<rusttier_management_client::per_app_routing::PerAppRoutingStatus>,
}

async fn commit_settings(
    control: Control,
    edit: impl FnOnce(&LocalConfig, &mut Map<String, Value>) -> std::result::Result<(), super::ApiError>
    + Send
    + 'static,
) -> std::result::Result<Published, super::ApiError> {
    control
        .mutations
        .clone()
        .run(Key::Settings, persist_settings(control, edit))
        .await?
}

async fn persist_settings(
    control: Control,
    edit: impl FnOnce(&LocalConfig, &mut Map<String, Value>) -> std::result::Result<(), super::ApiError>
    + Send
    + 'static,
) -> std::result::Result<Published, super::ApiError> {
    let mut current = control.local_config.clone().lock_owned().await;
    #[cfg(any(feature = "peer-speed-test", feature = "peer-display-names"))]
    let node = control.node.clone();
    let (current, live, directory_sync) = tokio::task::spawn_blocking(move || {
        let path = control.home_dir.join("local.conf");
        let version = FileVersion::read(&path).map_err(config_error)?;
        // Merge into the latest on-disk state, including edits made between poll ticks.
        let (previous, mut config) =
            LocalConfig::load(&control.home_dir, Some(&current)).map_err(|error| {
                if error.kind() == std::io::ErrorKind::InvalidData {
                    StatusCode::BAD_REQUEST
                } else {
                    config_error(error)
                }
            })?;
        edit(&previous, &mut config)?;
        let parsed =
            LocalConfig::from_source(config.clone()).map_err(|_| StatusCode::BAD_REQUEST)?;
        let live = LiveSettings::parse(&parsed, &control.home_dir, control.bind_override)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let bytes = serde_json::to_vec_pretty(&config).map_err(config_error)?;
        if bytes.len() as u64 > LocalConfig::MAX_FILE_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE.into());
        }
        #[cfg(unix)]
        let directory = fs::File::open(control.home_dir.as_path()).map_err(config_error)?;
        let staging = crate::credentials::stage_private(&path, &bytes).map_err(config_error)?;
        if FileVersion::read(&path).map_err(config_error)? != version {
            return Err(StatusCode::CONFLICT.into());
        }
        staging.persist(path).map_err(config_error)?;
        // persist() published this version. A subsequent directory sync error
        // affects crash durability only. Keep the cache and live responder in
        // step with visible bytes even when we must return an error to the caller.
        *current = config;
        #[cfg(unix)]
        let directory_sync = Some(directory.sync_all());
        #[cfg(not(unix))]
        let directory_sync = None;
        Ok::<_, super::ApiError>((current, live, directory_sync))
    })
    .await
    .map_err(config_error)??;
    // Keep the same source lock as the reload loop. A concurrent reload cannot
    // apply an older value after the authenticated settings edit has returned.
    #[cfg(feature = "peer-display-names")]
    if let Err(error) = node
        .configure_peer_display_names(live.peer_display_names)
        .await
    {
        eprintln!("rusttier-one could not immediately apply peer display names: {error}");
    }
    #[cfg(feature = "peer-speed-test")]
    let responder = node
        .set_peer_speed_test_responder(live.options.peer_speed_test_responder)
        .await
        .map_err(node_error);
    #[cfg(not(feature = "peer-speed-test"))]
    let responder = Ok(());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let forwarding = if let Some(controller) = &control.port_forward {
        Some(
            controller
                .apply_if_changed(live.port_forwarding)
                .await
                .map_err(config_error)?,
        )
    } else {
        None
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let routing = if let Some(controller) = &control.policy_rules {
        Some(
            controller
                .apply_if_changed(live.per_app_routing)
                .await
                .map_err(|boxed| {
                    super::ApiError::JsonStatus(StatusCode::INTERNAL_SERVER_ERROR, json!(boxed.1))
                })?,
        )
    } else {
        None
    };
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        feature = "peer-speed-test",
        feature = "peer-display-names"
    )))]
    let _ = live;
    drop(current);
    let _ = publication_result(directory_sync, responder)?;
    Ok(Published {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        forwarding,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        routing,
    })
}

fn publication_result(
    directory_sync: Option<std::io::Result<()>>,
    responder: std::result::Result<(), StatusCode>,
) -> Result {
    let directory_synced = matches!(directory_sync, Some(Ok(())));
    let status = match directory_sync {
        Some(Err(error)) => {
            eprintln!("rusttier-one published local.conf but directory sync failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR
        }
        _ => match responder {
            Ok(()) => return Ok(Json(json!({}))),
            Err(status) => status,
        },
    };
    Err(super::ApiError::SettingsPublished {
        status,
        directory_synced,
        responder_pending: responder.is_err(),
    })
}

fn config_error(error: impl std::fmt::Display) -> StatusCode {
    eprintln!("rusttier-one could not persist local.conf: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn post_publish_failures_report_only_confirmed_state() {
        let failed = || Some(Err(std::io::Error::other("directory sync failed")));
        let pending = Err(StatusCode::SERVICE_UNAVAILABLE);
        for (sync, apply, code, durability, retry) in [
            (failed(), Ok(()), 500, "unconfirmed", false),
            (failed(), pending, 500, "unconfirmed", true),
            (Some(Ok(())), pending, 503, "confirmed", true),
            (None, pending, 503, "unconfirmed", true),
        ] {
            let response = publication_result(sync, apply).into_response();
            assert_eq!(response.status().as_u16(), code);
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({
                    "published": true, "directorySync": durability, "responderPending": retry
                })
            );
        }
        assert!(matches!(publication_result(Some(Ok(())), Ok(())), Ok(Json(v)) if v == json!({})));
    }
}
