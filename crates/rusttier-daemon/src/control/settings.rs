//! Expose node health and persist validated changes to local.conf.

#[cfg(unix)]
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusttier_management_client::capabilities::Capabilities;
#[cfg(feature = "peer-display-names")]
use rusttier_management_client::peer_names::{PeerNameEdit, PeerNameSettings};
#[cfg(feature = "peer-speed-test")]
use rusttier_management_client::peer_speed_test::SpeedTestResponderSetting;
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
}

async fn capabilities() -> Json<Capabilities> {
    Json(Capabilities {
        moon_endpoints: cfg!(feature = "moon-endpoints"),
        moon_path_snapshot: cfg!(feature = "moon-endpoints"),
        peer_display_names: cfg!(feature = "peer-display-names"),
        peer_network_ips: cfg!(feature = "peer-network-ips"),
        network_probe: cfg!(feature = "network-probe"),
        peer_speed_test: cfg!(feature = "peer-speed-test"),
        linux_split_dns: cfg!(all(target_os = "linux", feature = "linux-split-dns")),
    })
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
    control
        .mutations
        .clone()
        .run(Key::Settings, persist_settings(control, edit))
        .await?
}

async fn persist_settings(
    control: Control,
    edit: impl FnOnce(&mut Map<String, Value>) -> std::result::Result<(), StatusCode> + Send + 'static,
) -> Result {
    let mut current = control.local_config.clone().lock_owned().await;
    #[cfg(feature = "peer-speed-test")]
    let node = control.node.clone();
    let (current, parsed) = tokio::task::spawn_blocking(move || {
        let path = control.home_dir.join("local.conf");
        let version = FileVersion::read(&path).map_err(config_error)?;
        // Merge into the latest on-disk state, including edits made between poll ticks.
        let (_, mut config) =
            LocalConfig::load(&control.home_dir, Some(&current)).map_err(|error| {
                if error.kind() == std::io::ErrorKind::InvalidData {
                    StatusCode::BAD_REQUEST
                } else {
                    config_error(error)
                }
            })?;
        edit(&mut config)?;
        let parsed =
            LocalConfig::from_source(config.clone()).map_err(|_| StatusCode::BAD_REQUEST)?;
        LiveSettings::parse(&parsed, &control.home_dir, control.bind_override)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let bytes = serde_json::to_vec_pretty(&config).map_err(config_error)?;
        if bytes.len() as u64 > LocalConfig::MAX_FILE_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        #[cfg(unix)]
        let directory = fs::File::open(control.home_dir.as_path()).map_err(config_error)?;
        let staging = crate::credentials::stage_private(&path, &bytes).map_err(config_error)?;
        if FileVersion::read(&path).map_err(config_error)? != version {
            return Err(StatusCode::CONFLICT);
        }
        staging.persist(path).map_err(config_error)?;
        *current = config;
        #[cfg(unix)]
        directory.sync_all().map_err(config_error)?;
        Ok::<_, StatusCode>((current, parsed))
    })
    .await
    .map_err(config_error)??;
    // Keep the same source lock as the reload loop. A concurrent reload cannot
    // apply an older value after the authenticated settings edit has returned.
    #[cfg(feature = "peer-speed-test")]
    node.set_peer_speed_test_responder(parsed.settings.peer_speed_test_responder())
        .await
        .map_err(node_error)?;
    #[cfg(not(feature = "peer-speed-test"))]
    let _ = parsed;
    drop(current);
    Ok(Json(json!({})))
}

fn config_error(error: impl std::fmt::Display) -> StatusCode {
    eprintln!("rusttier-one could not persist local.conf: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}
