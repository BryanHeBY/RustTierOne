//! Expose node health and persist validated changes to local.conf.

#[cfg(unix)]
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Map, Value, json};

use crate::config::LocalConfig;
use crate::credentials::FileVersion;
use crate::reload::LiveSettings;

use super::mutations::Key;
use super::{Control, Result, node_error};

pub(super) fn routes() -> Router<Control> {
    Router::new()
        .route("/status", get(status))
        .route("/config", get(configuration))
        .route(
            "/config/settings",
            post(update_settings).put(update_settings),
        )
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
    control
        .mutations
        .clone()
        .run(Key::Settings, persist_settings(control, changes))
        .await?
}

async fn persist_settings(control: Control, mut changes: Map<String, Value>) -> Result {
    let mut current = control.local_config.clone().lock_owned().await;
    Ok(tokio::task::spawn_blocking(move || {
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
        if !changes.is_empty() {
            let settings = config
                .entry("settings")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or(StatusCode::BAD_REQUEST)?;
            // GET /config omits this credential from the settings clients round-trip.
            if let Some(vault) = changes.get_mut("vault").and_then(Value::as_object_mut) {
                crate::vault::merge_token(
                    settings.get("vault").filter(|value| value.is_object()),
                    vault,
                )
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            }
            settings.extend(changes);
        }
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
        Ok(Json(json!({})))
    })
    .await
    .map_err(config_error)??)
}

fn config_error(error: impl std::fmt::Display) -> StatusCode {
    eprintln!("rusttier-one could not persist local.conf: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}
