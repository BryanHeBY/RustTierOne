//! Expose signed Moon definitions and orbit operations through the management API.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusttier::{ManagedMoon, Moon, NodeHandle, WORLD_MAX_SIZE, default_moon_id};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Control, Result, hex_id, node_error};

pub(super) fn routes() -> Router<Control> {
    let routes = Router::new()
        .route("/moon", get(moons))
        .route(
            "/moon/managed",
            get(managed_moons)
                .post(add_managed_moon)
                .layer(DefaultBodyLimit::max(WORLD_MAX_SIZE * 2 + 2048)),
        )
        .route(
            "/moon/{id}",
            get(moon)
                .post(orbit)
                .put(orbit)
                .delete(deorbit)
                .layer(DefaultBodyLimit::max(4096)),
        )
        .route("/moon/managed/{id}", get(managed_moon))
        .route("/moon/{id}/reload", post(reload_moon));
    #[cfg(feature = "moon-endpoints")]
    let routes = routes.route("/moon/{id}/probe", post(probe));
    routes
}

#[cfg(feature = "moon-endpoints")]
async fn probe(
    State(control): State<Control>,
    Path(id): Path<String>,
    Json(selection): Json<rusttier_management_client::moon_probe::MoonProbeRequest>,
) -> Result {
    let moon = current_moon(&control.node, moon_id(&id)?)
        .await?
        .ok_or(StatusCode::NOT_FOUND)?;
    let service = control.moon_probe.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let results = service
        .run(&control.node, moon, selection)
        .await
        .map_err(|error| super::ApiError::MoonProbe(error.to_string()))?;
    Ok(Json(json!(results)))
}

#[derive(Deserialize)]
struct AddMoon {
    id: Option<String>,
    seed: Option<String>,
    name: Option<String>,
    definition: Option<String>,
}

async fn managed_moons(State(control): State<Control>) -> Result {
    let moons = control.node.managed_moons().await.map_err(node_error)?;
    Ok(Json(Value::Array(
        moons.into_iter().map(managed_moon_json).collect(),
    )))
}

async fn managed_moon(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let id = moon_id(&id)?;
    managed_definition(&control.node, id).await
}

async fn managed_definition(node: &NodeHandle, id: u64) -> Result {
    let entry = node
        .managed_moons()
        .await
        .map_err(node_error)?
        .into_iter()
        .find(|entry| entry.id == id)
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(managed_moon_json(entry)))
}

async fn reload_moon(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let id = moon_id(&id)?;
    control
        .mutations
        .clone()
        .run(super::mutations::Key::Moon(id), async move {
            let node = &control.node;
            node.reload_moon(id).await.map_err(|error| {
                eprintln!("rusttier-one rejected local Moon revision {id:016x}: {error}");
                StatusCode::BAD_REQUEST
            })?;
            managed_definition(node, id).await
        })
        .await?
}

async fn add_managed_moon(State(control): State<Control>, Json(input): Json<AddMoon>) -> Result {
    let bad_request = || StatusCode::BAD_REQUEST;
    let seed = input
        .seed
        .as_deref()
        .map(|seed| hex_id(seed, 10).map_err(|_| bad_request()))
        .transpose()?;
    let requested = input
        .id
        .as_deref()
        .map(|id| moon_id(id).map_err(|_| bad_request()))
        .transpose()?;
    let encoded = input
        .definition
        .map(hex::decode)
        .transpose()
        .map_err(|_| bad_request())?;
    let id = if let Some(bytes) = encoded.as_deref() {
        let world = rusttier::moon_id(bytes).map_err(|_| bad_request())?;
        if seed.is_some() || requested.is_some_and(|id| id != world) {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        world
    } else {
        let default = seed
            .and_then(default_moon_id)
            .ok_or(StatusCode::BAD_REQUEST)?;
        requested.unwrap_or(default)
    };
    if input
        .name
        .as_deref()
        .is_some_and(|name| name.trim().len() > 256 || name.trim().chars().any(char::is_control))
    {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    control
        .mutations
        .clone()
        .run(super::mutations::Key::Moon(id), async move {
            control
                .node
                .configure_moon(id, seed, input.name, encoded)
                .await
                .map_err(node_error)?;
            let moons = control.node.managed_moons().await.map_err(node_error)?;
            let moon = moons
                .into_iter()
                .find(|moon| moon.id == id)
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            Ok(Json(managed_moon_json(moon)))
        })
        .await?
}

fn managed_moon_json(moon: ManagedMoon) -> Value {
    let mut value = moon
        .definition
        .map(|definition| {
            let endpoints = definition
                .extended_endpoints
                .iter()
                .map(|(&root, endpoints)| {
                    (
                        format!("{root:010x}"),
                        endpoints
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>(),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>();
            let mut value = moon_json(definition);
            value["rusttierEndpoints"] = json!(endpoints);
            value
        })
        .unwrap_or_else(
            || json!({"id": format!("{:016x}", moon.id), "roots": [], "waiting": true}),
        );
    value["seed"] = json!(moon.seed.map(|id| format!("{id:010x}")));
    value["name"] = json!(moon.name);
    value["directRootPath"] = json!(moon.direct_root_path);
    value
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
    control
        .mutations
        .clone()
        .run(super::mutations::Key::Moon(id), async move {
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
        })
        .await?
}

async fn deorbit(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let id = moon_id(&id)?;
    control
        .mutations
        .clone()
        .run(super::mutations::Key::Moon(id), async move {
            control.node.deorbit(id).await.map_err(node_error)?;
            Ok(Json(json!({"result": true})))
        })
        .await?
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
