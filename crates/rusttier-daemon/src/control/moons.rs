//! Expose signed Moon definitions and orbit operations through the management API.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use rusttier::{Moon, NodeHandle};
use serde_json::{Value, json};

use super::{Control, Result, hex_id, node_error};

pub(super) fn routes() -> Router<Control> {
    Router::new().route("/moon", get(moons)).route(
        "/moon/{id}",
        get(moon)
            .post(orbit)
            .put(orbit)
            .delete(deorbit)
            .layer(DefaultBodyLimit::max(4096)),
    )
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
