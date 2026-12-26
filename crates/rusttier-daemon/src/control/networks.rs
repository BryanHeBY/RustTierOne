//! Manage network membership and serialize controller, TAP, policy, and SSO state.

use std::collections::{HashMap, hash_map::Entry};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use rusttier::{AddressPrefix, NetworkConfig, NetworkMembership, NetworkStatus};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::policy::PolicyUpdate;
use crate::tap::TapState;

use super::mutations::Key;
use super::{ApiError, Control, Result, hex_id, node_error};

/// Local edits and re-joins must invalidate a confirmation even if the new
/// membership has exactly the same controller configuration and policy.
#[derive(Default)]
pub(super) struct ProfileRevisions {
    tokens: HashMap<u64, String>,
}

impl ProfileRevisions {
    fn stamp(&mut self, id: u64, value: &mut Value) -> std::result::Result<(), StatusCode> {
        let revision = match self.tokens.entry(id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let mut bytes = [0; 16];
                getrandom::fill(&mut bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                entry.insert(hex::encode(bytes))
            }
        };
        value["profileRevision"] = json!(revision);
        Ok(())
    }
}

pub(super) fn routes() -> Router<Control> {
    Router::new()
        .route("/network", get(networks))
        .route("/network/enabled", put(set_all_enabled))
        .route("/network/{id}/enabled", put(set_enabled))
        // A dedicated path fails closed if an old daemon replaces this one
        // between listing and deletion and does not understand If-Match.
        .route("/network/{id}/profile", delete(remove_profile))
        .route(
            "/network/{id}",
            get(network).post(join).put(join).delete(leave),
        )
}

async fn networks(State(control): State<Control>) -> Result {
    // Hold the revision lock from before the native read until the result
    // is stamped. A concurrent write can invalidate an old snapshot, but
    // cannot give that snapshot a replacement profile's revision.
    let mut revisions = control.profile_revisions.lock().await;
    let mut networks = std::collections::BTreeMap::new();
    for network in control.node.networks().await.map_err(node_error)? {
        networks.insert(network.id, network_json(network, &control));
    }
    for membership in control
        .node
        .network_memberships()
        .await
        .map_err(node_error)?
    {
        if !membership.enabled {
            networks.insert(membership.id, paused_json(membership, &control));
        }
    }
    for (&id, value) in &mut networks {
        revisions.stamp(id, value)?;
    }
    Ok(Json(Value::Array(networks.into_values().collect())))
}

async fn network(State(control): State<Control>, Path(id): Path<String>) -> Result {
    network_snapshot(&control, hex_id(&id, 16)?).await
}

async fn join(State(control): State<Control>, Path(id): Path<String>, body: Bytes) -> Result {
    let id = hex_id(&id, 16)?;
    let update = PolicyUpdate::from_body(&body);
    control
        .mutations
        .clone()
        .run(Key::Network(id), async move {
            let paused = paused_membership(&control, id).await?;
            let first_join = paused.is_none()
                && update.is_empty()
                && control
                    .node
                    .network(id)
                    .await
                    .map_err(node_error)?
                    .is_none();
            let join = paused.is_none() || update.is_empty();
            let policies = control.policies.clone();
            tokio::task::spawn_blocking(move || {
                if first_join {
                    policies.load_for_join(id)
                } else {
                    policies.update(id, update)
                }
            })
            .await
            .map_err(task_error)?
            .map_err(policy_error)?;
            let result = if join {
                control.node.join(id).await.map_err(node_error)
            } else {
                Ok(())
            };
            // A saved policy change also invalidates the old confirmation if joining fails.
            control.profile_revisions.lock().await.tokens.remove(&id);
            result?;
            network_snapshot(&control, id).await
        })
        .await?
}

async fn remove_profile(state: State<Control>, id: Path<String>, headers: HeaderMap) -> Result {
    if !headers.contains_key(header::IF_MATCH) {
        return Err(StatusCode::PRECONDITION_REQUIRED.into());
    }
    leave(state, id, headers).await
}

async fn leave(
    State(control): State<Control>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result {
    let id = hex_id(&id, 16)?;
    control
        .mutations
        .clone()
        .run(Key::Network(id), async move {
            if headers.contains_key(header::IF_MATCH) {
                let revisions = control.profile_revisions.lock().await;
                let Some(token) = revisions.tokens.get(&id) else {
                    return Err(StatusCode::PRECONDITION_FAILED.into());
                };
                // Only one exact, strong confirmation can authorize this removal.
                let mut values = headers.get_all(header::IF_MATCH).iter();
                if !values
                    .next()
                    .is_some_and(|v| v.as_bytes() == format!("\"{token}\"").as_bytes())
                    || values.next().is_some()
                {
                    return Err(StatusCode::PRECONDITION_FAILED.into());
                }
            }
            let joined = paused_membership(&control, id).await?.is_some()
                || control
                    .node
                    .network(id)
                    .await
                    .map_err(node_error)?
                    .is_some();
            control.node.leave(id).await.map_err(node_error)?;
            control.profile_revisions.lock().await.tokens.remove(&id);
            if let Some(sso) = &control.sso {
                sso.forget(id);
            }
            tokio::task::spawn_blocking(move || control.policies.remove(id))
                .await
                .map_err(task_error)?
                .map_err(policy_error)?;
            Ok(Json(if joined {
                json!({"result": true})
            } else {
                json!({})
            }))
        })
        .await?
}

#[derive(Deserialize)]
struct NetworkEnableRequest {
    enabled: bool,
}

async fn set_enabled(
    State(control): State<Control>,
    Path(id): Path<String>,
    Json(request): Json<NetworkEnableRequest>,
) -> Result {
    let id = hex_id(&id, 16)?;
    apply_enabled(&control, id, request.enabled).await?;
    network_snapshot(&control, id).await
}

async fn set_all_enabled(
    State(control): State<Control>,
    Json(request): Json<NetworkEnableRequest>,
) -> Result {
    for membership in control
        .node
        .network_memberships()
        .await
        .map_err(node_error)?
    {
        if membership.enabled != request.enabled {
            apply_enabled(&control, membership.id, request.enabled).await?;
        }
    }
    networks(State(control)).await
}

async fn apply_enabled(
    control: &Control,
    id: u64,
    enabled: bool,
) -> std::result::Result<(), ApiError> {
    let control = control.clone();
    control
        .mutations
        .clone()
        .run(Key::Network(id), async move {
            let _ = network_snapshot(&control, id).await?;
            control
                .node
                .set_network_enabled(id, enabled)
                .await
                .map_err(node_error)?;
            control.profile_revisions.lock().await.tokens.remove(&id);
            if !enabled && let Some(sso) = &control.sso {
                sso.forget(id);
            }
            Ok(())
        })
        .await?
}

async fn paused_membership(
    control: &Control,
    id: u64,
) -> std::result::Result<Option<NetworkMembership>, ApiError> {
    let memberships = control
        .node
        .network_memberships()
        .await
        .map_err(node_error)?;
    Ok(memberships
        .into_iter()
        .find(|network| network.id == id && !network.enabled))
}

async fn network_snapshot(control: &Control, id: u64) -> Result {
    let mut revisions = control.profile_revisions.lock().await;
    let mut value = if let Some(membership) = paused_membership(control, id).await? {
        paused_json(membership, control)
    } else {
        let config = control
            .node
            .network(id)
            .await
            .map_err(node_error)?
            .ok_or(ApiError::Empty(StatusCode::NOT_FOUND))?;
        network_json(config, control)
    };
    revisions.stamp(id, &mut value)?;
    Ok(Json(value))
}

fn paused_json(membership: NetworkMembership, control: &Control) -> Value {
    let id = format!("{:016x}", membership.id);
    let policy = control.policies.flags(membership.id);
    json!({
        "id": id, "nwid": id,
        "name": membership.name, "status": "PAUSED", "enabled": false,
        "portDeviceName": "-", "mac": "-", "type": "-",
        "allowManaged": policy.managed, "allowGlobal": policy.global,
        "allowDefault": policy.default_route, "allowDNS": policy.dns,
        "assignedAddresses": [], "routes": [], "multicastSubscriptions": [],
    })
}

fn policy_error(error: std::io::Error) -> StatusCode {
    if error.kind() == std::io::ErrorKind::WouldBlock {
        return StatusCode::CONFLICT;
    }
    if error.kind() == std::io::ErrorKind::FileTooLarge {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    eprintln!("rusttier-one could not persist network settings: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}

fn task_error(error: tokio::task::JoinError) -> StatusCode {
    policy_error(std::io::Error::other(error))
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
    let policy = control.policies.flags(config.id);
    let mut value = json!({
        "id": format!("{:016x}", config.id),
        "nwid": format!("{:016x}", config.id),
        "mac": mac_text(config.mac),
        "name": config.name,
        "status": status,
        "enabled": true,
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
