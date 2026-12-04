//! Manage network membership and serialize controller, TAP, policy, and SSO state.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use rusttier::{AddressPrefix, NetworkConfig, NetworkStatus};
use serde_json::{Value, json};

use crate::policy::PolicyUpdate;
use crate::tap::TapState;

use super::mutations::Key;
use super::{ApiError, Control, Result, hex_id, node_error};

pub(super) fn routes() -> Router<Control> {
    Router::new().route("/network", get(networks)).route(
        "/network/{id}",
        get(network).post(join).put(join).delete(leave),
    )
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
    let update = PolicyUpdate::from_body(&body);
    control
        .mutations
        .clone()
        .run(Key::Network(id), async move {
            let first_join = update.is_empty()
                && control
                    .node
                    .network(id)
                    .await
                    .map_err(node_error)?
                    .is_none();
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
            control.node.join(id).await.map_err(node_error)?;
            network_snapshot(&control, id).await
        })
        .await?
}

async fn leave(State(control): State<Control>, Path(id): Path<String>) -> Result {
    let id = hex_id(&id, 16)?;
    control
        .mutations
        .clone()
        .run(Key::Network(id), async move {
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

async fn network_snapshot(control: &Control, id: u64) -> Result {
    control
        .node
        .network(id)
        .await
        .map_err(node_error)?
        .map(|config| Json(network_json(config, control)))
        .ok_or(ApiError::Empty(StatusCode::NOT_FOUND))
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
