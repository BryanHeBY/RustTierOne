//! Measure a peer's current ZeroTier path through the authenticated management API.

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::routing::post;
use axum::{Json, Router};
use rusttier::{
    NodeHandle, PeerSpeedTestDirection, PeerSpeedTestError, PeerSpeedTestOptions,
    PeerSpeedTestResult, PeerSpeedTestSupport as SdkSupport,
};
use rusttier_management_client::peer_speed_test::{
    MoonSpeedTestEndpoint, PeerSpeedTestReply, PeerSpeedTestReport, PeerSpeedTestRequest,
    PeerSpeedTestSupport, PeerSpeedTestTransfer,
};
use serde::Deserialize;
use serde_json::json;

use super::{Control, Result, hex_id, node_error};

pub(super) fn routes() -> Router<Control> {
    Router::new()
        .route(
            "/peer/{id}/speed-test",
            post(test_speed).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/peer/{id}/speed-test/support",
            post(speed_test_support).layer(DefaultBodyLimit::max(4096)),
        )
}

async fn test_speed(
    State(control): State<Control>,
    Path(id): Path<String>,
    Json(request): Json<PeerSpeedTestRequest>,
) -> Result {
    let id = hex_id(&id, 10)?;
    let Some(network) = network_for_test(&control.node, id, request.network_id.as_deref()).await?
    else {
        return Ok(Json(json!(PeerSpeedTestReply::SharedNetworkRequired)));
    };
    let result = control
        .node
        .peer_speed_test(id, network, limits(&request))
        .await;
    reply(result, None)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SupportRequest {
    network_id: Option<String>,
}

async fn speed_test_support(
    State(control): State<Control>,
    Path(id): Path<String>,
    Json(request): Json<SupportRequest>,
) -> Result {
    let id = hex_id(&id, 10)?;
    let Some(network) = network_for_test(&control.node, id, request.network_id.as_deref()).await?
    else {
        return Ok(Json(json!(PeerSpeedTestSupport::SharedNetworkRequired)));
    };
    let support = match control.node.peer_speed_test_support(id, network).await {
        Ok(SdkSupport::Confirmed { moon_endpoint }) => {
            PeerSpeedTestSupport::Confirmed { moon_endpoint }
        }
        Ok(SdkSupport::Unconfirmed)
        | Err(
            PeerSpeedTestError::Unavailable
            | PeerSpeedTestError::Timeout
            | PeerSpeedTestError::Cancelled,
        ) => PeerSpeedTestSupport::Unconfirmed,
        Err(PeerSpeedTestError::Unauthorized) => PeerSpeedTestSupport::Unauthorized,
        Err(PeerSpeedTestError::Busy) => PeerSpeedTestSupport::Busy,
        Err(PeerSpeedTestError::InvalidOptions) => {
            return Err(axum::http::StatusCode::BAD_REQUEST.into());
        }
        Err(PeerSpeedTestError::Runtime(error)) => return Err(node_error(error).into()),
    };
    Ok(Json(json!(support)))
}

pub(super) async fn network_for_test(
    node: &NodeHandle,
    peer: u64,
    network: Option<&str>,
) -> std::result::Result<Option<u64>, axum::http::StatusCode> {
    if let Some(network) = network {
        return hex_id(network, 16).map(Some);
    }
    let networks = node
        .peer_network_ips(vec![peer])
        .await
        .map_err(node_error)?;
    Ok(networks
        .get(&peer)
        .and_then(|entries| entries.iter().map(|entry| entry.network_id).min()))
}

pub(super) fn limits(request: &PeerSpeedTestRequest) -> PeerSpeedTestOptions {
    let defaults = PeerSpeedTestOptions::default();
    PeerSpeedTestOptions {
        duration_ms: request.duration_ms.unwrap_or(defaults.duration_ms),
        max_bytes_per_second: request
            .max_bytes_per_second
            .unwrap_or(defaults.max_bytes_per_second),
        max_bytes_per_direction: request
            .max_bytes_per_direction
            .unwrap_or(defaults.max_bytes_per_direction),
    }
}

pub(super) fn reply(
    result: std::result::Result<PeerSpeedTestResult, PeerSpeedTestError>,
    moon_endpoint: Option<MoonSpeedTestEndpoint>,
) -> Result {
    let result = match result {
        Ok(result) => PeerSpeedTestReply::Complete {
            report: PeerSpeedTestReport {
                peer_id: format!("{:010x}", result.peer_id),
                network_id: format!("{:016x}", result.network_id),
                rtt_ms: result.rtt.as_secs_f64() * 1000.,
                upload: summarize(result.upload),
                download: summarize(result.download),
                moon_endpoint,
            },
        },
        Err(PeerSpeedTestError::Unauthorized) => PeerSpeedTestReply::Unauthorized,
        Err(PeerSpeedTestError::Busy) => PeerSpeedTestReply::Busy,
        Err(PeerSpeedTestError::Unavailable) => PeerSpeedTestReply::Unavailable,
        Err(PeerSpeedTestError::Timeout) => PeerSpeedTestReply::TimedOut,
        Err(PeerSpeedTestError::Cancelled) => PeerSpeedTestReply::Cancelled,
        Err(PeerSpeedTestError::InvalidOptions) => PeerSpeedTestReply::InvalidOptions,
        Err(PeerSpeedTestError::Runtime(error)) => return Err(node_error(error).into()),
    };
    Ok(Json(json!(result)))
}

fn summarize(direction: PeerSpeedTestDirection) -> PeerSpeedTestTransfer {
    PeerSpeedTestTransfer {
        bytes_received: direction.bytes_received,
        bytes_sent: direction.bytes_sent,
        duration_ms: direction.duration.as_secs_f64() * 1000.,
        bits_per_second: direction.bits_per_second(),
    }
}
