//! Measure a peer's current ZeroTier path through the authenticated management API.

use std::{convert::Infallible, future::Future};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use tokio::sync::mpsc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::routing::post;
use axum::{Json, Router};
use rusttier::{
    NodeHandle, PeerSpeedTestDirection, PeerSpeedTestError, PeerSpeedTestOptions,
    PeerSpeedTestPhase, PeerSpeedTestProgress, PeerSpeedTestResult,
    PeerSpeedTestSupport as SdkSupport,
};
use rusttier_management_client::peer_speed_test::{
    MeasurementEvent, MoonSpeedTestEndpoint, PeerMeasurementMode, PeerMeasurementReply,
    PeerMeasurementReport, PeerSpeedTestPhase as WirePhase, PeerSpeedTestProgress as WireProgress,
    PeerSpeedTestReply, PeerSpeedTestReport, PeerSpeedTestRequest, PeerSpeedTestSupport,
    PeerSpeedTestTransfer, SPEED_TEST_STREAM_CONTENT_TYPE,
};
use serde::Deserialize;
use serde_json::json;

use super::{ApiError, Control, Result, hex_id, node_error};

pub(super) type Progress = Option<mpsc::Sender<PeerSpeedTestProgress>>;
pub(super) type Reply = std::result::Result<PeerSpeedTestReply, ApiError>;
pub(super) type MeasurementResponse = std::result::Result<Response, ApiError>;

pub(super) fn routes() -> Router<Control> {
    Router::new()
        .route(
            "/peer/{id}/speed-test",
            post(test_speed).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/peer/{id}/measurement",
            post(measurement).layer(DefaultBodyLimit::max(4096)),
        )
        .route(
            "/peer/{id}/speed-test/support",
            post(speed_test_support).layer(DefaultBodyLimit::max(4096)),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MeasurementRequest<T> {
    pub(super) mode: PeerMeasurementMode,
    pub(super) request: T,
}

pub(super) fn sdk_mode(mode: PeerMeasurementMode) -> rusttier::PeerMeasurementMode {
    match mode {
        PeerMeasurementMode::Ping => rusttier::PeerMeasurementMode::Ping,
        PeerMeasurementMode::Download => rusttier::PeerMeasurementMode::Download,
        PeerMeasurementMode::Upload => rusttier::PeerMeasurementMode::Upload,
        PeerMeasurementMode::Both => rusttier::PeerMeasurementMode::Both,
    }
}

async fn measurement(
    State(control): State<Control>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(MeasurementRequest { mode, request }): Json<MeasurementRequest<PeerSpeedTestRequest>>,
) -> MeasurementResponse {
    let id = hex_id(&id, 10)?;
    respond(&headers, move |progress| async move {
        let Some(network) =
            network_for_test(&control.node, id, request.network_id.as_deref()).await?
        else {
            return Ok(PeerMeasurementReply::SharedNetworkRequired);
        };
        let result = control
            .node
            .peer_measurement_with_progress(
                id,
                network,
                measurement_limits(&request),
                sdk_mode(mode),
                progress,
            )
            .await;
        measurement_reply(result, None)
    })
    .await
}

pub(super) fn measurement_reply(
    result: std::result::Result<rusttier::PeerMeasurementResult, PeerSpeedTestError>,
    moon_endpoint: Option<MoonSpeedTestEndpoint>,
) -> std::result::Result<PeerMeasurementReply, ApiError> {
    use PeerMeasurementReply as Reply;
    Ok(match result {
        Ok(result) => Reply::Complete {
            report: Box::new(PeerMeasurementReport {
                peer_id: format!("{:010x}", result.peer_id),
                network_id: format!("{:016x}", result.network_id),
                rtt_ms: result.rtt.as_secs_f64() * 1000.,
                jitter_ms: result.jitter.map(|value| value.as_secs_f64() * 1000.),
                download: result.download.map(summarize),
                upload: result.upload.map(summarize),
                moon_endpoint,
            }),
        },
        Err(PeerSpeedTestError::Unauthorized) => Reply::Unauthorized,
        Err(PeerSpeedTestError::Busy) => Reply::Busy,
        Err(PeerSpeedTestError::Unavailable) => Reply::Unavailable,
        Err(PeerSpeedTestError::MeasurementUnconfirmed) => Reply::MeasurementUnconfirmed,
        Err(PeerSpeedTestError::Timeout) => Reply::TimedOut,
        Err(PeerSpeedTestError::Cancelled) => Reply::Cancelled,
        Err(PeerSpeedTestError::InvalidOptions) => Reply::InvalidOptions,
        Err(PeerSpeedTestError::Runtime(error)) => return Err(node_error(error).into()),
    })
}

async fn test_speed(
    State(control): State<Control>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<PeerSpeedTestRequest>,
) -> MeasurementResponse {
    let id = hex_id(&id, 10)?;
    respond(&headers, move |progress| async move {
        let Some(network) =
            network_for_test(&control.node, id, request.network_id.as_deref()).await?
        else {
            return Ok(PeerSpeedTestReply::SharedNetworkRequired);
        };
        let limits = limits(&request, progress.is_some());
        let result = control
            .node
            .peer_speed_test_with_progress(id, network, limits, progress)
            .await;
        reply(result, None)
    })
    .await
}

/// Offer progress without changing the legacy JSON shape or rerunning the test.
pub(super) async fn respond<F, R>(
    headers: &HeaderMap,
    measure: impl FnOnce(Progress) -> F,
) -> MeasurementResponse
where
    F: Future<Output = std::result::Result<R, ApiError>> + Send + 'static,
    R: serde::Serialize + Send + 'static,
{
    if headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        != Some(SPEED_TEST_STREAM_CONTENT_TYPE)
    {
        return Ok(Json(measure(None).await?).into_response());
    }

    let (progress, mut samples) = mpsc::channel(16);
    let (frames, receive) = mpsc::channel(16);
    let measurement = measure(Some(progress));
    tokio::spawn(async move {
        tokio::pin!(measurement);
        let mut open = true;
        let result = loop {
            tokio::select! {
                // Dropping the measurement releases its cancellation-aware SDK reply.
                biased;
                () = frames.closed() => return,
                sample = samples.recv(), if open => {
                    if let Some(sample) = sample {
                        publish_sample(&frames, sample);
                    } else {
                        open = false;
                    }
                }
                result = &mut measurement => break result,
            }
        };
        // The measurement can send its last sample and return in the same poll.
        // Drain at most the fixed-size sample queue before writing the terminal reply.
        while let Ok(sample) = samples.try_recv() {
            publish_sample(&frames, sample);
        }
        let terminal = match result {
            Ok(reply) => MeasurementEvent::Result { reply },
            Err(error) => MeasurementEvent::Error {
                status: error.into_response().status().as_u16(),
            },
        };
        if let Some(frame) = encode(&terminal) {
            let _ = frames.send(frame).await;
        }
    });
    let stream = futures_util::stream::unfold(receive, |mut receive| async {
        let frame = receive.recv().await?;
        Some((Ok::<_, Infallible>(frame), receive))
    });
    Ok((
        [(header::CONTENT_TYPE, SPEED_TEST_STREAM_CONTENT_TYPE)],
        Body::from_stream(stream),
    )
        .into_response())
}

fn publish_sample(frames: &mpsc::Sender<Bytes>, sample: PeerSpeedTestProgress) {
    if let Some(frame) = encode(&MeasurementEvent::<PeerSpeedTestReply>::Progress {
        sample: wire_progress(sample),
    }) {
        let _ = frames.try_send(frame);
    }
}

fn encode<R: serde::Serialize>(event: &MeasurementEvent<R>) -> Option<Bytes> {
    let mut bytes = serde_json::to_vec(event).ok()?;
    bytes.push(b'\n');
    Some(Bytes::from(bytes))
}

fn wire_progress(sample: PeerSpeedTestProgress) -> WireProgress {
    WireProgress {
        phase: match sample.phase {
            PeerSpeedTestPhase::Latency => WirePhase::Latency,
            PeerSpeedTestPhase::Upload => WirePhase::Upload,
            PeerSpeedTestPhase::Download => WirePhase::Download,
        },
        elapsed_ms: sample.elapsed.as_secs_f64() * 1000.,
        bits_per_second: sample.bits_per_second,
        rtt_ms: sample.rtt.map(|rtt| rtt.as_secs_f64() * 1000.),
        loaded_latency_ms: sample.loaded_rtt.map(|rtt| rtt.as_secs_f64() * 1000.),
        jitter_ms: sample.jitter.map(|jitter| jitter.as_secs_f64() * 1000.),
    }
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
            | PeerSpeedTestError::MeasurementUnconfirmed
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
    node.select_peer_speed_test_network(peer)
        .await
        .map_err(node_error)
}

pub(super) fn measurement_limits(request: &PeerSpeedTestRequest) -> PeerSpeedTestOptions {
    if request.max_bytes_per_second.unwrap_or_default() == 0
        && request.max_bytes_per_direction.unwrap_or_default() == 0
    {
        return PeerSpeedTestOptions::unpaced(
            request
                .duration_ms
                .unwrap_or(PeerSpeedTestOptions::default().duration_ms),
        );
    }
    // A positive explicit cap requests the historic bounded operation. An
    // omitted counterpart inherits that operation's former default/derived cap.
    limits(request, true)
}

pub(super) fn limits(request: &PeerSpeedTestRequest, live: bool) -> PeerSpeedTestOptions {
    let defaults = PeerSpeedTestOptions::default();
    let mut options = PeerSpeedTestOptions {
        max_bytes_per_second: request
            .max_bytes_per_second
            .unwrap_or(defaults.max_bytes_per_second),
        ..defaults
    }
    .with_duration_ms(request.duration_ms.unwrap_or(defaults.duration_ms));
    options.max_bytes_per_direction = request.max_bytes_per_direction.unwrap_or(if live {
        options.max_bytes_per_direction
    } else {
        defaults.max_bytes_per_direction
    });
    options
}

pub(super) fn reply(
    result: std::result::Result<PeerSpeedTestResult, PeerSpeedTestError>,
    moon_endpoint: Option<MoonSpeedTestEndpoint>,
) -> Reply {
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
        Err(PeerSpeedTestError::MeasurementUnconfirmed) => PeerSpeedTestReply::Unavailable,
        Err(PeerSpeedTestError::Timeout) => PeerSpeedTestReply::TimedOut,
        Err(PeerSpeedTestError::Cancelled) => PeerSpeedTestReply::Cancelled,
        Err(PeerSpeedTestError::InvalidOptions) => PeerSpeedTestReply::InvalidOptions,
        Err(PeerSpeedTestError::Runtime(error)) => return Err(node_error(error).into()),
    };
    Ok(result)
}

fn summarize(direction: PeerSpeedTestDirection) -> PeerSpeedTestTransfer {
    PeerSpeedTestTransfer {
        bytes_received: direction.bytes_received,
        bytes_sent: direction.bytes_sent,
        duration_ms: direction.duration.as_secs_f64() * 1000.,
        bits_per_second: direction.bits_per_second(),
    }
}

#[cfg(test)]
mod progress_tests {
    use std::future::pending;
    use std::time::Duration;

    use super::*;
    use rusttier_management_client::peer_speed_test::PeerSpeedTestEvent;
    use tokio::sync::oneshot;

    fn streaming() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            header::HeaderValue::from_static(SPEED_TEST_STREAM_CONTENT_TYPE),
        );
        headers
    }

    #[test]
    fn independent_measurements_default_to_unpaced_without_changing_explicit_caps() {
        let mut request = PeerSpeedTestRequest {
            duration_ms: Some(8_000),
            ..PeerSpeedTestRequest::default()
        };
        let options = measurement_limits(&request).validate_measurement().unwrap();
        assert_eq!(options.duration_ms, 8_000);
        assert_eq!(options.max_bytes_per_second, 0);
        assert_eq!(options.max_bytes_per_direction, 0);
        request.max_bytes_per_second = Some(0);
        request.max_bytes_per_direction = Some(0);
        assert!(measurement_limits(&request).validate_measurement().is_ok());
        request.max_bytes_per_second = Some(32 * 1024);
        assert!(measurement_limits(&request).validate_measurement().is_err());
        request.max_bytes_per_direction = None;
        let options = measurement_limits(&request).validate_measurement().unwrap();
        assert_eq!(options.max_bytes_per_second, 32 * 1024);
        assert_eq!(options.max_bytes_per_direction, 8 * 32 * 1024);
        request.duration_ms = Some(10_001);
        assert!(measurement_limits(&request).validate_measurement().is_err());
    }

    #[test]
    fn omitted_byte_budget_keeps_legacy_json_cap() {
        let mut request = PeerSpeedTestRequest {
            duration_ms: Some(8_000),
            ..PeerSpeedTestRequest::default()
        };
        assert_eq!(limits(&request, false).max_bytes_per_direction, 1024 * 1024);
        assert!(limits(&request, true).max_bytes_per_direction > 1024 * 1024);
        request.max_bytes_per_direction = Some(2 * 1024 * 1024);
        for live in [false, true] {
            assert_eq!(
                limits(&request, live).max_bytes_per_direction,
                2 * 1024 * 1024
            );
        }
    }

    #[tokio::test]
    async fn streams_real_samples_before_the_existing_reply() {
        let response = respond(&streaming(), |progress| async move {
            progress
                .unwrap()
                .send(PeerSpeedTestProgress {
                    phase: PeerSpeedTestPhase::Upload,
                    elapsed: Duration::from_millis(200),
                    bits_per_second: Some(2304.),
                    rtt: Some(Duration::from_millis(21)),
                    loaded_rtt: None,
                    jitter: Some(Duration::from_millis(2)),
                })
                .await
                .unwrap();
            Ok(PeerSpeedTestReply::Busy)
        })
        .await
        .ok()
        .unwrap();
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            SPEED_TEST_STREAM_CONTENT_TYPE
        );
        let data = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let events: Vec<PeerSpeedTestEvent> = std::str::from_utf8(&data)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(matches!(
            events.as_slice(),
            [
                PeerSpeedTestEvent::Progress {
                    sample: WireProgress {
                        phase: WirePhase::Upload,
                        bits_per_second: Some(2304.),
                        ..
                    }
                },
                PeerSpeedTestEvent::Result {
                    reply: PeerSpeedTestReply::Busy
                },
            ]
        ));
    }

    #[tokio::test]
    async fn disconnect_drops_measurement_without_waiting_for_completion() {
        struct OnDrop(Option<oneshot::Sender<()>>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(());
            }
        }
        let (dropped, observed) = oneshot::channel();
        let guard = OnDrop(Some(dropped));
        let (start, running) = oneshot::channel();
        let response = respond(&streaming(), |_| async move {
            let _guard = guard;
            let _ = start.send(());
            pending::<Reply>().await
        })
        .await
        .ok()
        .unwrap();
        tokio::time::timeout(Duration::from_secs(1), running)
            .await
            .unwrap()
            .unwrap();
        drop(response);
        tokio::time::timeout(Duration::from_secs(1), observed)
            .await
            .unwrap()
            .unwrap();
    }
}
