//! Measure a peer's current ZeroTier path through the authenticated management API.

use std::{convert::Infallible, future::Future};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Response};
use tokio::sync::{mpsc, watch};

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::routing::post;
use axum::{Json, Router};
use rusttier::{
    NodeHandle, PeerMeasurementObserver, PeerMeasurementResult, PeerSpeedTestDirection,
    PeerSpeedTestError, PeerSpeedTestOptions, PeerSpeedTestPhase, PeerSpeedTestProgress,
    PeerSpeedTestResult, PeerSpeedTestSupport as SdkSupport,
};
use rusttier_management_client::peer_speed_test::{
    MeasurementEvent, MoonMeasurementDiagnostics, MoonSpeedTestEndpoint, PeerMeasurementMode,
    PeerMeasurementReply, PeerMeasurementReport, PeerSpeedTestPhase as WirePhase,
    PeerSpeedTestProgress as WireProgress, PeerSpeedTestReply, PeerSpeedTestReport,
    PeerSpeedTestRequest, PeerSpeedTestSupport, PeerSpeedTestTransfer,
    SPEED_TEST_STREAM_CONTENT_TYPE,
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
    respond_with_partial(&headers, move |progress| async move {
        let Some(network) =
            network_for_test(&control.node, id, request.network_id.as_deref()).await?
        else {
            return Ok((PeerMeasurementReply::SharedNetworkRequired, None));
        };
        let (observer, confirmed) = measurement_observer(progress);
        let result = control
            .node
            .peer_measurement_with_observer(
                id,
                network,
                measurement_limits(&request),
                sdk_mode(mode),
                observer,
            )
            .await;
        measurement_reply(result, None, &confirmed)
    })
    .await
}

pub(super) fn measurement_observer(
    progress: Progress,
) -> (
    PeerMeasurementObserver,
    watch::Receiver<Option<PeerMeasurementResult>>,
) {
    let (confirmed, receive) = watch::channel(None);
    let confirmed = progress.is_some().then_some(confirmed);
    (
        PeerMeasurementObserver {
            progress,
            confirmed,
        },
        receive,
    )
}

pub(super) fn measurement_reply(
    result: std::result::Result<PeerMeasurementResult, PeerSpeedTestError>,
    moon_endpoint: Option<MoonSpeedTestEndpoint>,
    confirmed: &watch::Receiver<Option<PeerMeasurementResult>>,
) -> std::result::Result<(PeerMeasurementReply, Option<PeerMeasurementReport>), ApiError> {
    use PeerMeasurementReply as Reply;
    let reply = match result {
        Ok(result) => Reply::Complete {
            report: Box::new(measurement_report(result, moon_endpoint)),
        },
        Err(PeerSpeedTestError::Unauthorized) => Reply::Unauthorized,
        Err(PeerSpeedTestError::Busy) => Reply::Busy,
        Err(PeerSpeedTestError::Unavailable) => Reply::Unavailable,
        Err(PeerSpeedTestError::MeasurementUnconfirmed) => Reply::MeasurementUnconfirmed,
        Err(PeerSpeedTestError::Timeout) => Reply::TimedOut,
        Err(PeerSpeedTestError::Cancelled) => Reply::Cancelled,
        Err(PeerSpeedTestError::InvalidOptions) => Reply::InvalidOptions,
        Err(PeerSpeedTestError::Runtime(error)) => return Err(node_error(error).into()),
    };
    // This watch is request-local and only advances after authenticated
    // phase completion. A Ping or a live progress sample is not a transfer.
    let partial = if reply.allows_partial() {
        (*confirmed.borrow())
            .filter(|report| report.download.is_some() || report.upload.is_some())
            .map(|report| measurement_report(report, None))
    } else {
        None
    };
    Ok((reply, partial))
}

fn measurement_report(
    result: PeerMeasurementResult,
    moon_endpoint: Option<MoonSpeedTestEndpoint>,
) -> PeerMeasurementReport {
    PeerMeasurementReport {
        peer_id: format!("{:010x}", result.peer_id),
        network_id: format!("{:016x}", result.network_id),
        rtt_ms: result.rtt.as_secs_f64() * 1000.,
        jitter_ms: result.jitter.map(|value| value.as_secs_f64() * 1000.),
        download: result.download.map(summarize),
        upload: result.upload.map(summarize),
        moon_endpoint,
    }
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
    respond_with_partial(headers, move |progress| {
        let operation = measure(progress);
        async move { Ok((operation.await?, None)) }
    })
    .await
}

#[derive(serde::Serialize)]
struct TerminalMeasurement<R> {
    event: &'static str,
    reply: R,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmed: Option<PeerMeasurementReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostics: Option<MoonMeasurementDiagnostics>,
}

#[derive(serde::Serialize)]
struct SingleMeasurement<R> {
    #[serde(flatten)]
    reply: R,
    diagnostics: MoonMeasurementDiagnostics,
}

pub(super) async fn respond_with_partial<F, R>(
    headers: &HeaderMap,
    measure: impl FnOnce(Progress) -> F,
) -> MeasurementResponse
where
    F: Future<Output = std::result::Result<(R, Option<PeerMeasurementReport>), ApiError>>
        + Send
        + 'static,
    R: serde::Serialize + Send + 'static,
{
    respond_with_diagnostics(headers, move |progress| {
        let operation = measure(progress);
        async move {
            let (reply, partial) = operation.await?;
            Ok((reply, partial, None))
        }
    })
    .await
}

type DiagnosticReply<R> = (
    R,
    Option<PeerMeasurementReport>,
    Option<MoonMeasurementDiagnostics>,
);

pub(super) async fn respond_with_diagnostics<F, R>(
    headers: &HeaderMap,
    measure: impl FnOnce(Progress) -> F,
) -> MeasurementResponse
where
    F: Future<Output = std::result::Result<DiagnosticReply<R>, ApiError>> + Send + 'static,
    R: serde::Serialize + Send + 'static,
{
    if headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        != Some(SPEED_TEST_STREAM_CONTENT_TYPE)
    {
        let (reply, _, diagnostics) = measure(None).await?;
        return Ok(match diagnostics {
            Some(diagnostics) => Json(SingleMeasurement { reply, diagnostics }).into_response(),
            None => Json(reply).into_response(),
        });
    }

    let (progress, mut samples) = mpsc::channel(16);
    let (frames, receive) = mpsc::channel(16);
    let measurement = measure(Some(progress));
    tokio::spawn(async move {
        tokio::pin!(measurement);
        let mut open = true;
        let mut last_phase = None;
        let result = loop {
            tokio::select! {
                // Dropping the measurement releases its cancellation-aware SDK reply.
                biased;
                () = frames.closed() => return,
                sample = samples.recv(), if open => {
                    if let Some(sample) = sample {
                        last_phase = Some(sample.phase);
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
            last_phase = Some(sample.phase);
            publish_sample(&frames, sample);
        }
        let terminal = match result {
            Ok((reply, confirmed, mut diagnostics)) => {
                if let Some(diag) = &mut diagnostics
                    && let Some(phase) = last_phase
                    && diag.stage != "complete"
                    && diag.reason != "handshake-timeout"
                {
                    diag.stage = match phase {
                        PeerSpeedTestPhase::Latency => "ping",
                        PeerSpeedTestPhase::Upload => "upload",
                        PeerSpeedTestPhase::Download => "download",
                    }
                    .into();
                }
                encode(&TerminalMeasurement {
                    event: "result",
                    reply,
                    confirmed,
                    diagnostics,
                })
            }
            Err(error) => encode(&MeasurementEvent::<R>::Error {
                status: error.into_response().status().as_u16(),
            }),
        };
        if let Some(frame) = terminal {
            // The only producer deliberately leaves one slot for this terminal frame.
            let _ = frames.try_send(frame);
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
    // Slow readers may miss live samples, but a full sample queue must
    // not hold the completed measurement open waiting to enqueue its result.
    if frames.capacity() > 1
        && let Ok(slot) = frames.try_reserve()
        && let Some(frame) = encode(&MeasurementEvent::<PeerSpeedTestReply>::Progress {
            sample: wire_progress(sample),
        })
    {
        slot.send(frame);
    }
}

fn encode(event: &impl serde::Serialize) -> Option<Bytes> {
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

    #[tokio::test]
    async fn timeout_stream_retains_only_confirmed_direction_and_old_json_shape() {
        let report = PeerMeasurementResult {
            peer_id: 1,
            network_id: 2,
            rtt: Duration::from_millis(10),
            jitter: None,
            upload: None,
            download: Some(PeerSpeedTestDirection {
                bytes_sent: 2048,
                bytes_received: 1024,
                duration: Duration::from_secs(2),
            }),
        };
        let (_sender, receive) = watch::channel(Some(report));
        let (reply, partial) =
            measurement_reply(Err(PeerSpeedTestError::Unauthorized), None, &receive)
                .unwrap_or_else(|_| panic!("expected typed refusal"));
        assert_eq!(reply, PeerMeasurementReply::Unauthorized);
        assert!(partial.is_none());

        let (reply, partial) =
            measurement_reply(Err(PeerSpeedTestError::Cancelled), None, &receive)
                .unwrap_or_else(|_| panic!("expected cancellation"));
        assert_eq!(reply, PeerMeasurementReply::Cancelled);
        assert!(partial.is_none());

        let (reply, partial) = measurement_reply(
            Err(PeerSpeedTestError::MeasurementUnconfirmed),
            None,
            &receive,
        )
        .unwrap_or_else(|_| panic!("expected an unconfirmed phase"));
        assert_eq!(reply, PeerMeasurementReply::MeasurementUnconfirmed);
        let partial = partial.unwrap();
        assert_eq!(partial.download.unwrap().bytes_received, 1024);
        assert!(partial.upload.is_none());

        let (_sender, ping_only) = watch::channel(Some(PeerMeasurementResult {
            download: None,
            ..report
        }));
        let (_, partial) = measurement_reply(
            Err(PeerSpeedTestError::MeasurementUnconfirmed),
            None,
            &ping_only,
        )
        .unwrap_or_else(|_| panic!("expected an unconfirmed phase"));
        assert!(partial.is_none());

        for headers in [streaming(), HeaderMap::new()] {
            let streaming = headers.contains_key(header::ACCEPT);
            let receive = receive.clone();
            let response = respond_with_partial(&headers, |_| async move {
                measurement_reply(Err(PeerSpeedTestError::Timeout), None, &receive)
            })
            .await
            .ok()
            .unwrap();
            let body = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if streaming {
                assert_eq!(json["reply"], json!({"outcome":"timed-out"}));
                assert_eq!(json["confirmed"]["download"]["bytesReceived"], 1024);
                assert!(json["confirmed"].get("upload").is_none());
                assert!(matches!(
                    serde_json::from_slice::<MeasurementEvent<PeerMeasurementReply>>(&body)
                        .unwrap(),
                    MeasurementEvent::Result {
                        reply: PeerMeasurementReply::TimedOut
                    }
                ));
            } else {
                assert_eq!(json, json!({"outcome":"timed-out"}));
            }
        }
    }

    #[tokio::test]
    async fn moon_path_diagnostics_are_request_local_in_json_and_final_stream_event() {
        for headers in [streaming(), HeaderMap::new()] {
            let response = respond_with_diagnostics(&headers, |_| async {
                Ok((
                    PeerMeasurementReply::Unavailable,
                    None,
                    Some(MoonMeasurementDiagnostics {
                        stage: "verify-endpoint".into(),
                        reason: "no-direct-path".into(),
                        ..MoonMeasurementDiagnostics::default()
                    }),
                ))
            })
            .await
            .ok()
            .unwrap();
            let body = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let reply = if headers.contains_key(header::ACCEPT) {
                assert_eq!(json["event"], "result");
                &json["reply"]
            } else {
                &json
            };
            assert_eq!(reply["outcome"], "unavailable");
            assert_eq!(json["diagnostics"]["reason"], "no-direct-path");
            assert_eq!(json["diagnostics"]["selectedPath"], serde_json::Value::Null);
            assert!(reply.get("report").is_none());
        }
    }

    #[test]
    fn progress_backlog_preserves_a_terminal_slot() {
        let (frames, mut receiver) = mpsc::channel(16);
        for _ in 0..32 {
            publish_sample(
                &frames,
                PeerSpeedTestProgress {
                    phase: PeerSpeedTestPhase::Download,
                    elapsed: Duration::from_millis(125),
                    bits_per_second: Some(8_192.),
                    rtt: None,
                    loaded_rtt: None,
                    jitter: None,
                },
            );
        }
        assert_eq!(frames.capacity(), 1);
        let terminal = encode(&MeasurementEvent::Result {
            reply: PeerSpeedTestReply::Busy,
        })
        .unwrap();
        frames.try_send(terminal.clone()).unwrap();
        for _ in 0..15 {
            assert_ne!(receiver.try_recv().unwrap(), terminal);
        }
        assert_eq!(receiver.try_recv().unwrap(), terminal);
        assert!(receiver.try_recv().is_err());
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
