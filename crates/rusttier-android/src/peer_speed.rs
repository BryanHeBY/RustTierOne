//! Run one Android peer throughput measurement and allow the UI to cancel it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rusttier::{
    MoonEndpoint, MoonSpeedTestTarget, MoonTcpStreams, MoonTransport, NodeHandle,
    PeerMeasurementMode, PeerMeasurementObserver, PeerMeasurementResult, PeerSpeedTestError,
    PeerSpeedTestOptions, PeerSpeedTestPhase, PeerSpeedTestProgress, PeerSpeedTestSupport,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::bridge::Host;
use super::moons::hex_id;
use super::{moon_paths, wire::Binding};

#[derive(Deserialize)]
struct Request {
    token: String,
    peer: String,
    network: String,
    seconds: u32,
    moon: Option<MoonRequest>,
    #[cfg(feature = "speed-diagnostics")]
    sequence_path: Option<std::path::PathBuf>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoonRequest {
    world: String,
    revision: Option<u64>,
    endpoint: String,
    observed_address: Option<String>,
}

#[derive(Deserialize)]
struct SupportRequest {
    token: String,
    peer: String,
    network: String,
}

fn parse_target(peer: &str, network: &str) -> Result<(u64, u64), PeerSpeedTestError> {
    let invalid = |_| PeerSpeedTestError::InvalidOptions;
    Ok((
        hex_id(peer, 10).map_err(invalid)?,
        hex_id(network, 16).map_err(invalid)?,
    ))
}

fn prioritize_observed(addresses: &mut [SocketAddr], observed: Option<&str>) {
    if let Some(observed) = observed.and_then(|value| value.parse().ok())
        && let Some(index) = addresses.iter().position(|address| *address == observed)
    {
        addresses.swap(0, index);
    }
}

async fn measure_moon(
    host: &Arc<Host>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    binding: i64,
    request: (&MoonRequest, &str),
    (root, network_id, options): (u64, u64, PeerSpeedTestOptions),
    observer: PeerMeasurementObserver,
) -> Result<(PeerMeasurementResult, Option<SocketAddr>), PeerSpeedTestError> {
    let (request, token) = request;
    publish_stage(host, token, "verify-config");
    let invalid = |_| PeerSpeedTestError::InvalidOptions;
    let world = hex_id(&request.world, 16).map_err(invalid)?;
    let endpoint = request
        .endpoint
        .parse::<MoonEndpoint>()
        .map_err(|_| PeerSpeedTestError::InvalidOptions)?;
    let trusted = node.moons().await?.into_iter().any(|moon| {
        moon.id == world
            && request
                .revision
                .is_none_or(|revision| revision == moon.timestamp)
            && moon
                .endpoint_candidates()
                .contains(&(root, endpoint.clone()))
    });
    if !trusted {
        return Err(PeerSpeedTestError::Unavailable);
    }

    publish_stage(host, token, "resolve");
    let mut addresses = tokio::time::timeout(
        Duration::from_secs(4),
        moon_paths::resolve_addresses(host, binding, &endpoint),
    )
    .await
    .map_err(|_| PeerSpeedTestError::Timeout)?
    .map_err(|_| PeerSpeedTestError::Unavailable)?;
    prioritize_observed(&mut addresses, request.observed_address.as_deref());
    let deadline = Instant::now() + Duration::from_secs(6);
    publish_stage(host, token, "verify-endpoint");
    let mut verified = None;
    let mut timed_out = false;
    for address in addresses {
        let probe = super::moons::probe_address(
            host,
            node,
            streams,
            (world, root),
            &endpoint,
            (binding, address),
            deadline,
        )
        .await;
        if probe.status == "verified" {
            verified = Some(address);
            break;
        }
        timed_out |= probe.status == "timed-out";
        if Instant::now() >= deadline {
            return Err(PeerSpeedTestError::Timeout);
        }
    }
    let address = verified.ok_or(if timed_out {
        PeerSpeedTestError::Timeout
    } else {
        PeerSpeedTestError::Unavailable
    })?;
    let tcp = if endpoint.transport() == MoonTransport::Tcp {
        publish_stage(host, token, "tcp-connect");
        Some(
            tokio::time::timeout(
                Duration::from_secs(3),
                moon_paths::connect(host, binding, address),
            )
            .await
            .map_err(|_| PeerSpeedTestError::Timeout)?
            .map_err(|_| PeerSpeedTestError::Unavailable)?,
        )
    } else {
        None
    };
    let target = MoonSpeedTestTarget {
        world,
        root,
        address,
        network_id,
    };
    publish_stage(host, token, "measure");
    let result = if let Some(tcp) = tcp {
        streams
            .measurement_moon_path_with_observer(
                node,
                target,
                Some(tcp),
                options,
                PeerMeasurementMode::Both,
                observer,
            )
            .await?
    } else {
        let path = rusttier::ResolvedMoonEndpoint::udp_on_socket(world, root, address, binding)
            .ok_or(PeerSpeedTestError::Unavailable)?;
        node.moon_measurement_with_observer(
            path,
            network_id,
            options,
            PeerMeasurementMode::Both,
            observer,
        )
        .await?
    };
    Ok((result.measurement, Some(result.endpoint.address)))
}

impl Request {
    fn parse(&self) -> Result<(u64, u64, PeerSpeedTestOptions), PeerSpeedTestError> {
        let (peer, network) = parse_target(&self.peer, &self.network)?;
        if !(1..=10).contains(&self.seconds) {
            return Err(PeerSpeedTestError::InvalidOptions);
        }
        Ok((
            peer,
            network,
            PeerSpeedTestOptions::unpaced(self.seconds * 1_000),
        ))
    }
}

pub(super) async fn check_support(
    host: &Host,
    node: &NodeHandle,
    mut requests: watch::Receiver<String>,
) {
    loop {
        let request = serde_json::from_str::<SupportRequest>(&requests.borrow_and_update());
        if let Ok(request) = request {
            let probe = async {
                let (peer, network) = parse_target(&request.peer, &request.network)?;
                node.peer_speed_test_support(peer, network).await
            };
            let result = tokio::select! {
                biased;
                changed = requests.changed() => {
                    if changed.is_err() { return; }
                    continue;
                }
                result = probe => result,
            };
            let report = match result {
                Ok(PeerSpeedTestSupport::Confirmed { moon_endpoint }) => json!({
                    "kind": "support", "token": request.token, "supported": true, "moonEndpoint": moon_endpoint
                }),
                Ok(PeerSpeedTestSupport::Unconfirmed) => json!({
                    "kind": "support", "token": request.token, "supported": false
                }),
                Err(error) => json!({
                    "kind": "support", "token": request.token, "supported": false, "error": error_code(error)
                }),
            };
            let _ = host.publish_peer_speed(&report.to_string());
        }
        if requests.changed().await.is_err() {
            return;
        }
    }
}

fn error_code(error: PeerSpeedTestError) -> &'static str {
    match error {
        PeerSpeedTestError::InvalidOptions => "invalid",
        PeerSpeedTestError::Unauthorized => "unauthorized",
        PeerSpeedTestError::Busy => "busy",
        PeerSpeedTestError::Unavailable => "unavailable",
        PeerSpeedTestError::MeasurementUnconfirmed => "measurement-unconfirmed",
        PeerSpeedTestError::Timeout => "timeout",
        PeerSpeedTestError::Cancelled => "cancelled",
        PeerSpeedTestError::Runtime(_) => "service",
    }
}

fn publish_stage(host: &Host, token: &str, stage: &str) {
    let event = json!({"kind": "diagnostic", "token": token, "stage": stage});
    let _ = host.publish_peer_speed(&event.to_string());
}

fn encode_measurement(
    token: &str,
    report: PeerMeasurementResult,
    address: Option<SocketAddr>,
) -> Value {
    json!({
        "token": token,
        "uploadMbps": report.upload.map(|direction| direction.bits_per_second() / 1_000_000.0),
        "downloadMbps": report.download.map(|direction| direction.bits_per_second() / 1_000_000.0),
        "uploadDurationMs": report.upload.map(|direction| direction.duration.as_secs_f64() * 1000.0),
        "downloadDurationMs": report.download.map(|direction| direction.duration.as_secs_f64() * 1000.0),
        "latencyMs": report.rtt.as_secs_f64() * 1000.0,
        "jitterMs": report.jitter.map(|jitter| jitter.as_secs_f64() * 1000.0),
        "uploadBytesSent": report.upload.map(|direction| direction.bytes_sent),
        "uploadBytesReceived": report.upload.map(|direction| direction.bytes_received),
        "downloadBytesSent": report.download.map(|direction| direction.bytes_sent),
        "downloadBytesReceived": report.download.map(|direction| direction.bytes_received),
        "address": address.map(|address| address.to_string()),
    })
}

fn encode_failure(token: &str, error: &str, confirmed: Option<&PeerMeasurementResult>) -> Value {
    let mut report = json!({"token": token, "error": error});
    // This snapshot belongs to the same request's confirmed observer, never live samples.
    // A later unconfirmed direction must not erase a completed download or expose an
    // unconfirmed upload. Path, authorization and cancellation errors retain nothing.
    let Some(confirmed) = confirmed.filter(|confirmed| match error {
        "timeout" => confirmed.download.is_some() || confirmed.upload.is_some(),
        "measurement-unconfirmed" => confirmed.download.is_some(),
        _ => false,
    }) else {
        return report;
    };
    if let Some(download) = confirmed.download {
        report["confirmedDownloadMbps"] = json!(download.bits_per_second() / 1_000_000.0);
        report["downloadBytesSent"] = json!(download.bytes_sent);
        report["downloadBytesReceived"] = json!(download.bytes_received);
        report["downloadDurationMs"] = json!(download.duration.as_secs_f64() * 1000.0);
    }
    if error == "measurement-unconfirmed" {
        return report;
    }
    if let Some(upload) = confirmed.upload {
        report["confirmedUploadMbps"] = json!(upload.bits_per_second() / 1_000_000.0);
        report["uploadBytesSent"] = json!(upload.bytes_sent);
        report["uploadBytesReceived"] = json!(upload.bytes_received);
        report["uploadDurationMs"] = json!(upload.duration.as_secs_f64() * 1000.0);
    }
    report["confirmedLatencyMs"] = json!(confirmed.rtt.as_secs_f64() * 1000.0);
    if let Some(jitter) = confirmed.jitter {
        report["confirmedJitterMs"] = json!(jitter.as_secs_f64() * 1000.0);
    }
    report
}

fn encode_progress(token: &str, progress: PeerSpeedTestProgress) -> Value {
    let phase = match progress.phase {
        PeerSpeedTestPhase::Latency => "latency",
        PeerSpeedTestPhase::Upload => "upload",
        PeerSpeedTestPhase::Download => "download",
    };
    json!({
        "kind": "progress",
        "token": token,
        "phase": phase,
        "elapsedMs": progress.elapsed.as_millis() as u64,
        "mbps": progress.bits_per_second.map(|value| value / 1_000_000.0),
        "latencyMs": progress.rtt.map(|rtt| rtt.as_secs_f64() * 1000.0),
        "jitterMs": progress.jitter.map(|rtt| rtt.as_secs_f64() * 1000.0),
        "loadedLatencyMs": progress.loaded_rtt.map(|rtt| rtt.as_secs_f64() * 1000.0),
    })
}

pub(super) async fn run(
    host: &Arc<Host>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    mut bindings: watch::Receiver<Arc<Binding>>,
    mut requests: watch::Receiver<String>,
) {
    'request: loop {
        let request = serde_json::from_str::<Request>(&requests.borrow_and_update());
        if let Ok(request) = request {
            #[cfg(feature = "speed-diagnostics")]
            let sequence = request
                .sequence_path
                .clone()
                .filter(|path| {
                    request.moon.is_some()
                        && path.file_stem().and_then(|name| name.to_str())
                            == Some(request.token.as_str())
                        && path.extension().and_then(|extension| extension.to_str()) == Some("tsv")
                        && path
                            .parent()
                            .and_then(|parent| parent.file_name())
                            .and_then(|name| name.to_str())
                            == Some("speed-sequence")
                })
                .and_then(rusttier::arm_android_sequence);
            let binding = bindings.borrow_and_update().id();
            let (progress, mut samples) = mpsc::channel(16);
            let (confirmed, retained) = watch::channel(None);
            let observer = PeerMeasurementObserver {
                progress: Some(progress),
                confirmed: Some(confirmed),
            };
            let measure = async {
                publish_stage(host, &request.token, "validate");
                let options = request.parse().map_err(error_code)?;
                if let Some(moon) = &request.moon {
                    measure_moon(
                        host,
                        node,
                        streams,
                        binding,
                        (moon, &request.token),
                        options,
                        observer,
                    )
                    .await
                    .map_err(error_code)
                } else {
                    publish_stage(host, &request.token, "measure");
                    let (peer, network, options) = options;
                    node.peer_measurement_with_observer(
                        peer,
                        network,
                        options,
                        PeerMeasurementMode::Both,
                        observer,
                    )
                    .await
                    .map(|report| (report, None))
                    .map_err(error_code)
                }
            };
            tokio::pin!(measure);
            let result = loop {
                tokio::select! {
                    biased;
                    changed = requests.changed() => {
                        if changed.is_err() { return; }
                        // Dropping the test future cancels the session in the SDK.
                        continue 'request;
                    }
                    _ = bindings.changed(), if request.moon.is_some() => break Err("network-changed"),
                    Some(sample) = samples.recv() => {
                        let encoded = encode_progress(&request.token, sample);
                        let _ = host.publish_peer_speed(&encoded.to_string());
                    }
                    result = &mut measure => break result,
                }
            };
            let mut encoded = match result {
                Ok((report, address)) => encode_measurement(&request.token, report, address),
                Err(error) => encode_failure(&request.token, error, retained.borrow().as_ref()),
            };
            // The TCP download has receiver confirmation but no sender counter.
            if request
                .moon
                .as_ref()
                .is_some_and(|moon| moon.endpoint.starts_with("tcp://"))
            {
                encoded.as_object_mut().unwrap().remove("downloadBytesSent");
            }
            #[cfg(feature = "speed-diagnostics")]
            let encoded = {
                if let Some(sequence) = sequence {
                    encoded["sequenceReady"] = json!(
                        tokio::task::spawn_blocking(move || sequence.finish())
                            .await
                            .unwrap_or(false)
                    );
                }
                encoded
            };
            let _ = host.publish_peer_speed(&encoded.to_string());
        }
        if requests.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusttier::PeerSpeedTestDirection;

    #[test]
    fn independent_speed_requests_validate_ids_and_leave_throughput_uncapped() {
        let mut request = Request {
            token: "test".to_owned(),
            #[cfg(feature = "speed-diagnostics")]
            sequence_path: None,
            peer: "aabbccddee".to_owned(),
            network: "aabbccddee000001".to_owned(),
            seconds: 4,
            moon: None,
        };
        let (peer, network, options) = request.parse().unwrap();
        assert_eq!(peer, 0xaabbccddee);
        assert_eq!(network, 0xaabbccddee000001);
        assert_eq!(options.duration_ms, 4_000);
        assert_eq!(options.max_bytes_per_second, 0);
        assert_eq!(options.max_bytes_per_direction, 0);
        request.seconds = 0;
        assert!(matches!(
            request.parse(),
            Err(PeerSpeedTestError::InvalidOptions)
        ));
        request.seconds = 11;
        assert!(matches!(
            request.parse(),
            Err(PeerSpeedTestError::InvalidOptions)
        ));
        request.seconds = 2;
        request.peer = "aabbccddee0".to_owned();
        assert!(matches!(
            request.parse(),
            Err(PeerSpeedTestError::InvalidOptions)
        ));
    }

    #[test]
    fn a_probe_hint_cannot_introduce_a_stale_address_or_different_port() {
        let first = "192.0.2.10:9993".parse().unwrap();
        let second = "[2001:db8::2]:9993".parse().unwrap();
        let mut addresses = [first, second];
        prioritize_observed(&mut addresses, Some("[2001:db8::2]:443"));
        assert_eq!(addresses, [first, second]);
        prioritize_observed(&mut addresses, Some("192.0.2.20:9993"));
        assert_eq!(addresses, [first, second]);
        prioritize_observed(&mut addresses, Some("[2001:db8::2]:9993"));
        assert_eq!(addresses, [second, first]);
    }

    #[test]
    fn progress_is_separate_from_the_final_result_and_contains_measured_values() {
        let value = encode_progress(
            "run",
            PeerSpeedTestProgress {
                phase: PeerSpeedTestPhase::Download,
                elapsed: Duration::from_millis(125),
                bits_per_second: Some(1_500_000.0),
                rtt: Some(Duration::from_micros(375)),
                loaded_rtt: Some(Duration::from_micros(830)),
                jitter: None,
            },
        );
        assert_eq!(value["kind"], "progress");
        assert_eq!(value["token"], "run");
        assert_eq!(value["phase"], "download");
        assert_eq!(value["elapsedMs"], 125);
        assert_eq!(value["mbps"].as_f64(), Some(1.5));
        assert_eq!(value["latencyMs"].as_f64(), Some(0.375));
        assert_eq!(value["loadedLatencyMs"].as_f64(), Some(0.83));
        assert!(value.get("uploadMbps").is_none());
        assert!(value.get("limitMbps").is_none());
    }

    #[test]
    fn timeout_can_retain_all_completed_authenticated_directions() {
        let download = PeerSpeedTestDirection {
            bytes_sent: 198_750,
            bytes_received: 198_750,
            duration: Duration::from_secs(1),
        };
        let mut confirmed = PeerMeasurementResult {
            peer_id: 1,
            network_id: 2,
            rtt: Duration::from_millis(15),
            jitter: Some(Duration::from_micros(4200)),
            upload: None,
            download: Some(download),
        };
        let timeout = encode_failure("test", "timeout", Some(&confirmed));
        assert_eq!(timeout["error"], "timeout");
        assert_eq!(timeout["confirmedDownloadMbps"].as_f64(), Some(1.59));
        assert_eq!(timeout["confirmedLatencyMs"].as_f64(), Some(15.0));
        assert_eq!(timeout["confirmedJitterMs"].as_f64(), Some(4.2));
        assert!(timeout.get("confirmedUploadMbps").is_none());
        assert!(timeout.get("downloadMbps").is_none());
        let success = encode_measurement("test", confirmed, None);
        assert!(success.get("confirmedDownloadMbps").is_none());
        assert_eq!(success["downloadMbps"].as_f64(), Some(1.59));
        for error in [
            "unauthorized",
            "network-changed",
            "unavailable",
            "cancelled",
        ] {
            assert_eq!(
                encode_failure("test", error, Some(&confirmed)),
                json!({"token": "test", "error": error})
            );
        }
        let fallback = json!({"token": "test", "error": "timeout"});
        assert_eq!(encode_failure("test", "timeout", None), fallback);
        confirmed.download = None;
        assert_eq!(
            encode_failure("test", "timeout", Some(&confirmed)),
            fallback
        );
    }

    #[test]
    fn unconfirmed_keeps_only_its_completed_download_and_never_guesswork() {
        let download = PeerSpeedTestDirection {
            bytes_sent: 198_750,
            bytes_received: 198_750,
            duration: Duration::from_secs(1),
        };
        let upload = PeerSpeedTestDirection {
            bytes_sent: 7_000,
            bytes_received: 7_000,
            duration: Duration::from_secs(1),
        };
        let mut confirmed = PeerMeasurementResult {
            peer_id: 1,
            network_id: 2,
            rtt: Duration::from_millis(15),
            jitter: Some(Duration::from_micros(4200)),
            upload: Some(upload),
            download: Some(download),
        };
        let error = "measurement-unconfirmed";
        assert_eq!(
            encode_failure("active", error, Some(&confirmed)),
            json!({
                "token": "active", "error": error, "confirmedDownloadMbps": 1.59,
                "downloadBytesSent": 198_750, "downloadBytesReceived": 198_750,
                "downloadDurationMs": 1000.0,
            })
        );

        confirmed.download.as_mut().unwrap().bytes_received = 0;
        assert_eq!(
            encode_failure("active", error, Some(&confirmed))["confirmedDownloadMbps"].as_f64(),
            Some(0.0)
        );
        let empty = json!({"token": "active", "error": error});
        confirmed.download = None;
        assert_eq!(encode_failure("active", error, Some(&confirmed)), empty);
        assert_eq!(encode_failure("active", error, None), empty);
        for rejected in ["unauthorized", "network-changed", "cancelled"] {
            assert_eq!(
                encode_failure("active", rejected, Some(&confirmed)),
                json!({"token": "active", "error": rejected})
            );
        }
    }

    #[test]
    fn result_keeps_independent_sender_durations_and_fractional_rtt() {
        let direction = |micros| PeerSpeedTestDirection {
            bytes_sent: 1024,
            bytes_received: 1024,
            duration: Duration::from_micros(micros),
        };
        let report = PeerMeasurementResult {
            peer_id: 1,
            network_id: 2,
            rtt: Duration::from_micros(375),
            jitter: None,
            upload: Some(direction(125_250)),
            download: Some(direction(896_750)),
        };
        let value = encode_measurement("test", report, None);
        assert!(value.get("limitMbps").is_none());
        assert_eq!(value["uploadDurationMs"].as_f64(), Some(125.25));
        assert_eq!(value["downloadDurationMs"].as_f64(), Some(896.75));
        assert_eq!(value["latencyMs"].as_f64(), Some(0.375));
    }
}
