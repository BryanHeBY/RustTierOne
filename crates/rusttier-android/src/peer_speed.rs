//! Run one Android peer throughput measurement and allow the UI to cancel it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rusttier::{
    MoonEndpoint, MoonSpeedTestTarget, MoonTcpStreams, MoonTransport, NodeHandle,
    PeerSpeedTestError, PeerSpeedTestOptions, PeerSpeedTestResult, PeerSpeedTestSupport,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::bridge::Host;
use super::moons::hex_id;
use super::{moon_paths, wire::Binding};

const RATE: u32 = 2 * 1024 * 1024;

#[derive(Deserialize)]
struct Request {
    token: String,
    peer: String,
    network: String,
    seconds: u32,
    moon: Option<MoonRequest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoonRequest {
    world: String,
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
    request: &MoonRequest,
    (root, network_id, options): (u64, u64, PeerSpeedTestOptions),
) -> Result<(PeerSpeedTestResult, Option<SocketAddr>), PeerSpeedTestError> {
    let invalid = |_| PeerSpeedTestError::InvalidOptions;
    let world = hex_id(&request.world, 16).map_err(invalid)?;
    let endpoint = request
        .endpoint
        .parse::<MoonEndpoint>()
        .map_err(|_| PeerSpeedTestError::InvalidOptions)?;
    let trusted = node.moons().await?.into_iter().any(|moon| {
        moon.id == world
            && moon
                .endpoint_candidates()
                .contains(&(root, endpoint.clone()))
    });
    if !trusted {
        return Err(PeerSpeedTestError::Unavailable);
    }

    let mut addresses = tokio::time::timeout(
        Duration::from_secs(4),
        moon_paths::resolve_addresses(host, binding, &endpoint),
    )
    .await
    .map_err(|_| PeerSpeedTestError::Timeout)?
    .map_err(|_| PeerSpeedTestError::Unavailable)?;
    prioritize_observed(&mut addresses, request.observed_address.as_deref());
    let (address, tcp) = match endpoint.transport() {
        MoonTransport::Udp => (
            *addresses.first().ok_or(PeerSpeedTestError::Unavailable)?,
            None,
        ),
        MoonTransport::Tcp => {
            let connection = async {
                for address in addresses {
                    if let Ok(Ok(stream)) = tokio::time::timeout(
                        Duration::from_secs(2),
                        moon_paths::connect(host, binding, address),
                    )
                    .await
                    {
                        return Some((address, Some(stream)));
                    }
                }
                None
            };
            tokio::time::timeout(Duration::from_secs(6), connection)
                .await
                .map_err(|_| PeerSpeedTestError::Timeout)?
                .ok_or(PeerSpeedTestError::Unavailable)?
        }
    };
    let target = MoonSpeedTestTarget {
        world,
        root,
        address,
        network_id,
    };
    let result = if let Some(tcp) = tcp {
        streams
            .speed_test_moon_path(node, target, Some(tcp), options)
            .await?
    } else {
        let path = rusttier::ResolvedMoonEndpoint::udp_on_socket(world, root, address, binding)
            .ok_or(PeerSpeedTestError::Unavailable)?;
        node.moon_speed_test(path, network_id, options).await?
    };
    Ok((result.measurement, Some(result.endpoint.address)))
}

impl Request {
    fn parse(&self) -> Result<(u64, u64, PeerSpeedTestOptions), PeerSpeedTestError> {
        let (peer, network) = parse_target(&self.peer, &self.network)?;
        let options = PeerSpeedTestOptions {
            duration_ms: self.seconds.saturating_mul(1000),
            max_bytes_per_second: RATE,
            max_bytes_per_direction: RATE.saturating_mul(self.seconds).min(8 * 1024 * 1024),
        };
        options.validate()?;
        Ok((peer, network, options))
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
            let moon_endpoint = tokio::select! {
                biased;
                changed = requests.changed() => {
                    if changed.is_err() { return; }
                    continue;
                }
                result = probe => match result {
                    Ok(PeerSpeedTestSupport::Confirmed { moon_endpoint }) => Some(moon_endpoint),
                    _ => None,
                },
            };
            let report = json!({"kind": "support", "token": request.token,
                "supported": moon_endpoint.is_some(), "moonEndpoint": moon_endpoint.unwrap_or(false)});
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
        PeerSpeedTestError::Timeout => "timeout",
        PeerSpeedTestError::Cancelled => "cancelled",
        PeerSpeedTestError::Runtime(_) => "service",
    }
}

fn encode_measurement(
    token: &str,
    report: PeerSpeedTestResult,
    address: Option<SocketAddr>,
) -> Value {
    json!({
        "token": token,
        "uploadMbps": report.upload.bits_per_second() / 1_000_000.0,
        "downloadMbps": report.download.bits_per_second() / 1_000_000.0,
        "uploadDurationMs": report.upload.duration.as_secs_f64() * 1000.0,
        "downloadDurationMs": report.download.duration.as_secs_f64() * 1000.0,
        "limitMbps": f64::from(RATE) * 8.0 / 1_000_000.0,
        "latencyMs": report.rtt.as_secs_f64() * 1000.0,
        "address": address.map(|address| address.to_string()),
    })
}

pub(super) async fn run(
    host: &Arc<Host>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    mut bindings: watch::Receiver<Arc<Binding>>,
    mut requests: watch::Receiver<String>,
) {
    loop {
        let request = serde_json::from_str::<Request>(&requests.borrow_and_update());
        if let Ok(request) = request {
            let binding = bindings.borrow_and_update().id();
            let measure = async {
                let options = request.parse().map_err(error_code)?;
                if let Some(moon) = &request.moon {
                    measure_moon(host, node, streams, binding, moon, options)
                        .await
                        .map_err(error_code)
                } else {
                    let (peer, network, options) = options;
                    node.peer_speed_test(peer, network, options)
                        .await
                        .map(|report| (report, None))
                        .map_err(error_code)
                }
            };
            let result = tokio::select! {
                biased;
                changed = requests.changed() => {
                    if changed.is_err() { return; }
                    // Dropping the test future cancels the session in the SDK.
                    continue;
                }
                _ = bindings.changed(), if request.moon.is_some() => Err("network-changed"),
                result = measure => result,
            };
            let encoded = match result {
                Ok((report, address)) => encode_measurement(&request.token, report, address),
                Err(error) => json!({"token": request.token, "error": error}),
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
    fn speed_requests_validate_ids_and_cap_payload() {
        let mut request = Request {
            token: "test".to_owned(),
            peer: "aabbccddee".to_owned(),
            network: "aabbccddee000001".to_owned(),
            seconds: 4,
            moon: None,
        };
        let (peer, network, options) = request.parse().unwrap();
        assert_eq!(peer, 0xaabbccddee);
        assert_eq!(network, 0xaabbccddee000001);
        assert_eq!(options.duration_ms, 4_000);
        assert_eq!(options.max_bytes_per_direction, 8 * 1024 * 1024);
        request.seconds = 0;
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
    fn result_keeps_independent_sender_durations_and_fractional_rtt() {
        let direction = |micros| PeerSpeedTestDirection {
            bytes_sent: 1024,
            bytes_received: 1024,
            duration: Duration::from_micros(micros),
        };
        let report = PeerSpeedTestResult {
            peer_id: 1,
            network_id: 2,
            rtt: Duration::from_micros(375),
            upload: direction(125_250),
            download: direction(896_750),
        };
        let value = encode_measurement("test", report, None);
        assert_eq!(value["uploadDurationMs"].as_f64(), Some(125.25));
        assert_eq!(value["downloadDurationMs"].as_f64(), Some(896.75));
        assert_eq!(value["latencyMs"].as_f64(), Some(0.375));
    }
}
