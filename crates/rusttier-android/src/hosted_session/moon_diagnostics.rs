//! Signed Moon probing, qualification grants, and bounded path speed measurements.

use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusttier::{
    MoonDiagnosticError, MoonEndpoint, MoonSpeedTestTarget, MoonTcpStreams, MoonTransport,
    NodeHandle, PeerMeasurementMode, PeerMeasurementObserver, PeerMeasurementResult,
    PeerSpeedTestError, PeerSpeedTestOptions, PeerSpeedTestPhase, PeerSpeedTestSupport,
};
use serde_json::{Value, json};
use tokio::net::TcpSocket;
use tokio::sync::{mpsc, watch};

use super::QUALIFICATION_TTL;
use super::state::HostedSessionHandle;
use crate::hosted_bridge::HostedHost;
use crate::moon_paths::{self, MoonHost};
use crate::moons::hex_id;
use crate::wire::Binding;

pub(super) struct QualificationGrant {
    pub(super) token: i64,
    pub(super) epoch: i64,
    pub(super) binding: i64,
    pub(super) target: MoonTargetKey,
    pub(super) expires_at: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct MoonTargetKey {
    world: String,
    revision: String,
    root: String,
    endpoint: String,
    network: String,
}

impl MoonTargetKey {
    pub(super) fn from_json(value: &Value) -> Option<Self> {
        Some(Self {
            world: value.get("world")?.as_str()?.to_owned(),
            revision: value.get("revision")?.as_str()?.to_owned(),
            root: value.get("root")?.as_str()?.to_owned(),
            endpoint: value.get("endpoint")?.as_str()?.to_owned(),
            network: value.get("network")?.as_str()?.to_owned(),
        })
    }

    pub(super) fn json(&self) -> Value {
        json!({
            "world": self.world,
            "revision": self.revision,
            "root": self.root,
            "endpoint": self.endpoint,
            "network": self.network,
        })
    }

    fn parse(&self) -> Option<(u64, u64, u64, MoonEndpoint, u64)> {
        let world = hex_id(&self.world, 16).ok()?;
        let revision = self.revision.parse::<u64>().ok()?;
        let root = hex_id(&self.root, 10).ok()?;
        let endpoint = self.endpoint.parse::<MoonEndpoint>().ok()?;
        let network = hex_id(&self.network, 16).ok()?;
        Some((world, revision, root, endpoint, network))
    }
}

#[derive(Clone, Debug, PartialEq)]
enum ProbeFailure {
    Connect { state: &'static str, error: Value },
    Probe { state: &'static str },
}

impl ProbeFailure {
    fn state(&self) -> &'static str {
        match self {
            Self::Connect { state, .. } | Self::Probe { state } => state,
        }
    }

    fn into_reply(self, mut reply: Value, binding: i64) -> Value {
        let state = self.state();
        reply["state"] = json!(state);
        reply["terminalReceipt"] = match self {
            Self::Connect { error, .. } => json!({
                "version": 1,
                "binding": binding.to_string(),
                "phase": "connect",
                "reason": "connect-failed",
                "connectError": error,
            }),
            Self::Probe { state } => json!({
                "version": 1,
                "binding": binding.to_string(),
                "phase": "probe",
                "reason": state,
            }),
        };
        reply
    }
}

async fn verify_signed_moon_target(
    node: &NodeHandle,
    target: &MoonTargetKey,
) -> Option<(u64, u64, MoonEndpoint, u64)> {
    let (world, revision, root, endpoint, network) = target.parse()?;
    let moon = node
        .moons()
        .await
        .ok()?
        .into_iter()
        .find(|m| m.id == world)?;
    if moon.timestamp != revision
        || !moon
            .endpoint_candidates()
            .contains(&(root, endpoint.clone()))
    {
        return None;
    }
    Some((world, root, endpoint, network))
}

fn connect_error_json(error: &io::Error) -> Value {
    let kind = match error.kind() {
        io::ErrorKind::ConnectionRefused => "connection-refused",
        io::ErrorKind::ConnectionReset => "connection-reset",
        io::ErrorKind::ConnectionAborted => "connection-aborted",
        io::ErrorKind::NetworkUnreachable => "network-unreachable",
        io::ErrorKind::HostUnreachable => "host-unreachable",
        io::ErrorKind::NotConnected => "not-connected",
        io::ErrorKind::AddrNotAvailable => "address-not-available",
        io::ErrorKind::PermissionDenied => "permission-denied",
        io::ErrorKind::TimedOut => "timed-out",
        _ => "unknown",
    };
    let mut obj = json!({ "kind": kind });
    if let Some(raw) = error.raw_os_error().filter(|code| *code > 0) {
        obj["rawOsError"] = json!(raw);
    }
    obj
}

async fn connect_tcp_with_receipt(
    host: &HostedHost,
    binding: i64,
    address: SocketAddr,
    record_stages: bool,
) -> io::Result<tokio::net::TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if record_stages {
        let bits = host.protect_moon_with_receipt(socket.as_raw_fd(), binding)?;
        if bits & 1 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the Android Moon transport binding is unavailable",
            ));
        }
    } else {
        host.protect_moon(socket.as_raw_fd(), binding)?;
    }
    socket.connect(address).await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_probe_moon(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    target: MoonTargetKey,
    record_stages: bool,
    cancel: &mut watch::Receiver<bool>,
) -> Value {
    let binding = bindings.borrow().id();
    let base = |state: &str| {
        json!({
            "kind": "probe_moon",
            "epoch": epoch.to_string(),
            "token": token.to_string(),
            "target": target.json(),
            "state": state,
        })
    };
    match verified_endpoint(
        handle,
        node,
        streams,
        bindings,
        epoch,
        binding,
        &target,
        record_stages,
        cancel,
    )
    .await
    {
        Ok((_, elapsed)) => {
            let mut reply = base("verified");
            reply["elapsedMs"] = json!(elapsed);
            reply["terminalReceipt"] = json!({
                "version": 1, "binding": binding.to_string(), "phase": "probe", "reason": "verified",
            });
            reply
        }
        Err(failure) => {
            let mut reply = base("unavailable");
            reply["state"] = failure["state"].clone();
            reply["terminalReceipt"] = failure["terminalReceipt"].clone();
            reply
        }
    }
}

// Probe and measurement must agree on root identity, protocol, port and DNS
// candidate. A successful TCP connect alone says nothing about the Moon.
#[allow(clippy::too_many_arguments)]
async fn verified_endpoint(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    binding: i64,
    target: &MoonTargetKey,
    record_stages: bool,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(SocketAddr, u64), Value> {
    let base = |state: &str| {
        json!({"state":state,"terminalReceipt":{
            "version":1,"binding":binding.to_string(),"phase":if state=="dns-failed" {"resolve"} else {"lifecycle"},"reason":state
        }})
    };
    let Some((world, root, endpoint, _network)) = verify_signed_moon_target(node, target).await
    else {
        return Err(base("target-changed"));
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let resolved = tokio::select! {
        biased;
        _ = cancel.changed() => return Err(base("cancelled")),
        res = tokio::time::timeout_at(deadline, moon_paths::resolve_addresses(&handle.host, binding, &endpoint)) => res,
    };
    let addresses = match resolved {
        Ok(Ok(list)) if !list.is_empty() => list,
        _ => return Err(base("dns-failed")),
    };
    let mut last_failure = ProbeFailure::Probe {
        state: "unavailable",
    };
    for address in addresses {
        if handle.management_epoch() != epoch || bindings.borrow().id() != binding {
            return Err(base("retired"));
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        if endpoint.transport() == MoonTransport::Tcp {
            let connected = tokio::select! {
                biased;
                _ = cancel.changed() => return Err(base("cancelled")),
                res = tokio::time::timeout_at(
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(3)),
                    connect_tcp_with_receipt(&handle.host, binding, address, record_stages),
                ) => res,
            };
            let stream = match connected {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    let state = if err.kind() == io::ErrorKind::ConnectionRefused {
                        "refused"
                    } else if err.kind() == io::ErrorKind::TimedOut {
                        "timeout"
                    } else {
                        "unavailable"
                    };
                    last_failure = ProbeFailure::Connect {
                        state,
                        error: connect_error_json(&err),
                    };
                    continue;
                }
                Err(_) => {
                    last_failure = ProbeFailure::Connect {
                        state: "timeout",
                        error: connect_error_json(&io::Error::from(io::ErrorKind::TimedOut)),
                    };
                    continue;
                }
            };
            let probed = tokio::select! {
                biased;
                _ = cancel.changed() => return Err(base("cancelled")),
                res = tokio::time::timeout_at(
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(3)),
                    streams.probe_moon_path(node, world, root, address, Some(stream)),
                ) => res,
            };
            match probed {
                Ok(Ok(elapsed)) => return Ok((address, elapsed)),
                Ok(Err(MoonDiagnosticError::Transport(err)))
                    if err.kind() == io::ErrorKind::ConnectionRefused =>
                {
                    last_failure = ProbeFailure::Probe { state: "refused" };
                }
                Err(_) => {
                    last_failure = ProbeFailure::Probe { state: "timeout" };
                }
                Ok(Err(_)) => {
                    last_failure = ProbeFailure::Probe {
                        state: "unverified",
                    };
                }
            }
        } else {
            let Some(path) =
                rusttier::ResolvedMoonEndpoint::udp_on_socket(world, root, address, binding)
            else {
                last_failure = ProbeFailure::Probe {
                    state: "unavailable",
                };
                continue;
            };
            let probed = tokio::select! {
                biased;
                _ = cancel.changed() => return Err(base("cancelled")),
                res = tokio::time::timeout_at(
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(3)),
                    node.probe_moon_path(path),
                ) => res,
            };
            match probed {
                Ok(Ok(elapsed)) => return Ok((address, elapsed)),
                Err(_) => {
                    last_failure = ProbeFailure::Probe { state: "timeout" };
                }
                Ok(Err(_)) => {
                    last_failure = ProbeFailure::Probe {
                        state: "unavailable",
                    };
                }
            }
        }
    }
    Err(last_failure.into_reply(base("unavailable"), binding))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_qualify_moon(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    target: MoonTargetKey,
    cancel: &mut watch::Receiver<bool>,
) -> Value {
    let binding = bindings.borrow().id();
    let base = |state: &str| {
        json!({
            "kind": "qualify_moon_speed",
            "epoch": epoch.to_string(),
            "token": token.to_string(),
            "target": target.json(),
            "state": state,
            "terminalReceipt": {
                "version": 1,
                "binding": binding.to_string(),
                "phase": "qualification",
                "reason": state,
            },
        })
    };
    let Some((_world, root, _endpoint, network)) = verify_signed_moon_target(node, &target).await
    else {
        return base("target-changed");
    };
    let support = tokio::select! {
        biased;
        _ = cancel.changed() => return base("cancelled"),
        res = node.peer_speed_test_support(root, network) => res,
    };
    match support {
        Ok(PeerSpeedTestSupport::Confirmed { moon_endpoint }) => {
            if !moon_endpoint {
                return base("qualification-required");
            }
            if handle.management_epoch() != epoch || bindings.borrow().id() != binding {
                return base("retired");
            }
            {
                let mut state = handle.state.lock().unwrap();
                let now = Instant::now();
                state
                    .qualifications
                    .retain(|_, grant| grant.expires_at > now);
                state.qualifications.insert(
                    token,
                    QualificationGrant {
                        token,
                        epoch,
                        binding,
                        target: target.clone(),
                        expires_at: now + QUALIFICATION_TTL,
                    },
                );
            }
            let mut reply = base("confirmed");
            reply["qualification"] = json!(token.to_string());
            reply["moonEndpoint"] = json!(true);
            reply
        }
        Ok(PeerSpeedTestSupport::Unconfirmed) => base("unconfirmed"),
        Err(PeerSpeedTestError::Unauthorized) => base("unauthorized"),
        Err(PeerSpeedTestError::Busy) => base("busy"),
        Err(PeerSpeedTestError::Timeout) => base("timeout"),
        Err(_) => base("unavailable"),
    }
}

fn encode_direction(direction: rusttier::PeerSpeedTestDirection, sender_reported: bool) -> Value {
    json!({
        "bytesReceived": direction.bytes_received,
        "bytesSent": sender_reported.then_some(direction.bytes_sent),
        "durationMs": direction.duration.as_secs_f64() * 1000.0,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_measure_moon(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    streams: &MoonTcpStreams,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    target: MoonTargetKey,
    qualification: i64,
    duration_ms: u32,
    mode: PeerMeasurementMode,
    record_stages: bool,
    live_progress: bool,
    cancel: &mut watch::Receiver<bool>,
) -> Value {
    let binding = bindings.borrow().id();
    let base = |state: &str, phase: &str, connect_err: Option<Value>| {
        let mut receipt = json!({
            "version": 1,
            "binding": binding.to_string(),
            "phase": phase,
            "reason": if connect_err.is_some() { "connect-failed" } else { state },
        });
        if let Some(err) = connect_err {
            receipt["connectError"] = err;
        }
        json!({
            "kind": "measure_moon_speed",
            "epoch": epoch.to_string(),
            "token": token.to_string(),
            "target": target.json(),
            "state": state,
            "terminalReceipt": receipt,
        })
    };
    let grant_valid = {
        let mut state = handle.state.lock().unwrap();
        let now = Instant::now();
        state
            .qualifications
            .retain(|_, grant| grant.expires_at > now);
        state
            .qualifications
            .remove(&qualification)
            .is_some_and(|g| {
                g.token == qualification
                    && g.epoch == epoch
                    && g.binding == binding
                    && g.target == target
                    && g.expires_at > now
            })
    };
    if !grant_valid {
        return base("qualification-required", "qualification", None);
    }
    let Ok(options) = PeerSpeedTestOptions::unpaced(duration_ms).validate_measurement() else {
        return base("unavailable", "measurement", None);
    };
    let Some((world, root, endpoint, network)) = verify_signed_moon_target(node, &target).await
    else {
        return base("target-changed", "lifecycle", None);
    };
    let transport_name = match endpoint.transport() {
        MoonTransport::Tcp => "tcp",
        MoonTransport::Udp => "udp",
    };
    let (address, _) = match verified_endpoint(
        handle,
        node,
        streams,
        bindings,
        epoch,
        binding,
        &target,
        record_stages,
        cancel,
    )
    .await
    {
        Ok(found) => found,
        Err(failure) => {
            let mut reply = base("unavailable", "probe", None);
            reply["state"] = failure["state"].clone();
            reply["terminalReceipt"] = failure["terminalReceipt"].clone();
            return reply;
        }
    };
    if bindings.borrow().id() != binding || verify_signed_moon_target(node, &target).await.is_none()
    {
        return base("target-changed", "lifecycle", None);
    }
    let tcp_stream = if endpoint.transport() == MoonTransport::Tcp {
        match tokio::time::timeout(
            Duration::from_secs(3),
            connect_tcp_with_receipt(&handle.host, binding, address, record_stages),
        )
        .await
        {
            Ok(Ok(stream)) => Some(stream),
            Ok(Err(err)) => return base("unavailable", "connect", Some(connect_error_json(&err))),
            Err(_) => return base("timeout", "connect", None),
        }
    } else {
        None
    };
    let speed_target = MoonSpeedTestTarget {
        world,
        root,
        address,
        network_id: network,
    };
    observe_measurement(
        handle,
        node,
        bindings,
        epoch,
        token,
        binding,
        Some(&target),
        transport_name,
        mode,
        live_progress,
        cancel,
        base,
        |observer| async move {
            if let Some(stream) = tcp_stream {
                streams
                    .measurement_moon_path_with_observer(
                        node,
                        speed_target,
                        Some(stream),
                        options,
                        mode,
                        observer,
                    )
                    .await
            } else {
                let path =
                    rusttier::ResolvedMoonEndpoint::udp_on_socket(world, root, address, binding)
                        .ok_or(PeerSpeedTestError::Unavailable)?;
                node.moon_measurement_with_observer(path, network, options, mode, observer)
                    .await
            }
            .map(|report| report.measurement)
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_peer(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    request: &Value,
    cancel: &mut watch::Receiver<bool>,
) -> Option<Value> {
    let kind = request["kind"].as_str()?;
    let peer = hex_id(request["peer"].as_str()?, 10).ok()?;
    let network = hex_id(request["network"].as_str()?, 16).ok()?;
    let binding = bindings.borrow().id();
    let base = |state: &str, phase: &str, _: Option<Value>| {
        json!({
            "kind":kind, "token":token.to_string(), "epoch":epoch.to_string(),
            "peer":format!("{peer:010x}"), "network":format!("{network:016x}"), "state":state,
            "terminalReceipt":{"version":1,"phase":phase,"reason":state,"binding":binding.to_string()},
        })
    };
    if kind == "request_peer_ips" {
        let state = match node.request_peer_network_credentials(peer, network).await {
            Ok(true) => "requested",
            Ok(false) => "unconfirmed",
            Err(_) => "unavailable",
        };
        return Some(base(state, "credentials", None));
    }
    // Even after a previous capability query, recheck the authenticated
    // responder on this network before committing measurement traffic.
    let moon_endpoint = match node.peer_speed_test_support(peer, network).await {
        Ok(PeerSpeedTestSupport::Confirmed { moon_endpoint }) => moon_endpoint,
        Ok(PeerSpeedTestSupport::Unconfirmed) => {
            return Some(base("unconfirmed", "qualification", None));
        }
        Err(error) => return Some(base(error_state(&error), "qualification", None)),
    };
    if kind == "qualify_peer_speed" {
        let mut reply = base("confirmed", "qualification", None);
        reply["moonEndpoint"] = json!(moon_endpoint);
        return Some(reply);
    }
    let duration = u32::try_from(request["durationMs"].as_u64()?).ok()?;
    let options = PeerSpeedTestOptions::unpaced(duration)
        .validate_measurement()
        .ok()?;
    let mode = match request["mode"].as_str()? {
        "upload" => PeerMeasurementMode::Upload,
        "download" => PeerMeasurementMode::Download,
        "both" => PeerMeasurementMode::Both,
        _ => return None,
    };
    Some(
        observe_measurement(
            handle,
            node,
            bindings,
            epoch,
            token,
            binding,
            None,
            "peer",
            mode,
            request["liveProgress"] == 1,
            cancel,
            base,
            |observer| node.peer_measurement_with_observer(peer, network, options, mode, observer),
        )
        .await,
    )
}

fn error_state(error: &PeerSpeedTestError) -> &'static str {
    match error {
        PeerSpeedTestError::Unauthorized => "unauthorized",
        PeerSpeedTestError::Busy => "busy",
        PeerSpeedTestError::MeasurementUnconfirmed => "measurement-unconfirmed",
        PeerSpeedTestError::Timeout => "timeout",
        PeerSpeedTestError::Cancelled => "cancelled",
        PeerSpeedTestError::InvalidOptions
        | PeerSpeedTestError::Unavailable
        | PeerSpeedTestError::Runtime(_) => "unavailable",
    }
}

/// Ordinary peers and fixed Moon paths share the same terminal accounting.
/// Live upload is submitted traffic. Only the receiver confirms goodput.
#[allow(clippy::too_many_arguments)]
async fn observe_measurement<
    F: Future<Output = Result<PeerMeasurementResult, PeerSpeedTestError>>,
>(
    handle: &Arc<HostedSessionHandle>,
    node: &NodeHandle,
    bindings: &watch::Receiver<Arc<Binding>>,
    epoch: i64,
    token: i64,
    binding: i64,
    target: Option<&MoonTargetKey>,
    transport_name: &str,
    mode: PeerMeasurementMode,
    live_progress: bool,
    cancel: &mut watch::Receiver<bool>,
    base: impl Fn(&str, &str, Option<Value>) -> Value,
    start: impl FnOnce(PeerMeasurementObserver) -> F,
) -> Value {
    if handle.management_epoch() != epoch || bindings.borrow().id() != binding {
        return base("retired", "lifecycle", None);
    }
    let (progress_tx, mut progress_rx) = mpsc::channel(16);
    let (confirmed_tx, confirmed_rx) = watch::channel::<Option<PeerMeasurementResult>>(None);
    let observer = PeerMeasurementObserver {
        progress: live_progress.then_some(progress_tx),
        confirmed: Some(confirmed_tx),
    };
    let measure = start(observer);
    tokio::pin!(measure);
    let mut seq = 0u64;
    let mut last_phase_order = 0u8;
    let mut last_elapsed = 0.0f64;
    let mut binding_watch = bindings.clone();
    binding_watch.borrow_and_update();
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.changed() => break Err(PeerSpeedTestError::Cancelled),
            _ = binding_watch.changed() => return base("retired", "lifecycle", None),
            Some(sample) = progress_rx.recv(), if live_progress => {
                if handle.management_epoch() != epoch || bindings.borrow().id() != binding {
                    continue;
                }
                let (phase_name, phase_order, source_name) = match sample.phase {
                    PeerSpeedTestPhase::Latency => ("latency", 0u8, None),
                    PeerSpeedTestPhase::Download => ("download", 1u8, Some("local-unique-received")),
                    PeerSpeedTestPhase::Upload => ("upload", 2u8, Some("local-submitted")),
                };
                let elapsed_ms = sample.elapsed.as_secs_f64() * 1000.0;
                if phase_order < last_phase_order || (phase_order == last_phase_order && elapsed_ms < last_elapsed) {
                    continue;
                }
                last_phase_order = phase_order;
                last_elapsed = elapsed_ms;
                seq += 1;
                let mut event = json!({
                    "kind": if target.is_some() { "moon_speed_progress" } else { "peer_speed_progress" },
                    "version": 1,
                    "epoch": epoch.to_string(),
                    "binding": binding.to_string(),
                    "token": token.to_string(),
                    "transport": transport_name,
                    "phase": phase_name,
                    "sequence": seq,
                    "elapsedMs": elapsed_ms,
                });
                if let Some(bps) = sample.bits_per_second {
                    event["mbps"] = json!(bps / 1_000_000.0);
                    if let Some(src) = source_name {
                        event["sampleSource"] = json!(src);
                    }
                }
                if let Some(rtt) = sample.rtt {
                    event["latencyMs"] = json!(rtt.as_secs_f64() * 1000.0);
                }
                if let Some(loaded) = sample.loaded_rtt {
                    event["loadedLatencyMs"] = json!(loaded.as_secs_f64() * 1000.0);
                }
                if let Some(jitter) = sample.jitter {
                    event["jitterMs"] = json!(jitter.as_secs_f64() * 1000.0);
                }
                let _ = handle.host.publish_management(&event.to_string());
            }
            res = &mut measure => break res,
        }
    };

    match result {
        Ok(m) => {
            let mut reply = base("complete", "measurement", None);
            if let Some(upload) = m.upload {
                reply["upload"] = encode_direction(upload, true);
            }
            if let Some(download) = m.download {
                reply["download"] = encode_direction(download, transport_name != "tcp");
            }
            reply["latencyMs"] = json!(m.rtt.as_secs_f64() * 1000.0);
            if let Some(jitter) = m.jitter {
                reply["jitterMs"] = json!(jitter.as_secs_f64() * 1000.0);
            }
            reply
        }
        Err(error) => {
            let state_name = error_state(&error);
            let mut reply = base(state_name, "measurement", None);
            if mode == PeerMeasurementMode::Both
                && matches!(
                    state_name,
                    "timeout" | "unavailable" | "measurement-unconfirmed"
                )
                && handle.management_epoch() == epoch
                && bindings.borrow().id() == binding
                && match target {
                    Some(t) => verify_signed_moon_target(node, t).await.is_some(),
                    None => true,
                }
                && let Some(confirmed) = confirmed_rx.borrow().as_ref()
                && let Some(download) = confirmed.download
            {
                let mut partial = encode_direction(download, transport_name != "tcp");
                partial["version"] = json!(1);
                reply["confirmedDownload"] = partial;
            }
            reply
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_download_preserves_unknown_sender_even_for_an_empty_window() {
        let measurement = rusttier::PeerSpeedTestDirection {
            bytes_sent: 0,
            bytes_received: 0,
            duration: Duration::from_millis(2000),
        };
        assert!(encode_direction(measurement, false)["bytesSent"].is_null());
        assert_eq!(encode_direction(measurement, true)["bytesSent"], 0);
        let measured = encode_direction(
            rusttier::PeerSpeedTestDirection {
                bytes_received: 13,
                ..measurement
            },
            false,
        );
        assert_eq!(measured["bytesReceived"], 13);
        assert_eq!(measured["durationMs"], 2000.0);
    }

    #[test]
    fn probe_failure_overwrites_previous_address_error_atomically() {
        let base = || json!({ "kind": "probe_moon" });

        // addr1: connection refused -> addr2: connect timeout
        let mut last = ProbeFailure::Connect {
            state: "refused",
            error: connect_error_json(&io::Error::from_raw_os_error(libc::ECONNREFUSED)),
        };
        assert!(matches!(
            last,
            ProbeFailure::Connect {
                state: "refused",
                ..
            }
        ));
        last = ProbeFailure::Connect {
            state: "timeout",
            error: connect_error_json(&io::Error::from(io::ErrorKind::TimedOut)),
        };
        let reply = last.into_reply(base(), 7);
        assert_eq!(reply["state"], "timeout");
        assert_eq!(reply["terminalReceipt"]["phase"], "connect");
        assert_eq!(reply["terminalReceipt"]["reason"], "connect-failed");
        assert_eq!(
            reply["terminalReceipt"]["connectError"]["kind"],
            "timed-out"
        );
        assert!(
            reply["terminalReceipt"]["connectError"]
                .get("rawOsError")
                .is_none()
        );

        // addr1: connection refused -> addr2: TCP connects, probe unverified
        let last = ProbeFailure::Probe {
            state: "unverified",
        };
        let reply = last.into_reply(base(), 7);
        assert_eq!(reply["state"], "unverified");
        assert_eq!(reply["terminalReceipt"]["phase"], "probe");
        assert_eq!(reply["terminalReceipt"]["reason"], "unverified");
        assert!(reply["terminalReceipt"].get("connectError").is_none());
    }
}
