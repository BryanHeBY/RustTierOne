//! Drive both test endpoints through loss, duplication, cancellation and revocation.

use super::train::SECOND;
use super::*;

const CLIENT: u64 = 0x12345;
const SERVER: u64 = 0x99999;
const NETWORK: u64 = 0x0123_4567_89ab_cdef;

struct TestLink {
    peer: u64,
    authorized: bool,
    outgoing: Vec<Vec<u8>>,
    routes: Vec<Route>,
    reject_complete: usize,
    block_upload_done: bool,
    block_bulk: bool,
}

impl TestLink {
    fn new(peer: u64) -> Self {
        Self {
            peer,
            authorized: true,
            outgoing: Vec::new(),
            routes: Vec::new(),
            reject_complete: 0,
            block_upload_done: false,
            block_bulk: false,
        }
    }
}

impl Link for TestLink {
    fn bulk_ready(&self) -> bool {
        !self.block_bulk
    }

    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        Ok(self.authorized && peer == self.peer && network == NETWORK)
    }

    fn send(&mut self, peer: u64, route: Route, payload: &[u8]) -> Result<bool, RuntimeError> {
        assert_eq!(peer, self.peer);
        if self.reject_complete > 0 && message(payload) == Message::Complete {
            self.reject_complete -= 1;
            return Ok(false);
        }
        if self.block_upload_done && matches!(message(payload), Message::UploadDone(_)) {
            return Ok(false);
        }
        self.outgoing.push(payload.to_vec());
        self.routes.push(route);
        Ok(true)
    }
}

fn options() -> PeerSpeedTestOptions {
    PeerSpeedTestOptions {
        duration_ms: 500,
        max_bytes_per_second: 32 * 1024,
        max_bytes_per_direction: 10 * 1024,
    }
}

fn message(payload: &[u8]) -> Message {
    Message::decode(payload).unwrap().1
}

fn step(
    now: Instant,
    client: &mut Engine,
    client_wire: &mut TestLink,
    server: &mut Engine,
    server_wire: &mut TestLink,
) {
    step_interop(now, client, client_wire, server, server_wire, false);
}

fn step_interop(
    now: Instant,
    client: &mut Engine,
    client_wire: &mut TestLink,
    server: &mut Engine,
    server_wire: &mut TestLink,
    legacy_peer: bool,
) {
    for payload in std::mem::take(&mut client_wire.outgoing) {
        if legacy_peer
            && matches!(
                message(&payload),
                Message::LatencyProbe(_) | Message::OpenReversed(_)
            )
        {
            continue; // Legacy v2 recognizes no optional RTT tags.
        }
        if message(&payload) != Message::Upload(3) {
            server.receive_from(server_wire, CLIENT, Route::Peer, &payload, now);
        }
        if message(&payload) == Message::Upload(4) {
            // Matching authenticated duplicates must never increase throughput.
            server.receive_from(server_wire, CLIENT, Route::Peer, &payload, now);
        }
    }
    for payload in std::mem::take(&mut server_wire.outgoing) {
        if !matches!(message(&payload), Message::Download(2 | 3)) {
            client.receive_from(client_wire, SERVER, Route::Peer, &payload, now);
        }
    }
    client.tick(client_wire, now);
    server.tick(server_wire, now);
}

#[test]
fn measures_two_directions_with_loss_duplicates_and_strict_volume_limits() {
    let mut client = Engine::default();
    let mut server = Engine::default();
    let mut client_wire = TestLink::new(SERVER);
    let mut server_wire = TestLink::new(CLIENT);
    let start = Instant::now();
    let (reply, mut result) = tokio::sync::oneshot::channel();
    let (progress, mut samples) = tokio::sync::mpsc::channel(16);
    client.start(
        &mut client_wire,
        SERVER,
        NETWORK,
        options(),
        (reply, Some(progress)),
        start,
    );

    // Drop the initial Challenge response to check retransmission without amplification.
    let open = std::mem::take(&mut client_wire.outgoing).pop().unwrap();
    server.receive_from(&mut server_wire, CLIENT, Route::Peer, &open, start + TICK);
    assert!(matches!(
        message(&server_wire.outgoing.pop().unwrap()),
        Message::ChallengeReversed(_)
    ));

    for tick in 1..300 {
        step(
            start + TICK * tick,
            &mut client,
            &mut client_wire,
            &mut server,
            &mut server_wire,
        );
        if !client.active() && !server.active() {
            break;
        }
    }
    let result = result.try_recv().unwrap().unwrap();
    assert_eq!(result.peer_id, SERVER);
    assert_eq!(result.network_id, NETWORK);
    assert!(result.rtt >= PLAN_RETRY);
    assert_eq!(result.upload.bytes_sent, 10 * 1024);
    assert_eq!(result.upload.bytes_received, 9 * 1024);
    assert_eq!(result.download.bytes_sent, 10 * 1024);
    assert_eq!(result.download.bytes_received, 8 * 1024);
    assert_eq!(result.upload.duration, Duration::from_millis(320));
    assert_eq!(result.download.duration, Duration::from_millis(320));
    assert_eq!(result.download.bits_per_second(), 8_192.0 * 8.0 / 0.32);
    assert!(!server.active());

    let samples: Vec<_> = std::iter::from_fn(|| samples.try_recv().ok()).collect();
    assert_eq!(samples[0].phase, PeerSpeedTestPhase::Latency);
    assert_eq!(samples[0].rtt, Some(result.rtt));
    assert_eq!(samples[0].bits_per_second, None);
    for phase in [PeerSpeedTestPhase::Upload, PeerSpeedTestPhase::Download] {
        let observed: Vec<_> = samples
            .iter()
            .filter(|sample| sample.phase == phase)
            .collect();
        assert_eq!(observed[0].elapsed, Duration::ZERO);
        assert_eq!(observed[0].bits_per_second, None);
        assert!(
            observed
                .iter()
                .skip(1)
                .any(|sample| sample.bits_per_second.is_some_and(|rate| rate > 0.0))
        );
        let rates: Vec<_> = observed
            .iter()
            .filter(|sample| sample.bits_per_second.is_some())
            .collect();
        assert!(
            rates
                .windows(2)
                .all(|pair| pair[0].elapsed < pair[1].elapsed)
        );
    }
}

#[test]
fn optional_loaded_latency_is_measured_and_legacy_peer_still_completes() {
    let mut reports = Vec::new();
    for legacy_peer in [false, true] {
        let mut client = Engine::default();
        let mut server = Engine::default();
        let mut cw = TestLink::new(SERVER);
        let mut sw = TestLink::new(CLIENT);
        let start = Instant::now();
        let (reply, mut result) = tokio::sync::oneshot::channel();
        let (progress, mut samples) = tokio::sync::mpsc::channel(64);
        let load = PeerSpeedTestOptions {
            max_bytes_per_second: 32 * 1024,
            ..PeerSpeedTestOptions::default()
        }
        .with_duration_ms(1_500);
        client.start(
            &mut cw,
            SERVER,
            NETWORK,
            load,
            (reply, Some(progress)),
            start,
        );
        // Lose the first proposal entirely. A modern peer still sees the second
        // proposal before compatibility fallback; a legacy peer ignores both.
        assert!(matches!(
            message(&cw.outgoing.pop().unwrap()),
            Message::OpenReversed(_)
        ));
        for tick in 1..600 {
            step_interop(
                start + TICK * tick,
                &mut client,
                &mut cw,
                &mut server,
                &mut sw,
                legacy_peer,
            );
        }
        let result = result.try_recv().unwrap().unwrap();
        reports.push((result.upload, result.download));
        let samples: Vec<_> = std::iter::from_fn(|| samples.try_recv().ok()).collect();
        let mut phases: Vec<_> = samples.iter().map(|sample| sample.phase).collect();
        phases.dedup();
        use PeerSpeedTestPhase::{Download, Latency, Upload};
        if legacy_peer {
            assert_eq!(phases, [Latency, Upload, Download]);
            assert!(samples.iter().all(|sample| sample.jitter.is_none()));
        } else {
            assert_eq!(phases, [Latency, Download, Upload]);
            assert!(
                samples
                    .iter()
                    .any(|sample| sample.phase == Latency && sample.jitter == Some(Duration::ZERO))
            );
        }
        let active: Vec<_> = samples
            .iter()
            .filter(|sample| sample.bits_per_second.is_none() && sample.loaded_rtt.is_some())
            .collect();
        if legacy_peer {
            assert!(active.is_empty());
        } else {
            for phase in [PeerSpeedTestPhase::Upload, PeerSpeedTestPhase::Download] {
                assert!(
                    active
                        .iter()
                        .any(|sample| sample.phase == phase && sample.loaded_rtt == Some(TICK))
                );
            }
            assert!(active.len() <= 4);
        }
    }
    assert_eq!(reports[0], reports[1]);
}

#[test]
fn undrained_progress_does_not_stall_the_measurement() {
    let mut client = Engine::default();
    let mut server = Engine::default();
    let mut cw = TestLink::new(SERVER);
    let mut sw = TestLink::new(CLIENT);
    let start = Instant::now();
    let (reply, mut result) = tokio::sync::oneshot::channel();
    let (progress, mut samples) = tokio::sync::mpsc::channel(1);
    client.start(
        &mut cw,
        SERVER,
        NETWORK,
        options(),
        (reply, Some(progress)),
        start,
    );
    for tick in 1..200 {
        step(
            start + TICK * tick,
            &mut client,
            &mut cw,
            &mut server,
            &mut sw,
        );
    }
    assert!(result.try_recv().unwrap().is_ok());
    assert_eq!(
        samples.try_recv().unwrap().phase,
        PeerSpeedTestPhase::Latency
    );
    assert!(samples.try_recv().is_err());
}

#[test]
fn responder_disabled_at_start_still_allows_outgoing_tests() {
    let mut local = Engine::with_respondent(false);
    let mut remote = Engine::default();
    let mut local_wire = TestLink::new(SERVER);
    let mut remote_wire = TestLink::new(CLIENT);
    let start = Instant::now();
    let (reply, _ignored) = tokio::sync::oneshot::channel();
    remote.start(
        &mut remote_wire,
        CLIENT,
        NETWORK,
        options(),
        (reply, None),
        start,
    );
    let open = remote_wire.outgoing.pop().unwrap();
    local.receive_from(&mut local_wire, SERVER, Route::Peer, &open, start);
    assert!(local_wire.outgoing.is_empty());
    assert!(!local.active());

    let (reply, _result) = tokio::sync::oneshot::channel();
    local.start(
        &mut local_wire,
        SERVER,
        NETWORK,
        options(),
        (reply, None),
        start,
    );
    assert!(local.active());
    assert!(matches!(
        message(&local_wire.outgoing[0]),
        Message::Open(_) | Message::OpenReversed(_)
    ));
}

#[test]
fn responder_rejects_unproven_or_unauthorized_requests_without_amplification() {
    let mut server = Engine::default();
    let mut wire = TestLink::new(CLIENT);
    let start = Instant::now();
    let key = Key {
        session: 18,
        network: NETWORK,
    };
    let pattern = [0; PAYLOAD_BYTES];
    let open = Message::Open(options()).encode(key, &pattern);

    wire.authorized = false;
    server.receive_from(&mut wire, CLIENT, Route::Peer, &open, start);
    assert!(!server.active());
    assert!(wire.outgoing.is_empty());

    wire.authorized = true;
    let start = start + ADMISSION_INTERVAL;
    server.receive_from(&mut wire, CLIENT, Route::Peer, &open, start);
    let challenge = wire.outgoing.pop().unwrap();
    let Message::Challenge(expected) = message(&challenge) else {
        panic!("expected a challenge");
    };
    assert!(challenge.len() <= open.len());
    for unread in [
        Message::Confirm(expected ^ 1),
        Message::UploadDone(TrainReport::default()),
        Message::StartDownload,
    ] {
        server.receive_from(
            &mut wire,
            CLIENT,
            Route::Peer,
            &unread.encode(key, &pattern),
            start,
        );
    }
    server.tick(&mut wire, start + HANDSHAKE);
    assert!(!server.active());
    assert!(wire.outgoing.is_empty());
}

#[test]
fn drops_an_abandoned_test_and_enforces_authorization_before_supported_download() {
    let mut client = Engine::default();
    let mut server = Engine::default();
    let mut client_wire = TestLink::new(SERVER);
    let mut server_wire = TestLink::new(CLIENT);
    let start = Instant::now();
    let (reply, result) = tokio::sync::oneshot::channel();
    client.start(
        &mut client_wire,
        SERVER,
        NETWORK,
        options(),
        (reply, None),
        start,
    );
    for tick in 1..10 {
        step(
            start + TICK * tick,
            &mut client,
            &mut client_wire,
            &mut server,
            &mut server_wire,
        );
    }
    drop(result);
    step(
        start + TICK * 10,
        &mut client,
        &mut client_wire,
        &mut server,
        &mut server_wire,
    );
    step(
        start + TICK * 11,
        &mut client,
        &mut client_wire,
        &mut server,
        &mut server_wire,
    );
    assert!(!client.active());
    assert!(!server.active());

    let start = start + TICK * 11 + COOLDOWN;
    let (reply, mut result) = tokio::sync::oneshot::channel();
    client.start(
        &mut client_wire,
        SERVER,
        NETWORK,
        options(),
        (reply, None),
        start,
    );
    let mut saw_download_request = false;
    for tick in 1..200 {
        if client_wire
            .outgoing
            .iter()
            .any(|bytes| message(bytes) == Message::StartDownload)
        {
            saw_download_request = true;
            server_wire.authorized = false;
        }
        step(
            start + TICK * tick,
            &mut client,
            &mut client_wire,
            &mut server,
            &mut server_wire,
        );
        assert!(
            !server_wire
                .outgoing
                .iter()
                .any(|bytes| matches!(message(bytes), Message::Download(_)))
        );
    }
    assert!(saw_download_request);
    assert!(matches!(
        result.try_recv().unwrap(),
        Err(PeerSpeedTestError::Cancelled)
    ));
}

#[test]
fn paces_send_bursts_and_rejects_excessive_options() {
    assert!(
        PeerSpeedTestOptions {
            max_bytes_per_second: 16 * 1024 * 1024,
            ..options()
        }
        .validate()
        .is_err()
    );

    let start = Instant::now();
    let mut train = SendTrain::new(start);
    let options = PeerSpeedTestOptions {
        max_bytes_per_direction: 1024 * 1024,
        ..options()
    };
    for ticks in 1..options.duration_ms / TICK.as_millis() as u32 {
        let now = start + TICK * ticks;
        train.send(options, now, |_| Ok(true)).unwrap();
        let sent_bytes = u128::from(train.sent) * PAYLOAD_BYTES as u128;
        assert!(
            sent_bytes * SECOND
                <= u128::from(options.max_bytes_per_second) * (now - start).as_nanos()
        );
    }
    assert_eq!(
        train
            .send(options, start + options.duration(), |_| unreachable!())
            .unwrap(),
        Some(TrainReport {
            sent: 15,
            elapsed_us: 470_000
        })
    );
}

#[test]
fn rejects_remote_durations_outside_observed_time_and_pacing_limits() {
    let start = Instant::now();
    let options = options();
    let mut train = ReceiveTrain::new(options, start);
    for report in [
        TrainReport {
            sent: 5,
            elapsed_us: 100_000,
        },
        TrainReport {
            sent: 1,
            elapsed_us: 501_000,
        },
        TrainReport {
            sent: 1,
            elapsed_us: 400_000,
        },
        TrainReport {
            sent: 0,
            elapsed_us: 350_000,
        },
    ] {
        train.finish(report, options, start + Duration::from_millis(350));
    }
    assert!(train.result(start + Duration::from_secs(1)).is_none());
    let valid = TrainReport {
        sent: 5,
        elapsed_us: 200_000,
    };
    train.receive(0);
    train.finish(valid, options, start + Duration::from_millis(350));
    assert_eq!(
        train.result(start + Duration::from_secs(1)),
        Some((valid, 1))
    );
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_test_binds_only_authenticated_packets_from_the_selected_port_and_socket() {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let start = Instant::now();
    let canonical = "192.0.2.9:4567".parse().unwrap();
    for selected_socket in [None, Some(17), Some(crate::moon_tcp::FIRST_STREAM_SOCKET)] {
        let endpoint = match selected_socket {
            Some(socket) if socket >= crate::moon_tcp::FIRST_STREAM_SOCKET => {
                ResolvedMoonEndpoint::stream(3, SERVER, canonical, socket).unwrap()
            }
            Some(socket) => {
                ResolvedMoonEndpoint::udp_on_socket(3, SERVER, canonical, socket).unwrap()
            }
            None => ResolvedMoonEndpoint::udp(3, SERVER, canonical),
        };
        let mut client = Engine::default();
        let mut wire = TestLink::new(SERVER);
        let (reply, _result) = tokio::sync::oneshot::channel();
        let (progress, mut samples) = tokio::sync::mpsc::channel(16);
        client.start_moon(
            &mut wire,
            endpoint,
            NETWORK,
            options(),
            (reply, Some(progress)),
            start,
        );
        let (key, _) = Message::decode(&wire.outgoing.pop().unwrap()).unwrap();
        assert!(matches!(
            wire.routes.pop(),
            Some(Route::Moon { endpoint: sent_to, socket })
                if sent_to == endpoint && socket == selected_socket
        ));
        let pattern = [0; PAYLOAD_BYTES];
        let challenge = Message::Challenge(39).encode(key, &pattern);
        let actual = DirectUserMessagePath {
            origin: NodeId(SERVER),
            socket: selected_socket.unwrap_or(17),
            remote: canonical,
        };
        let wrong_port = DirectUserMessagePath {
            remote: "192.0.2.9:4568".parse().unwrap(),
            ..actual
        };
        client.receive(&mut wire, NodeId(SERVER), &challenge, start + TICK);
        client.receive_direct(&mut wire, wrong_port, &challenge, start + TICK);
        if selected_socket.is_some() {
            client.receive_direct(
                &mut wire,
                DirectUserMessagePath {
                    socket: actual.socket + 1,
                    ..actual
                },
                &challenge,
                start + TICK,
            );
        }
        client.tick(&mut wire, start + TICK);
        assert!(wire.outgoing.is_empty());
        assert!(samples.try_recv().is_err());

        client.receive_direct(&mut wire, actual, &challenge, start + TICK * 2);
        client.tick(&mut wire, start + TICK * 2);
        let ping = samples.try_recv().unwrap();
        assert_eq!(ping.phase, PeerSpeedTestPhase::Latency);
        assert_eq!(ping.rtt, Some(TICK * 2));
        assert_eq!(message(&wire.outgoing.pop().unwrap()), Message::Confirm(39));
        assert!(matches!(
            wire.routes.pop(),
            Some(Route::Moon { endpoint: sent_to, socket: Some(bound) })
                if sent_to == endpoint && bound == actual.socket
        ));
        let ready = Message::Ready.encode(key, &pattern);
        client.receive_direct(
            &mut wire,
            DirectUserMessagePath {
                socket: actual.socket + 1,
                ..actual
            },
            &ready,
            start + TICK * 3,
        );
        client.tick(&mut wire, start + TICK * 8);
        assert!(wire.outgoing.is_empty());
        client.receive_direct(&mut wire, actual, &ready, start + TICK * 9);
        client.tick(&mut wire, start + TICK * 13);
        let upload = samples.try_recv().unwrap();
        assert_eq!(upload.phase, PeerSpeedTestPhase::Upload);
        assert_eq!(upload.bits_per_second, None);
        assert_eq!(message(&wire.outgoing.pop().unwrap()), Message::Upload(0));
        assert!(
            matches!(wire.routes.pop(), Some(Route::Moon { socket: Some(bound), .. }) if bound == actual.socket)
        );
        let now = start + TICK * 9 + FIRST_LATENCY_SAMPLE;
        client.tick(&mut wire, now);
        let probe = wire
            .outgoing
            .iter()
            .find_map(|packet| match message(packet) {
                Message::LatencyProbe(nonce) => Some(nonce),
                _ => None,
            })
            .expect("upload probe");
        while samples.try_recv().is_ok() {}
        let pong = Message::LatencyReply(probe).encode(key, &pattern);
        let wrong_nonce = Message::LatencyReply(probe ^ 1).encode(key, &pattern);
        client.receive_direct(&mut wire, wrong_port, &pong, now + TICK);
        client.receive_direct(&mut wire, actual, &wrong_nonce, now + TICK);
        assert!(samples.try_recv().is_err());
        client.receive_direct(&mut wire, actual, &pong, now + TICK * 2);
        assert_eq!(samples.try_recv().unwrap().loaded_rtt, Some(TICK * 2));
        client.receive_direct(&mut wire, actual, &pong, now + TICK * 3);
        assert!(samples.try_recv().is_err());
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_responder_reuses_the_challenged_route_for_every_reply() {
    use crate::DirectUserMessagePath;

    let start = Instant::now();
    let key = Key {
        session: 7,
        network: NETWORK,
    };
    let pattern = [0; PAYLOAD_BYTES];
    let path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: 5,
        remote: "192.0.2.10:59312".parse().unwrap(),
    };
    let moved = DirectUserMessagePath {
        remote: "192.0.2.10:59313".parse().unwrap(),
        ..path
    };
    let mut responder = Engine::default();
    let mut wire = TestLink::new(CLIENT);
    responder.receive_direct(
        &mut wire,
        path,
        &Message::Open(options()).encode(key, &pattern),
        start,
    );
    let Message::Challenge(proof) = message(&wire.outgoing.pop().unwrap()) else {
        panic!("expected a direct challenge");
    };
    assert!(matches!(wire.routes.pop(), Some(Route::DirectReply(actual)) if actual == path));
    let confirm = Message::Confirm(proof).encode(key, &pattern);
    responder.receive_direct(&mut wire, moved, &confirm, start + TICK);
    responder.tick(&mut wire, start + TICK);
    assert!(wire.outgoing.is_empty());
    responder.receive_direct(&mut wire, path, &confirm, start + TICK * 2);
    responder.tick(&mut wire, start + TICK * 2);
    assert_eq!(message(&wire.outgoing.pop().unwrap()), Message::Ready);
    assert!(matches!(wire.routes.pop(), Some(Route::DirectReply(actual)) if actual == path));
    // Two probes sent one second apart can arrive closer together if the path gets
    // faster. The 150 ms reduction should not lose the second measurement.
    let arrivals = [(300, 1, true), (350, 1, false), (1150, 2, true)];
    for (ms, nonce, expect_reply) in arrivals {
        let request = Message::LatencyProbe(nonce).encode(key, &pattern);
        responder.receive_direct(&mut wire, path, &request, start + Duration::from_millis(ms));
        if expect_reply {
            let response = wire.outgoing.pop().unwrap();
            assert_eq!(message(&response), Message::LatencyReply(nonce));
            assert_eq!(response.len(), request.len());
            assert!(
                matches!(wire.routes.pop(), Some(Route::DirectReply(actual)) if actual == path)
            );
        } else {
            assert!(wire.outgoing.is_empty());
        }
    }
}

#[test]
fn capability_checks_verify_identity_and_nonce_during_active_measurements() {
    use crate::PeerSpeedTestSupport;

    let start = Instant::now();
    let mut client = Engine::default();
    let mut server = Engine::default();
    let mut client_wire = TestLink::new(SERVER);
    let mut server_wire = TestLink::new(CLIENT);
    let (active, _measurement) = tokio::sync::oneshot::channel();
    client.start(
        &mut client_wire,
        SERVER,
        NETWORK,
        options(),
        (active, None),
        start,
    );
    let (reply, mut support) = tokio::sync::oneshot::channel();
    client.check_support(&mut client_wire, SERVER, NETWORK, reply, start);
    let query = client_wire.outgoing.pop().unwrap();
    let open = client_wire.outgoing.pop().unwrap();
    let (key, opcode) = Message::decode(&query).unwrap();
    assert_eq!(opcode, Message::CapabilityQuery);

    server.receive_from(&mut server_wire, CLIENT, Route::Peer, &open, start + TICK);
    server.receive_from(&mut server_wire, CLIENT, Route::Peer, &query, start + TICK);
    assert!(client.active());
    assert!(server.active());
    let reply = server_wire.outgoing.pop().unwrap();
    assert!(reply.len() <= query.len());
    let (_, opcode) = Message::decode(&reply).unwrap();
    let moon_endpoint = cfg!(feature = "moon-endpoints");
    assert_eq!(opcode, Message::CapabilityReply { moon_endpoint });

    let wrong_key = Key {
        session: key.session.wrapping_add(1).max(1),
        ..key
    };
    let wrong = opcode.encode(wrong_key, &[0; PAYLOAD_BYTES]);
    client.receive_from(
        &mut client_wire,
        SERVER,
        Route::Peer,
        &wrong,
        start + TICK * 2,
    );
    client.receive_from(
        &mut client_wire,
        SERVER + 1,
        Route::Peer,
        &reply,
        start + TICK * 2,
    );
    assert!(matches!(
        support.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    client.receive_from(
        &mut client_wire,
        SERVER,
        Route::Peer,
        &reply,
        start + TICK * 2,
    );
    assert!(matches!(
        support.try_recv().unwrap().unwrap(),
        PeerSpeedTestSupport::Confirmed { moon_endpoint: value } if value == moon_endpoint
    ));
    assert!(client.active());
    assert!(server.active());
}

#[test]
fn capability_checks_can_retry_after_a_disabled_responder_or_missing_authorization() {
    use crate::PeerSpeedTestSupport;

    let start = Instant::now();
    let mut client = Engine::default();
    let mut server = Engine::default();
    let mut client_wire = TestLink::new(SERVER);
    let mut server_wire = TestLink::new(CLIENT);
    server.set_respondent(&mut server_wire, false, start);
    client_wire.authorized = false;
    let (reply, mut denied) = tokio::sync::oneshot::channel();
    client.check_support(&mut client_wire, SERVER, NETWORK, reply, start);
    assert!(matches!(
        denied.try_recv().unwrap(),
        Err(PeerSpeedTestError::Unauthorized)
    ));
    assert!(client_wire.outgoing.is_empty());
    client_wire.authorized = true;

    let (reply, mut support) = tokio::sync::oneshot::channel();
    client.check_support(&mut client_wire, SERVER, NETWORK, reply, start);
    server.receive_from(
        &mut server_wire,
        CLIENT,
        Route::Peer,
        &client_wire.outgoing.pop().unwrap(),
        start,
    );
    assert!(server_wire.outgoing.is_empty());
    client.tick(&mut client_wire, start + Duration::from_millis(400));
    assert_eq!(
        message(&client_wire.outgoing.pop().unwrap()),
        Message::CapabilityQuery
    );
    let retry_at = start + Duration::from_secs(2);
    client.tick(&mut client_wire, retry_at);
    assert_eq!(
        support.try_recv().unwrap().unwrap(),
        PeerSpeedTestSupport::Unconfirmed
    );
    assert!(!client.active());
    assert!(!server.active());

    server.set_respondent(&mut server_wire, true, retry_at);
    let (reply, mut support) = tokio::sync::oneshot::channel();
    client.check_support(&mut client_wire, SERVER, NETWORK, reply, retry_at);
    let query = client_wire.outgoing.pop().unwrap();
    server_wire.authorized = false;
    server.receive_from(&mut server_wire, CLIENT, Route::Peer, &query, retry_at);
    assert!(server_wire.outgoing.is_empty());
    let authorized_at = retry_at + Duration::from_millis(400);
    server_wire.authorized = true;
    server.receive_from(&mut server_wire, CLIENT, Route::Peer, &query, authorized_at);
    server.receive_from(&mut server_wire, CLIENT, Route::Peer, &query, authorized_at);
    assert_eq!(server_wire.outgoing.len(), 1, "response rate limit");
    let reply = server_wire.outgoing.pop().unwrap();
    client.receive_from(&mut client_wire, SERVER, Route::Peer, &reply, authorized_at);
    assert!(matches!(
        support.try_recv().unwrap().unwrap(),
        PeerSpeedTestSupport::Confirmed { .. }
    ));
}

#[test]
fn capability_check_concurrency_has_a_fixed_bound() {
    let mut client = Engine::default();
    let mut wire = TestLink::new(SERVER);
    let now = Instant::now();
    let checks: Vec<_> = (0..8)
        .map(|_| {
            let (reply, result) = tokio::sync::oneshot::channel();
            client.check_support(&mut wire, SERVER, NETWORK, reply, now);
            result
        })
        .collect();
    let (reply, mut ninth) = tokio::sync::oneshot::channel();
    client.check_support(&mut wire, SERVER, NETWORK, reply, now);
    assert!(matches!(
        ninth.try_recv().unwrap(),
        Err(PeerSpeedTestError::Busy)
    ));
    assert_eq!(wire.outgoing.len(), checks.len());
    assert!(!client.active());
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn negotiated_idle_probe_requires_same_proven_path_and_stops_at_cancel() {
    use crate::DirectUserMessagePath;
    let start = Instant::now();
    let path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: 5,
        remote: "192.0.2.10:59312".parse().unwrap(),
    };
    let wrong = DirectUserMessagePath { socket: 6, ..path };
    let key = Key {
        session: 17,
        network: NETWORK,
    };
    let pattern = [0; PAYLOAD_BYTES];
    let mut engine = Engine::default();
    let mut link = TestLink::new(CLIENT);
    let probe = Message::PrepProbe(23).encode(key, &pattern);
    engine.receive_direct(
        &mut link,
        path,
        &Message::OpenReversed(options()).encode(key, &pattern),
        start,
    );
    let Message::ChallengeReversed(proof) = message(&link.outgoing.pop().unwrap()) else {
        panic!("missing negotiated challenge")
    };
    engine.receive_direct(&mut link, path, &probe, start + TICK);
    assert!(
        link.outgoing.is_empty(),
        "unconfirmed session must not echo"
    );
    engine.receive_direct(
        &mut link,
        path,
        &Message::Confirm(proof).encode(key, &pattern),
        start + TICK * 2,
    );
    engine.tick(&mut link, start + TICK * 2);
    assert_eq!(message(&link.outgoing.pop().unwrap()), Message::Ready);
    engine.receive_direct(&mut link, wrong, &probe, start + TICK * 3);
    assert!(link.outgoing.is_empty(), "wrong path must not echo");
    engine.receive_direct(&mut link, path, &probe, start + TICK * 3);
    let response = link.outgoing.pop().unwrap();
    assert_eq!(message(&response), Message::PrepReply(23));
    assert_eq!(response.len(), probe.len());
    assert!(matches!(link.routes.pop(), Some(Route::DirectReply(actual)) if actual == path));
    engine.receive_direct(&mut link, path, &probe, start + TICK * 30);
    assert!(
        link.outgoing.is_empty(),
        "same nonce cannot consume further echoes"
    );
    engine.receive_direct(
        &mut link,
        path,
        &Message::Cancel.encode(key, &pattern),
        start + TICK * 31,
    );
    assert!(!engine.active());
    engine.receive_direct(
        &mut link,
        path,
        &Message::PrepProbe(24).encode(key, &pattern),
        start + TICK * 32,
    );
    assert!(link.outgoing.is_empty(), "cancelled sessions cannot echo");
}

#[test]
fn idle_mean_and_jitter_use_only_valid_consecutive_round_trips() {
    let start = Instant::now();
    let mut prep = Prep::new(start);
    prep.pending = Some((1, start));
    assert_eq!(prep.observe(2, start + Duration::from_millis(8)), None);
    assert_eq!(prep.mean_rtt(), None);
    assert_eq!(prep.observe(1, start + Duration::from_millis(15)), None);
    assert_eq!(prep.mean_rtt(), Some(Duration::from_millis(15)));
    prep.pending = Some((2, start + PREP_INTERVAL));
    assert_eq!(
        prep.observe(2, start + PREP_INTERVAL + Duration::from_millis(23)),
        Some(Duration::from_millis(8))
    );
    assert_eq!(prep.mean_rtt(), Some(Duration::from_millis(19)));
    prep.pending = Some((3, start + PREP_INTERVAL * 2));
    assert_eq!(
        prep.observe(3, start + PREP_INTERVAL * 2 + Duration::from_millis(19)),
        Some(Duration::from_millis(6))
    );
    assert_eq!(
        prep.observe(3, start + PREP_INTERVAL * 2 + Duration::from_millis(20)),
        None
    );
}

#[test]
fn transfer_progress_keeps_ping_mean_separate_from_loaded_rtt() {
    let start = Instant::now();
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let mut tap = ProgressTap::new(tx);
    let mean = Duration::from_millis(19);
    let jitter = Duration::from_millis(6);
    tap.idle_rtt = Some(mean);
    tap.jitter = Some(jitter);
    tap.ping(mean);
    for phase in [PeerSpeedTestPhase::Download, PeerSpeedTestPhase::Upload] {
        tap.sample(phase, 0, Duration::from_millis(80), start);
    }
    for phase in [
        PeerSpeedTestPhase::Latency,
        PeerSpeedTestPhase::Download,
        PeerSpeedTestPhase::Upload,
    ] {
        let sample = rx.try_recv().unwrap();
        assert_eq!(sample.phase, phase);
        assert_eq!(sample.rtt, Some(mean));
        assert_eq!(sample.jitter, Some(jitter));
        assert_eq!(sample.loaded_rtt, None);
    }
}

#[test]
fn independent_operations_and_composed_plan_have_no_implicit_wire_direction() {
    for mode in [
        PeerMeasurementMode::Ping,
        PeerMeasurementMode::Download,
        PeerMeasurementMode::Upload,
        PeerMeasurementMode::Both,
    ] {
        let (mut client, mut server) = (Engine::default(), Engine::default());
        let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
        let (reply, mut result) = tokio::sync::oneshot::channel();
        let (progress, mut samples) = tokio::sync::mpsc::channel(64);
        let start = Instant::now();
        client.measure(
            &mut cw,
            SERVER,
            NETWORK,
            (options(), mode),
            (
                reply,
                PeerMeasurementObserver {
                    progress: Some(progress),
                    confirmed: None,
                },
            ),
            start,
        );
        let mut operations = Vec::new();
        let mut train_order = Vec::new();
        for tick in 1..1600 {
            for payload in &cw.outgoing {
                match Message::decode(payload).unwrap() {
                    (key, Message::OpenOperation(op, _)) => {
                        if operations.last() != Some(&(key, op)) {
                            operations.push((key, op));
                        }
                    }
                    (_, Message::Open(_) | Message::OpenReversed(_) | Message::StartUpload) => {
                        panic!("composed client must not send legacy commands")
                    }
                    (_, Message::Upload(_)) if train_order.last() != Some(&Operation::Upload) => {
                        train_order.push(Operation::Upload)
                    }
                    _ => {}
                }
            }
            for payload in &sw.outgoing {
                if matches!(message(payload), Message::Download(_))
                    && train_order.last() != Some(&Operation::Download)
                {
                    train_order.push(Operation::Download);
                }
            }
            step(
                start + TICK * tick,
                &mut client,
                &mut cw,
                &mut server,
                &mut sw,
            );
            if !client.active() && !server.active() {
                break;
            }
        }
        let result = result.try_recv().unwrap().unwrap();
        let expected = match mode {
            PeerMeasurementMode::Ping => vec![Operation::Ping],
            PeerMeasurementMode::Download => vec![Operation::Download],
            PeerMeasurementMode::Upload => vec![Operation::Upload],
            PeerMeasurementMode::Both => {
                vec![Operation::Ping, Operation::Download, Operation::Upload]
            }
        };
        assert_eq!(
            operations.iter().map(|(_, op)| *op).collect::<Vec<_>>(),
            expected
        );
        assert!(operations.windows(2).all(|ops| ops[0].0 != ops[1].0));
        assert_eq!(
            train_order,
            expected
                .into_iter()
                .filter(|op| *op != Operation::Ping)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            result.upload.is_some(),
            train_order.contains(&Operation::Upload)
        );
        assert_eq!(
            result.download.is_some(),
            train_order.contains(&Operation::Download)
        );
        assert_eq!(
            result.jitter.is_some(),
            matches!(mode, PeerMeasurementMode::Ping | PeerMeasurementMode::Both)
        );
        if mode == PeerMeasurementMode::Both {
            let mut phases: Vec<_> = std::iter::from_fn(|| samples.try_recv().ok())
                .map(|sample| sample.phase)
                .collect();
            phases.dedup();
            assert_eq!(
                phases,
                [
                    PeerSpeedTestPhase::Latency,
                    PeerSpeedTestPhase::Download,
                    PeerSpeedTestPhase::Upload
                ]
            );
        }
    }
}

#[test]
fn composed_plan_cancels_between_operations_and_never_downgrades() {
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
    let start = Instant::now();
    let (reply, result) = tokio::sync::oneshot::channel();
    client.measure(
        &mut cw,
        SERVER,
        NETWORK,
        (options(), PeerMeasurementMode::Both),
        (reply, PeerMeasurementObserver::default()),
        start,
    );
    for tick in 1..250 {
        let time = start + TICK * tick;
        step(time, &mut client, &mut cw, &mut server, &mut sw);
        if client.session.as_ref().unwrap().operation == Some(Operation::Download) {
            assert!(cw.outgoing.iter().all(|payload| !matches!(
                message(payload),
                Message::OpenOperation(Operation::Download, _)
            )));
            drop(result);
            client.tick(&mut cw, time + TICK);
            assert!(!client.active());
            assert!(cw.outgoing.iter().all(|payload| !matches!(
                message(payload),
                Message::OpenOperation(Operation::Download | Operation::Upload, _)
            )));
            break;
        }
    }
    assert!(!client.active());

    let mut client = Engine::default();
    let mut cw = TestLink::new(SERVER);
    let (reply, mut result) = tokio::sync::oneshot::channel();
    client.measure(
        &mut cw,
        SERVER,
        NETWORK,
        (options(), PeerMeasurementMode::Both),
        (reply, PeerMeasurementObserver::default()),
        start,
    );
    let (key, _) = Message::decode(&cw.outgoing[0]).unwrap();
    let legacy = Message::ChallengeReversed(7).encode(key, &[0; PAYLOAD_BYTES]);
    client.receive_from(&mut cw, SERVER, Route::Peer, &legacy, start + TICK);
    for tick in 1..=(OPERATION_OPEN_TIMEOUT.as_millis() / TICK.as_millis()) as u32 {
        client.tick(&mut cw, start + TICK * tick);
    }
    assert!(matches!(
        result.try_recv().unwrap(),
        Err(PeerSpeedTestError::MeasurementUnconfirmed)
    ));
    assert!(cw.outgoing.iter().all(|payload| matches!(
        message(payload),
        Message::OpenOperation(Operation::Ping, _) | Message::Cancel
    )));
}

#[test]
fn new_measurement_waits_for_the_previous_responder_slot_after_lost_complete() {
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
    let start = Instant::now();
    let (reply, mut first) = tokio::sync::oneshot::channel();
    client.measure(
        &mut cw,
        SERVER,
        NETWORK,
        (options(), PeerMeasurementMode::Upload),
        (reply, PeerMeasurementObserver::default()),
        start,
    );
    let first_finished = (1..400)
        .find_map(|tick| {
            let now = start + TICK * tick;
            for payload in std::mem::take(&mut cw.outgoing) {
                // Closing a diagnostic stream after the local result can strand its
                // advisory final packet. The responder must time out independently.
                if message(&payload) != Message::Complete {
                    server.receive_from(&mut sw, CLIENT, Route::Peer, &payload, now);
                }
            }
            for payload in std::mem::take(&mut sw.outgoing) {
                client.receive_from(&mut cw, SERVER, Route::Peer, &payload, now);
            }
            client.tick(&mut cw, now);
            server.tick(&mut sw, now);
            first.try_recv().ok().map(|result| {
                result.unwrap();
                now
            })
        })
        .expect("first upload completed");
    assert!(server.active());
    cw.outgoing.clear();

    let second_started = first_finished + COOLDOWN;
    let (reply, mut second) = tokio::sync::oneshot::channel();
    client.measure(
        &mut cw,
        SERVER,
        NETWORK,
        (options(), PeerMeasurementMode::Ping),
        (reply, PeerMeasurementObserver::default()),
        second_started,
    );
    for tick in 1..800 {
        let now = second_started + TICK * tick;
        step(now, &mut client, &mut cw, &mut server, &mut sw);
        if let Ok(result) = second.try_recv() {
            result.expect("new operation should wait for the previous responder cooldown");
            return;
        }
    }
    panic!("second measurement did not complete");
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn legacy_moon_fallback_keeps_the_first_authenticated_socket_across_keys() {
    legacy_moon_fallback_case(false, false);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn legacy_moon_fallback_keeps_download_when_upload_report_is_lost() {
    legacy_moon_fallback_case(true, false);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn legacy_moon_udp_handles_delayed_ready_done_and_report_without_extending_measurement() {
    legacy_moon_fallback_case(false, true);
}

#[cfg(feature = "moon-endpoints")]
fn legacy_moon_fallback_case(drop_upload_report: bool, delayed_upload: bool) {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let address = "192.0.2.10:9993".parse().unwrap();
    let endpoint = ResolvedMoonEndpoint::udp(13, SERVER, address);
    let server_path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: 19,
        remote: "192.0.2.20:46000".parse().unwrap(),
    };
    let client_path = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket: 17,
        remote: address,
    };
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
    let (reply, mut result) = tokio::sync::oneshot::channel();
    let (confirmed, snapshot) = tokio::sync::watch::channel(None);
    let mut upload_reports = 0;
    let mut ready_at = None;
    let mut done_at = None;
    let mut report_at = None;
    let start = Instant::now();
    client.measure_moon(
        &mut cw,
        endpoint,
        NETWORK,
        (
            PeerSpeedTestOptions::unpaced(1_000),
            PeerMeasurementMode::Both,
        ),
        (
            reply,
            PeerMeasurementObserver {
                progress: None,
                confirmed: Some(confirmed),
            },
        ),
        start,
    );
    let mut client_delayed = VecDeque::new();
    let mut server_delayed = VecDeque::new();
    for tick in 1..1800 {
        let now = start + TICK * tick;
        for (queue, engine, wire, path) in [
            (&mut client_delayed, &mut server, &mut sw, server_path),
            (&mut server_delayed, &mut client, &mut cw, client_path),
        ] {
            while queue.front().is_some_and(|(due, _)| now >= *due) {
                let (_, packet): (_, Vec<u8>) = queue.pop_front().unwrap();
                engine.receive_direct(wire, path, &packet, now);
            }
        }
        for (packet, route) in std::mem::take(&mut cw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut cw.routes))
        {
            match message(&packet) {
                Message::OpenSuiteV1(..) | Message::OpenSuiteV2(..) => continue,
                Message::OpenOperation(Operation::Ping, _) => {}
                _ => assert!(
                    matches!(route, Route::Moon { endpoint: selected, socket: Some(17) } if selected == endpoint)
                ),
            }
            if delayed_upload && matches!(message(&packet), Message::UploadDone(_)) {
                done_at.get_or_insert(now);
                client_delayed.push_back((now + Duration::from_millis(800), packet));
                continue;
            }
            server.receive_direct(&mut sw, server_path, &packet, now);
        }
        for (packet, route) in std::mem::take(&mut sw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut sw.routes))
        {
            assert!(matches!(route, Route::DirectReply(received) if received == server_path));
            if matches!(
                message(&packet),
                Message::ChallengeOperation(Operation::Download | Operation::Upload, _)
            ) {
                client.receive_direct(
                    &mut cw,
                    DirectUserMessagePath {
                        socket: 18,
                        ..client_path
                    },
                    &packet,
                    now,
                );
                assert!(matches!(client.moon.front().unwrap().stage, Stage::Opening));
            }
            if delayed_upload
                && matches!(message(&packet), Message::Ready)
                && matches!(server.moon.front().unwrap().stage, Stage::ReceiveUpload(_))
            {
                ready_at.get_or_insert(now);
                server_delayed.push_back((now + Duration::from_millis(1500), packet));
                continue;
            }
            if matches!(message(&packet), Message::UploadReport(_)) {
                upload_reports += 1;
                if delayed_upload {
                    report_at.get_or_insert(now);
                    server_delayed.push_back((now + Duration::from_millis(1400), packet));
                    continue;
                }
                if drop_upload_report {
                    continue;
                }
            }
            client.receive_direct(&mut cw, client_path, &packet, now);
        }
        client.tick(&mut cw, now);
        server.tick(&mut sw, now);
        if !client.active() && !server.active() {
            break;
        }
    }
    let result = result.try_recv().unwrap();
    assert!(upload_reports > 0, "must actually reach the upload report");
    if drop_upload_report {
        assert!(matches!(result, Err(PeerSpeedTestError::Timeout)));
        let confirmed = snapshot.borrow().unwrap();
        assert_eq!(confirmed.network_id, NETWORK);
        assert!(confirmed.download.unwrap().bytes_received > 0);
        assert!(confirmed.upload.is_none());
        return;
    }
    let result = result.unwrap();
    assert_eq!(result.endpoint, endpoint);
    assert_eq!(result.local_socket, 17);
    assert_eq!(result.measurement.network_id, NETWORK);
    assert!(result.measurement.download.unwrap().bytes_received > 8 * 1024 * 1024);
    let upload = result.measurement.upload.unwrap();
    assert!(upload.bytes_received > 8 * 1024 * 1024);
    assert_eq!(upload.duration, Duration::from_secs(1));
    if delayed_upload {
        assert!(
            done_at.unwrap() + Duration::from_millis(800)
                > ready_at.unwrap() + Duration::from_secs(3)
        );
        assert!(report_at.unwrap() + Duration::from_millis(1400) > done_at.unwrap() + HANDSHAKE);
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_suite_uses_one_authenticated_session_and_fences_transport_and_phase() {
    for tcp in [false, true] {
        moon_suite_case(tcp, false, false, None, false);
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_suite_cancels_at_handoff_and_retains_confirmed_download() {
    moon_suite_case(true, true, false, None, false);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_suite_completed_upload_survives_blocked_final_close() {
    moon_suite_case(false, false, true, None, false);
}

#[cfg(feature = "moon-endpoints")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpUploadFault {
    BlockedDone,
    LostDone,
    NoPayload,
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn tcp_suite_upload_uses_first_byte_clock_and_does_not_wait_for_sender_done() {
    for fault in [TcpUploadFault::BlockedDone, TcpUploadFault::LostDone] {
        moon_suite_case(true, false, false, Some(fault), false);
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn tcp_suite_no_upload_payload_times_out_with_download_still_confirmed() {
    moon_suite_case(true, false, false, Some(TcpUploadFault::NoPayload), false);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_udp_suite_recovers_from_first_lost_authenticated_challenge() {
    moon_suite_case(false, false, false, None, true);
}

#[cfg(feature = "moon-endpoints")]
fn moon_suite_case(
    tcp: bool,
    cancel: bool,
    block_final_close: bool,
    upload_fault: Option<TcpUploadFault>,
    drop_first_challenge: bool,
) {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let address = "192.0.2.10:9993".parse().unwrap();
    let socket = if tcp {
        crate::moon_tcp::FIRST_STREAM_SOCKET
    } else {
        17
    };
    let endpoint = if tcp {
        ResolvedMoonEndpoint::stream(13, SERVER, address, socket).unwrap()
    } else {
        ResolvedMoonEndpoint::udp(13, SERVER, address)
    };
    let server_path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: socket + 2,
        remote: "192.0.2.20:46000".parse().unwrap(),
    };
    let client_path = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket,
        remote: address,
    };
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
    if block_final_close {
        cw.reject_complete = 1;
    }
    let (reply, mut result) = tokio::sync::oneshot::channel();
    let (confirmed, snapshot) = tokio::sync::watch::channel(None);
    let start = Instant::now();
    let mut ready_queued = None;
    let mut first_upload_queued = None;
    let mut delayed_upload: Vec<Vec<u8>> = Vec::new();
    let mut report_seen = false;
    let duration_ms = if upload_fault.is_some() { 2_000 } else { 1_000 };
    cw.block_upload_done = upload_fault == Some(TcpUploadFault::BlockedDone);
    let (mut key, mut suite_challenges, mut final_complete, mut dropped_ready) =
        (None, 0, 0, false);
    client.measure_moon(
        &mut cw,
        endpoint,
        NETWORK,
        (
            PeerSpeedTestOptions::unpaced(duration_ms),
            PeerMeasurementMode::Both,
        ),
        (
            reply,
            PeerMeasurementObserver {
                progress: None,
                confirmed: Some(confirmed),
            },
        ),
        start,
    );
    for tick in 1..1200 {
        let now = start + TICK * tick;
        if first_upload_queued.is_some_and(|first| now >= first + Duration::from_millis(850)) {
            for packet in std::mem::take(&mut delayed_upload) {
                server.receive_direct(&mut sw, server_path, &packet, now);
            }
        }
        for (packet, route) in std::mem::take(&mut cw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut cw.routes))
        {
            let (seen, control) = Message::decode(&packet).unwrap();
            assert_eq!(seen, *key.get_or_insert(seen));
            match control {
                Message::OpenSuiteV1(..) | Message::OpenSuiteV2(..) => {}
                Message::OpenOperation(..) => panic!("suite reopened an operation"),
                _ => assert!(
                    matches!(route, Route::Moon { endpoint: selected, socket: Some(bound) } if bound == socket && selected == endpoint)
                ),
            }
            if control == Message::Complete {
                final_complete += 1;
                assert!(!client.active());
            }
            if control == Message::StartUpload {
                let partial = snapshot.borrow();
                assert!(partial.as_ref().unwrap().download.is_some());
                assert!(partial.as_ref().unwrap().upload.is_none());
                drop(partial);
                if cancel {
                    let saved = snapshot.borrow().unwrap().download.unwrap();
                    drop(result);
                    client.tick(&mut cw, now);
                    let cancelled = std::mem::take(&mut cw.outgoing);
                    assert_eq!(cancelled.len(), 1);
                    assert_eq!(message(&cancelled[0]), Message::Cancel);
                    server.receive_direct(&mut sw, server_path, &cancelled[0], now);
                    assert!(!client.active());
                    assert!(!server.active());
                    assert!(saved.bytes_received > 0);
                    return;
                }
                // An old phase's delayed request must not restart download.
                let old = Message::StartDownload.encode(seen, &[0; PAYLOAD_BYTES]);
                server.receive_direct(&mut sw, server_path, &old, now);
            }
            match control {
                Message::Upload(_) if upload_fault == Some(TcpUploadFault::NoPayload) => continue,
                Message::Upload(_) if upload_fault.is_some() => {
                    let first = *first_upload_queued.get_or_insert(now);
                    if now < first + Duration::from_millis(850) {
                        delayed_upload.push(packet);
                        continue;
                    }
                }
                Message::UploadDone(_) if upload_fault.is_some() => continue,
                _ => {}
            }
            server.receive_direct(&mut sw, server_path, &packet, now);
        }
        for (packet, route) in std::mem::take(&mut sw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut sw.routes))
        {
            assert!(matches!(route, Route::DirectReply(received) if received == server_path));
            let (seen, control) = Message::decode(&packet).unwrap();
            assert_eq!(Some(seen), key);
            if matches!(
                control,
                Message::ChallengeSuiteV1(_) | Message::ChallengeSuiteV2(_)
            ) {
                suite_challenges += 1;
                if drop_first_challenge && suite_challenges == 1 {
                    continue;
                }
            }
            if upload_fault.is_some() {
                assert_ne!(
                    control,
                    Message::Cancel,
                    "a responder expiry is not cancellation"
                );
                if matches!(control, Message::UploadReport(_)) {
                    report_seen = true;
                }
                if control == Message::ReadyUpload {
                    ready_queued.get_or_insert(now);
                }
            }
            if control == Message::ReadyUpload && !dropped_ready {
                dropped_ready = true;
                client.receive_direct(
                    &mut cw,
                    DirectUserMessagePath {
                        socket: socket + 1,
                        ..client_path
                    },
                    &packet,
                    now,
                );
                assert!(matches!(
                    client.moon.front().unwrap().stage,
                    Stage::AwaitUploadReady
                ));
                continue;
            }
            if control == Message::ReadyUpload
                && ready_queued.is_some_and(|queued| now < queued + Duration::from_millis(1_550))
            {
                continue;
            }
            client.receive_direct(&mut cw, client_path, &packet, now);
        }
        client.tick(&mut cw, now);
        server.tick(&mut sw, now);
        if !client.active() && !server.active() {
            break;
        }
    }
    assert!(
        !cancel,
        "interrupted the running suite at the upload handoff"
    );
    let result = result.try_recv().unwrap();
    if upload_fault == Some(TcpUploadFault::NoPayload) {
        assert!(matches!(result, Err(PeerSpeedTestError::Timeout)));
        assert!(!report_seen);
        let confirmed = snapshot.borrow().unwrap();
        assert!(confirmed.download.unwrap().bytes_received > 0);
        assert!(confirmed.upload.is_none());
        return;
    }
    let result = result.unwrap();
    assert_eq!(suite_challenges, 1 + usize::from(drop_first_challenge));
    assert_eq!(final_complete, usize::from(!block_final_close));
    assert!(dropped_ready);
    assert_eq!(result.endpoint, endpoint);
    assert_eq!(result.local_socket, socket);
    assert_eq!(result.measurement.network_id, NETWORK);
    let floor = if tcp { 4 } else { 8 } * 1024 * 1024;
    assert!(result.measurement.download.unwrap().bytes_received > floor);
    let upload = result.measurement.upload.unwrap();
    if upload_fault.is_some() {
        assert!(report_seen);
        assert!(
            first_upload_queued.unwrap() + Duration::from_millis(850)
                > ready_queued.unwrap() + HANDSHAKE
        );
        assert_eq!(
            upload.duration,
            Duration::from_millis(u64::from(duration_ms))
        );
        assert!(upload.bytes_received > 0);
        assert!(upload.bytes_received <= upload.bytes_sent);
    } else {
        assert!(upload.bytes_received > floor);
    }
}

#[test]
fn time_only_open_keeps_network_authorization_and_cannot_use_the_legacy_tag() {
    let options = PeerSpeedTestOptions::unpaced(1_000);
    let key = Key {
        session: 32,
        network: NETWORK,
    };
    let pattern = [0u8; PAYLOAD_BYTES];
    let message = Message::OpenOperation(Operation::Download, options);
    assert_eq!(
        Message::decode(&message.encode(key, &pattern)),
        Some((key, message))
    );
    assert!(Message::decode(&Message::Open(options).encode(key, &pattern)).is_none());
    let one_zero = PeerSpeedTestOptions {
        max_bytes_per_second: 524_288,
        ..options
    };
    assert!(one_zero.validate_measurement().is_err());

    let mut wire = TestLink::new(CLIENT);
    let mut server = Engine::default();
    let now = Instant::now();
    let wrong_network = Key {
        network: NETWORK ^ 1,
        ..key
    };
    server.receive_from(
        &mut wire,
        CLIENT,
        Route::Peer,
        &message.encode(wrong_network, &pattern),
        now,
    );
    assert!(!server.active());
    assert!(wire.outgoing.is_empty());
    server.receive_from(
        &mut wire,
        CLIENT,
        Route::Peer,
        &message.encode(key, &pattern),
        now + ADMISSION_INTERVAL,
    );
    assert!(server.active());
    assert!(matches!(
        super::Message::decode(&wire.outgoing[0]),
        Some((_, Message::ChallengeOperation(Operation::Download, _)))
    ));
}

fn receiving_download(
    link: &mut TestLink,
    start: Instant,
) -> (
    Engine,
    Key,
    tokio::sync::oneshot::Receiver<Result<PeerMeasurementResult, PeerSpeedTestError>>,
) {
    let mut client = Engine::default();
    let options = PeerSpeedTestOptions::unpaced(2_000);
    let (reply, result) = tokio::sync::oneshot::channel();
    client.measure(
        link,
        SERVER,
        NETWORK,
        (options, PeerMeasurementMode::Download),
        (reply, PeerMeasurementObserver::default()),
        start,
    );
    let session = client.session.as_mut().unwrap();
    let key = session.key;
    session.advance(
        Stage::ReceiveDownload(ReceiveTrain::new(options, start)),
        Some(Message::StartDownload),
        options.duration() + HANDSHAKE,
        start,
    );
    (client, key, result)
}

#[test]
fn accepted_download_report_settles_across_deadline_without_extending_for_duplicates() {
    for report_arrival_ms in [3_900, 2_200] {
        let mut link = TestLink::new(SERVER);
        let start = Instant::now();
        let (mut engine, key, mut result) = receiving_download(&mut link, start);
        let done = Message::DownloadDone(TrainReport {
            sent: 3,
            elapsed_us: 2_000_000,
        });
        let report_at = start + Duration::from_millis(report_arrival_ms);
        let inject = |engine: &mut Engine, link: &mut TestLink, at, msg: Message| {
            engine.receive_from(
                link,
                SERVER,
                Route::Peer,
                &msg.encode(key, &[0; PAYLOAD_BYTES]),
                at,
            );
        };
        inject(
            &mut engine,
            &mut link,
            start + Duration::from_millis(100),
            Message::Download(0),
        );
        inject(&mut engine, &mut link, report_at, done);
        let during_settlement = report_at + Duration::from_millis(100);
        inject(
            &mut engine,
            &mut link,
            during_settlement,
            Message::Download(1),
        );
        engine.tick(&mut link, during_settlement);
        assert!(matches!(
            result.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        inject(
            &mut engine,
            &mut link,
            report_at + Duration::from_millis(140),
            done,
        );
        let after_settlement = report_at + Duration::from_millis(151);
        inject(
            &mut engine,
            &mut link,
            after_settlement,
            Message::Download(2),
        );
        engine.tick(&mut link, after_settlement);
        let download = result.try_recv().unwrap().unwrap().download.unwrap();
        assert_eq!(download.duration, Duration::from_secs(2));
        assert_eq!(download.bytes_sent, 3 * PAYLOAD_BYTES as u64);
        assert_eq!(download.bytes_received, 2 * PAYLOAD_BYTES as u64);
    }
}

#[test]
fn missing_invalid_or_expired_download_report_does_not_extend_deadline() {
    for (received_ms, span_us) in [
        (None, 0),
        (Some(3_900), 2_000_001),
        (Some(4_001), 2_000_000),
    ] {
        let mut link = TestLink::new(SERVER);
        let start = Instant::now();
        let (mut engine, key, mut result) = receiving_download(&mut link, start);
        if let Some(ms) = received_ms {
            let msg = Message::DownloadDone(TrainReport {
                sent: 1,
                elapsed_us: span_us,
            });
            engine.receive_from(
                &mut link,
                SERVER,
                Route::Peer,
                &msg.encode(key, &[0; PAYLOAD_BYTES]),
                start + Duration::from_millis(ms),
            );
        }
        engine.tick(&mut link, start + Duration::from_millis(4_001));
        assert!(matches!(
            result.try_recv().unwrap(),
            Err(PeerSpeedTestError::Timeout)
        ));
    }
}

#[test]
fn local_completion_backpressure_retries_with_a_bounded_authorized_window() {
    for (rejected, revoked) in [(1, false), (usize::MAX, false), (1, true)] {
        let mut link = TestLink::new(SERVER);
        let start = Instant::now();
        let (mut engine, key, mut result) = receiving_download(&mut link, start);
        let done = Message::DownloadDone(TrainReport {
            sent: 1,
            elapsed_us: 2_000_000,
        });
        for (at, msg) in [
            (start + Duration::from_millis(100), Message::Download(0)),
            (start + Duration::from_millis(2_100), done),
        ] {
            engine.receive_from(
                &mut link,
                SERVER,
                Route::Peer,
                &msg.encode(key, &[0; PAYLOAD_BYTES]),
                at,
            );
        }
        link.reject_complete = rejected;
        let settle = start + Duration::from_millis(2_250);
        engine.tick(&mut link, settle);
        assert!(matches!(
            result.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        link.authorized = !revoked;
        engine.tick(&mut link, settle + RETRY);
        if revoked {
            assert!(matches!(
                result.try_recv().unwrap(),
                Err(PeerSpeedTestError::Unauthorized)
            ));
            assert!(
                !link
                    .outgoing
                    .iter()
                    .any(|packet| message(packet) == Message::Complete)
            );
        } else if rejected == 1 {
            assert_eq!(
                result
                    .try_recv()
                    .unwrap()
                    .unwrap()
                    .download
                    .unwrap()
                    .bytes_received,
                PAYLOAD_BYTES as u64
            );
            assert_eq!(
                link.outgoing
                    .iter()
                    .filter(|packet| message(packet) == Message::Complete)
                    .count(),
                1
            );
        } else {
            assert!(engine.active());
            engine.tick(&mut link, settle + HANDSHAKE);
            assert!(matches!(
                result.try_recv().unwrap(),
                Err(PeerSpeedTestError::Timeout)
            ));
        }
    }
}

#[test]
fn accepted_upload_report_settles_even_if_next_tick_is_after_original_deadline() {
    let mut responder = Engine::default();
    let mut link = TestLink::new(CLIENT);
    let start = Instant::now();
    let key = Key {
        session: 1,
        network: NETWORK,
    };
    let options = PeerSpeedTestOptions::unpaced(2_000);
    let mut session = Session::new(
        CLIENT,
        key,
        Route::Peer,
        options,
        Stage::ReceiveUpload(ReceiveTrain::new(options, start)),
        start,
    )
    .unwrap();
    session.operation = Some(Operation::Upload);
    session.expiry = start + options.duration() + HANDSHAKE;
    responder.session = Some(session);
    for (millis, msg) in [
        (100, Message::Upload(0)),
        (
            3_900,
            Message::UploadDone(TrainReport {
                sent: 2,
                elapsed_us: 2_000_000,
            }),
        ),
        (4_020, Message::Upload(1)),
    ] {
        responder.receive_from(
            &mut link,
            CLIENT,
            Route::Peer,
            &msg.encode(key, &[0; PAYLOAD_BYTES]),
            start + Duration::from_millis(millis),
        );
    }
    responder.tick(&mut link, start + Duration::from_millis(4_070));
    assert!(matches!(
        responder.session.as_ref().unwrap().stage,
        Stage::WaitReverseComplete
    ));
    responder.tick(&mut link, start + Duration::from_millis(4_080));
    assert_eq!(
        link.outgoing
            .iter()
            .map(|packet| message(packet))
            .collect::<Vec<_>>(),
        [Message::UploadReport(2)]
    );
}

#[test]
fn confirmed_download_survives_later_upload_timeout_or_authorization_loss() {
    for revoke_after_download in [false, true] {
        let (mut client, mut server) = (Engine::default(), Engine::default());
        let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
        let (reply, mut result) = tokio::sync::oneshot::channel();
        let (confirmed, snapshot) = tokio::sync::watch::channel(None);
        let start = Instant::now();
        client.measure(
            &mut cw,
            SERVER,
            NETWORK,
            (options(), PeerMeasurementMode::Both),
            (
                reply,
                PeerMeasurementObserver {
                    progress: None,
                    confirmed: Some(confirmed),
                },
            ),
            start,
        );
        assert!(snapshot.borrow().is_none());
        let mut saw_upload_report = false;
        for tick in 1..1600 {
            let now = start + TICK * tick;
            for payload in std::mem::take(&mut cw.outgoing) {
                server.receive_from(&mut sw, CLIENT, Route::Peer, &payload, now);
            }
            for payload in std::mem::take(&mut sw.outgoing) {
                if matches!(message(&payload), Message::UploadReport(_)) {
                    saw_upload_report = true;
                    continue;
                }
                client.receive_from(&mut cw, SERVER, Route::Peer, &payload, now);
            }
            client.tick(&mut cw, now);
            server.tick(&mut sw, now);
            if revoke_after_download
                && snapshot
                    .borrow()
                    .is_some_and(|confirmed| confirmed.download.is_some())
            {
                cw.authorized = false;
            }
            if !client.active() {
                break;
            }
        }

        let outcome = result.try_recv().unwrap();
        if revoke_after_download {
            assert!(matches!(outcome, Err(PeerSpeedTestError::Unauthorized)));
        } else {
            assert!(saw_upload_report);
            assert!(matches!(outcome, Err(PeerSpeedTestError::Timeout)));
        }
        let confirmed = snapshot.borrow().unwrap();
        assert_eq!(confirmed.peer_id, SERVER);
        assert_eq!(confirmed.network_id, NETWORK);
        assert!(confirmed.download.unwrap().bytes_received > 0);
        assert!(confirmed.upload.is_none());
    }
}

#[test]
fn confirmed_zero_is_not_missing_and_a_small_nonzero_result_remains_exact() {
    for received in [0, 1] {
        let mut link = TestLink::new(SERVER);
        let start = Instant::now();
        let (mut engine, key, mut result) = receiving_download(&mut link, start);
        let (tx, snapshot) = tokio::sync::watch::channel(None);
        engine
            .session
            .as_mut()
            .unwrap()
            .plan
            .as_mut()
            .unwrap()
            .confirmed = Some(tx);
        for seq in 0..received {
            let data = Message::Download(seq).encode(key, &[0; PAYLOAD_BYTES]);
            engine.receive_from(
                &mut link,
                SERVER,
                Route::Peer,
                &data,
                start + Duration::from_millis(100),
            );
        }
        let done = Message::DownloadDone(TrainReport {
            sent: 2,
            elapsed_us: 2_000_000,
        })
        .encode(key, &[0; PAYLOAD_BYTES]);
        engine.receive_from(
            &mut link,
            SERVER,
            Route::Peer,
            &done,
            start + Duration::from_millis(2_100),
        );
        assert!(snapshot.borrow().is_none());
        engine.tick(&mut link, start + Duration::from_millis(2_250));
        let result = result.try_recv().unwrap().unwrap();
        assert_eq!(*snapshot.borrow(), Some(result));
        assert!(result.upload.is_none());
        let download = result.download.unwrap();
        assert_eq!(
            download.bytes_received,
            u64::from(received) * PAYLOAD_BYTES as u64
        );
        assert_eq!(download.bits_per_second(), f64::from(received) * 4096.);
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_download_closes_its_local_window_without_a_sender_report() {
    for (tcp, duration_ms) in [false, true]
        .into_iter()
        .flat_map(|tcp| [2_000, 5_000, 10_000].map(|duration| (tcp, duration)))
    {
        moon_download_window_case(tcp, duration_ms);
    }
}

#[cfg(feature = "moon-endpoints")]
fn moon_download_window_case(tcp: bool, duration_ms: u64) {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let address = "127.0.0.1:9993".parse().unwrap();
    let socket = if tcp {
        crate::moon_tcp::FIRST_STREAM_SOCKET
    } else {
        4
    };
    let endpoint = if tcp {
        ResolvedMoonEndpoint::stream(3, SERVER, address, socket).unwrap()
    } else {
        ResolvedMoonEndpoint::udp_on_socket(3, SERVER, address, socket).unwrap()
    };
    let source = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket,
        remote: address,
    };
    for (completion_queue_full, deliver_payload) in [(false, true), (true, true), (false, false)] {
        let start = Instant::now();
        let mut wire = TestLink::new(SERVER);
        wire.reject_complete = usize::from(completion_queue_full);
        let (mut engine, key, mut result) = receiving_download(&mut wire, start);
        let (tx, mut progress) = tokio::sync::mpsc::channel(8);
        let session = engine.session.as_mut().unwrap();
        session.route = Route::moon(endpoint);
        session.options = PeerSpeedTestOptions::unpaced(duration_ms as u32);
        session.expiry = start + session.options.duration() + HANDSHAKE;
        session.progress = Some(ProgressTap::new(tx));
        let data = |engine: &mut Engine, wire: &mut TestLink, path, millis, sequence| {
            engine.receive_from(
                wire,
                SERVER,
                Route::DirectReply(path),
                &Message::Download(sequence).encode(key, &[0; PAYLOAD_BYTES]),
                start + Duration::from_millis(millis),
            );
        };
        data(
            &mut engine,
            &mut wire,
            DirectUserMessagePath {
                socket: socket + 1,
                ..source
            },
            20,
            20,
        );
        engine.tick(&mut wire, start + Duration::from_millis(99));
        assert!(progress.try_recv().is_err());
        if deliver_payload {
            data(&mut engine, &mut wire, source, 100, 0);
            let event = progress.try_recv().unwrap();
            assert_eq!(event.phase, PeerSpeedTestPhase::Download);
            assert_eq!(event.elapsed, Duration::ZERO);
            data(&mut engine, &mut wire, source, 101, 0);
            data(&mut engine, &mut wire, source, duration_ms + 99, 1);
            data(&mut engine, &mut wire, source, duration_ms + 100, 2);
        }
        engine.tick(&mut wire, start + Duration::from_millis(duration_ms + 99));
        assert!(matches!(
            result.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        if deliver_payload {
            let event = progress.try_recv().unwrap();
            assert_eq!(event.elapsed, Duration::from_millis(duration_ms - 1));
            // A late scheduler tick cannot enlarge the fixed sampling interval.
            engine.tick(&mut wire, start + Duration::from_millis(duration_ms + 500));
            let download = result.try_recv().unwrap().unwrap().download.unwrap();
            assert_eq!(download.duration, Duration::from_millis(duration_ms));
            assert_eq!(download.bytes_received, (2 * PAYLOAD_BYTES) as u64);
            assert_eq!(download.bytes_sent, 0);
            assert!(!engine.active());
        } else {
            engine.tick(
                &mut wire,
                start + Duration::from_millis(duration_ms) + HANDSHAKE,
            );
            assert!(matches!(
                result.try_recv().unwrap(),
                Err(PeerSpeedTestError::Timeout)
            ));
        }
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn composed_moon_tcp_download_survives_lost_done_and_continues_to_upload() {
    composed_moon_handoff_case(true, false);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn composed_moon_udp_retries_lost_complete_and_accepts_late_upload_challenge() {
    composed_moon_handoff_case(false, false);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn composed_moon_udp_times_out_at_handoff_and_keeps_confirmed_download() {
    composed_moon_handoff_case(false, true);
}

#[cfg(feature = "moon-endpoints")]
fn composed_moon_handoff_case(tcp: bool, drop_upload: bool) {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let address = "192.0.2.10:9993".parse().unwrap();
    let slot = if tcp {
        crate::moon_tcp::FIRST_STREAM_SOCKET
    } else {
        4
    };
    let endpoint = if tcp {
        ResolvedMoonEndpoint::stream(13, SERVER, address, slot).unwrap()
    } else {
        ResolvedMoonEndpoint::udp_on_socket(13, SERVER, address, slot).unwrap()
    };
    let server_path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: slot + 2,
        remote: "192.0.2.20:46000".parse().unwrap(),
    };
    let client_path = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket: slot,
        remote: address,
    };
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
    let (reply, mut result) = tokio::sync::oneshot::channel();
    let (confirmed, snapshot) = tokio::sync::watch::channel(None);
    let start = Instant::now();
    client.measure_moon(
        &mut cw,
        endpoint,
        NETWORK,
        (
            PeerSpeedTestOptions::unpaced(2_000),
            PeerMeasurementMode::Both,
        ),
        (
            reply,
            PeerMeasurementObserver {
                progress: None,
                confirmed: Some(confirmed),
            },
        ),
        start,
    );
    let mut forward_download_from = None;
    let mut download_key = None;
    let mut download_completions = 0;
    let mut forward_upload_from = None;
    for tick in 1..2200 {
        let now = start + TICK * tick;
        for (packet, route) in std::mem::take(&mut cw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut cw.routes))
        {
            match message(&packet) {
                Message::OpenOperation(Operation::Ping, _) => {}
                _ => assert!(
                    matches!(route, Route::Moon { endpoint: selected, socket: Some(id) } if selected == endpoint && id == slot)
                ),
            }
            if matches!(message(&packet), Message::StartDownload)
                && now < *forward_download_from.get_or_insert(now + Duration::from_millis(250))
            {
                continue;
            }
            let (key, control) = Message::decode(&packet).unwrap();
            if matches!(control, Message::OpenSuiteV1(..) | Message::OpenSuiteV2(..)) {
                continue;
            }
            if !tcp {
                match control {
                    Message::OpenOperation(Operation::Download, _) => download_key = Some(key),
                    Message::Complete if download_key == Some(key) => {
                        download_completions += 1;
                        if download_completions == 1 {
                            continue;
                        }
                    }
                    Message::OpenOperation(Operation::Upload, _) => {
                        assert_ne!(Some(key), download_key);
                        if drop_upload
                            || now
                                < *forward_upload_from.get_or_insert(now + Duration::from_secs(6))
                        {
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            server.receive_direct(&mut sw, server_path, &packet, now);
        }
        for (packet, route) in std::mem::take(&mut sw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut sw.routes))
        {
            assert!(matches!(route, Route::DirectReply(received) if received == server_path));
            if matches!(
                message(&packet),
                Message::ChallengeOperation(Operation::Download | Operation::Upload, _)
            ) {
                client.receive_direct(
                    &mut cw,
                    DirectUserMessagePath {
                        socket: slot + 1,
                        ..client_path
                    },
                    &packet,
                    now,
                );
                assert!(matches!(client.moon.front().unwrap().stage, Stage::Opening));
            }
            if !matches!(message(&packet), Message::DownloadDone(_)) {
                client.receive_direct(&mut cw, client_path, &packet, now);
            }
        }
        client.tick(&mut cw, now);
        server.tick(&mut sw, now);
        if !client.active() && !server.active() {
            break;
        }
    }
    let result = result.try_recv().unwrap();
    if drop_upload {
        assert!(matches!(result, Err(PeerSpeedTestError::Timeout)));
        let confirmed = snapshot.borrow().unwrap();
        assert!(confirmed.upload.is_none());
        assert_eq!(confirmed.download.unwrap().duration, Duration::from_secs(2));
        assert_eq!(
            download_completions,
            1 + usize::from(UDP_HANDOFF_COMPLETE_RETRIES)
        );
        return;
    }
    let result = result.unwrap();
    assert_eq!(result.endpoint, endpoint);
    assert_eq!(result.local_socket, slot);
    assert_eq!(result.measurement.network_id, NETWORK);
    let download = result.measurement.download.unwrap();
    assert!(download.bytes_received > 0);
    assert_eq!(download.duration, Duration::from_secs(2));
    assert_eq!(download.bytes_sent, 0);
    let upload = result.measurement.upload.unwrap();
    if tcp {
        assert!(upload.bytes_received > 8 * 1024 * 1024);
    } else {
        assert!(upload.bytes_received > 0);
        assert_eq!(
            download_completions,
            1 + usize::from(UDP_HANDOFF_COMPLETE_RETRIES)
        );
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_tcp_upload_admits_done_before_starting_peer_report_budget() {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let remote = "127.0.0.1:9993".parse().unwrap();
    let socket = crate::moon_tcp::FIRST_STREAM_SOCKET;
    let endpoint = ResolvedMoonEndpoint::stream(3, SERVER, remote, socket).unwrap();
    for recovers in [false, true] {
        let start = Instant::now();
        let mut link = TestLink::new(SERVER);
        link.block_upload_done = true;
        // A different route's queue must not gate the direct stream.
        link.block_bulk = true;
        let (mut engine, key, mut result) = receiving_download(&mut link, start);
        let session = engine.session.as_mut().unwrap();
        session.route = Route::moon(endpoint);
        session.operation = Some(Operation::Upload);
        session.advance(
            Stage::SendUpload(SendTrain::new(start)),
            None,
            Duration::from_secs(2) + HANDSHAKE,
            start,
        );

        engine.tick(&mut link, start + Duration::from_secs(1));
        let accepted = link
            .outgoing
            .iter()
            .filter(|frame| matches!(message(frame), Message::Upload(_)))
            .count() as u32;
        assert!(accepted > 0);
        let end = start + Duration::from_secs(2);
        engine.tick(&mut link, end);
        engine.tick(&mut link, end + Duration::from_millis(900));
        assert!(matches!(
            engine.session.as_ref().unwrap().stage,
            Stage::QueueUploadDone(_)
        ));
        assert!(
            !link
                .outgoing
                .iter()
                .any(|frame| matches!(message(frame), Message::UploadDone(_)))
        );

        if !recovers {
            engine.tick(&mut link, end + HANDSHAKE);
            assert!(matches!(
                result.try_recv().unwrap(),
                Err(PeerSpeedTestError::Timeout)
            ));
            assert!(!engine.active());
            continue;
        }
        link.block_upload_done = false;
        let admitted = end + HANDSHAKE - Duration::from_millis(100);
        engine.tick(&mut link, admitted);
        let session = engine.session.as_ref().unwrap();
        assert!(matches!(session.stage, Stage::WaitUploadReport(_)));
        assert_eq!(session.expiry, admitted + HANDSHAKE);
        assert!(link.outgoing.iter().any(
            |frame| matches!(message(frame), Message::UploadDone(report) if report.sent == accepted)
        ));
        engine.receive_from(
            &mut link,
            SERVER,
            Route::DirectReply(DirectUserMessagePath {
                origin: NodeId(SERVER),
                socket,
                remote,
            }),
            &Message::UploadReport(accepted).encode(key, &[0; PAYLOAD_BYTES]),
            admitted + Duration::from_millis(500),
        );
        let result = result.try_recv().unwrap().unwrap().upload.unwrap();
        assert_eq!(result.duration, Duration::from_secs(2));
        assert_eq!(
            result.bytes_received,
            u64::from(accepted) * PAYLOAD_BYTES as u64
        );
    }
}

#[test]
#[cfg(feature = "moon-endpoints")]
fn moon_udp_responder_remembers_completion_before_sender_window_ends() {
    let now = Instant::now();
    let options = PeerSpeedTestOptions::unpaced(2_000);
    let route = Route::DirectReply(crate::DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: 4,
        remote: "192.0.2.20:46000".parse().unwrap(),
    });
    let key = Key {
        session: 123,
        network: NETWORK,
    };
    for matched in [false, true] {
        let mut responder = Engine::default();
        let mut link = TestLink::new(CLIENT);
        let mut session = Session::new(CLIENT, key, route, options, Stage::Opening, now).unwrap();
        session.operation = Some(Operation::Download);
        session.advance(
            Stage::SendDownload(SendTrain::new(now)),
            None,
            options.duration() + HANDSHAKE,
            now,
        );
        responder.session = Some(session);
        responder.tick(&mut link, now + Duration::from_millis(20));
        let complete_key = if matched {
            key
        } else {
            Key {
                session: 456,
                ..key
            }
        };
        let packet = Message::Complete.encode(complete_key, &[0; PAYLOAD_BYTES]);
        responder.receive_from(
            &mut link,
            CLIENT,
            route,
            &packet,
            now + Duration::from_millis(1_990),
        );
        assert!(
            responder.active(),
            "completion cannot shorten the transfer window"
        );
        responder.tick(&mut link, now + options.duration());
        assert_eq!(responder.active(), !matched);
        if matched {
            let upload = Key {
                session: 789,
                ..key
            };
            let packet = Message::OpenOperation(Operation::Upload, options)
                .encode(upload, &[0; PAYLOAD_BYTES]);
            responder.receive_from(
                &mut link,
                CLIENT,
                route,
                &packet,
                now + options.duration() + COOLDOWN,
            );
            assert_eq!(responder.moon.front().unwrap().key, upload);
        }
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn tcp_suite_bounds_unread_download_and_stops_bulk_before_acknowledging_upload() {
    use super::train::TCP_CREDIT_INITIAL;
    use crate::DirectUserMessagePath;

    let now = Instant::now();
    let key = Key {
        session: 2,
        network: NETWORK,
    };
    let route = Route::DirectReply(DirectUserMessagePath {
        origin: NodeId(CLIENT),
        remote: "192.0.2.2:5000".parse().unwrap(),
        socket: crate::moon_tcp::FIRST_STREAM_SOCKET,
    });
    let mut link = TestLink::new(CLIENT);
    let mut session = Session::new(
        CLIENT,
        key,
        route,
        PeerSpeedTestOptions::unpaced(2_000),
        Stage::SendDownload(SendTrain::new(now)),
        now,
    )
    .unwrap();
    session.suite = true;
    session.tcp_credit = true;
    session.operation = Some(Operation::Download);
    session.expiry = now + Duration::from_secs(4);

    // The transport accepts all writes into a modeled kernel/proxy buffer,
    // but the receiving engine stops consuming frames. No extra payload can
    // overtake a phase boundary just because the kernel still accepts writes.
    for tick in 1..20 {
        session.tick(&mut link, now + TICK * tick).unwrap();
    }
    assert_eq!(link.outgoing.len(), TCP_CREDIT_INITIAL as usize);
    for bad in [
        Message::UploadCredit(TCP_CREDIT_INITIAL),
        Message::DownloadCredit(TCP_CREDIT_INITIAL + 1),
    ] {
        session.receive(&mut link, bad, now + TICK * 20).unwrap();
    }
    session.tick(&mut link, now + TICK * 20).unwrap();
    assert_eq!(link.outgoing.len(), TCP_CREDIT_INITIAL as usize);

    // A valid acknowledgment restores precisely its own cumulative credit.
    // Duplicate/backwards acknowledgments cannot restore credit twice.
    for credit in [8, 8, 4] {
        session
            .receive(&mut link, Message::DownloadCredit(credit), now + TICK * 21)
            .unwrap();
        session.tick(&mut link, now + TICK * 21).unwrap();
    }
    assert_eq!(link.outgoing.len(), TCP_CREDIT_INITIAL as usize + 8);
    session
        .receive(&mut link, Message::StartUpload, now + TICK * 22)
        .unwrap();
    session.tick(&mut link, now + TICK * 22).unwrap();
    let after_handoff = link.outgoing.len();
    assert_eq!(after_handoff, TCP_CREDIT_INITIAL as usize + 9);
    assert_eq!(message(link.outgoing.last().unwrap()), Message::ReadyUpload);
    for tick in 23..41 {
        session.tick(&mut link, now + TICK * tick).unwrap();
    }
    assert_eq!(link.outgoing.len(), after_handoff);
    assert!(matches!(session.stage, Stage::ReceiveUpload(_)));
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn tcp_suite_high_bdp_handoff_stops_bulk_with_one_bounded_flight_in_fifo() {
    use super::train::TCP_CREDIT_MAX;
    use crate::DirectUserMessagePath;

    let now = Instant::now();
    let route = Route::DirectReply(DirectUserMessagePath {
        origin: NodeId(CLIENT),
        remote: "192.0.2.2:5000".parse().unwrap(),
        socket: crate::moon_tcp::FIRST_STREAM_SOCKET,
    });
    let mut link = TestLink::new(CLIENT);
    let mut session = Session::new(
        CLIENT,
        Key {
            session: 2,
            network: NETWORK,
        },
        route,
        PeerSpeedTestOptions::unpaced(2_000),
        Stage::SendDownload(SendTrain::new(now)),
        now,
    )
    .unwrap();
    session.suite = true;
    session.tcp_credit = true;
    session.operation = Some(Operation::Download);
    session.expiry = now + Duration::from_secs(4);

    let mut acknowledgments = std::collections::VecDeque::new();
    let rtt = Duration::from_millis(150);
    let mut acknowledged = 0;
    for tick in 0..135 {
        let time = now + TICK * tick;
        let before = acknowledged;
        while acknowledgments.front().is_some_and(|(at, _)| *at <= time) {
            let (_, next) = acknowledgments.pop_front().unwrap();
            acknowledged = next;
        }
        if acknowledged != before {
            session
                .receive(&mut link, Message::DownloadCredit(acknowledged), time)
                .unwrap();
        }
        session.tick(&mut link, time).unwrap();
        for packet in std::mem::take(&mut link.outgoing) {
            let Message::Download(sequence) = message(&packet) else {
                panic!("bulk only")
            };
            acknowledgments.push_back((time + rtt, sequence + 1));
        }
        link.routes.clear();
        assert!(acknowledgments.len() <= TCP_CREDIT_MAX as usize);
    }
    assert!(
        acknowledged > 1024,
        "delivery must warm past the fixed diagnostic window"
    );
    assert!(acknowledgments.len() > 128);
    let handoff = now + TICK * 135;
    session
        .receive(&mut link, Message::StartUpload, handoff)
        .unwrap();
    session.tick(&mut link, handoff).unwrap();
    // Ready is the very next frame behind what TCP already admitted; no
    // further synthetic download is written or waits for those receipts.
    assert_eq!(link.outgoing.len(), 1);
    assert_eq!(message(&link.outgoing[0]), Message::ReadyUpload);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn independent_tcp_operation_rejects_wrong_socket_identity_and_network() {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint, moon_tcp::FIRST_STREAM_SOCKET};

    let address = "192.0.2.10:9993".parse().unwrap();
    let endpoint = ResolvedMoonEndpoint::stream(13, SERVER, address, FIRST_STREAM_SOCKET).unwrap();
    let server_path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: FIRST_STREAM_SOCKET + 1,
        remote: "192.0.2.20:46000".parse().unwrap(),
    };
    let client_path = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket: FIRST_STREAM_SOCKET,
        remote: address,
    };
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
    let (reply, _result) = tokio::sync::oneshot::channel();
    let start = Instant::now();
    let options = PeerSpeedTestOptions::unpaced(1_000);
    client.measure_moon(
        &mut cw,
        endpoint,
        NETWORK,
        (options, PeerMeasurementMode::Upload),
        (reply, PeerMeasurementObserver::default()),
        start,
    );
    let open = cw.outgoing.pop().unwrap();
    let (key, packet) = Message::decode(&open).unwrap();
    assert_eq!(
        packet,
        Message::OpenTcpOperation(Operation::Upload, options)
    );
    server.receive_direct(&mut sw, server_path, &open, start);
    let challenge = sw.outgoing.pop().unwrap();
    assert!(matches!(
        message(&challenge),
        Message::ChallengeTcpOperation(Operation::Upload, _)
    ));

    for path in [
        DirectUserMessagePath {
            socket: client_path.socket + 2,
            ..client_path
        },
        DirectUserMessagePath {
            origin: NodeId(SERVER + 1),
            ..client_path
        },
        DirectUserMessagePath {
            remote: "192.0.2.10:9994".parse().unwrap(),
            ..client_path
        },
    ] {
        client.receive_direct(&mut cw, path, &challenge, start + TICK);
    }
    let changed_key = Key {
        network: NETWORK + 1,
        ..key
    };
    client.receive_direct(
        &mut cw,
        client_path,
        &message(&challenge).encode(changed_key, &[0; PAYLOAD_BYTES]),
        start + TICK,
    );
    assert!(cw.outgoing.is_empty());

    client.receive_direct(&mut cw, client_path, &challenge, start + TICK);
    client.tick(&mut cw, start + TICK);
    let confirm = cw.outgoing.pop().expect("correct exact route can confirm");
    assert!(matches!(message(&confirm), Message::Confirm(_)));
    for path in [
        DirectUserMessagePath {
            socket: server_path.socket + 2,
            ..server_path
        },
        DirectUserMessagePath {
            origin: NodeId(CLIENT + 1),
            ..server_path
        },
    ] {
        server.receive_direct(&mut sw, path, &confirm, start + TICK * 2);
    }
    server.tick(&mut sw, start + TICK * 2);
    assert!(sw.outgoing.is_empty());
    server.receive_direct(&mut sw, server_path, &confirm, start + TICK * 3);
    server.tick(&mut sw, start + TICK * 3);
    assert!(
        sw.outgoing
            .iter()
            .any(|bytes| message(bytes) == Message::Ready)
    );
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn independent_tcp_interops_with_legacy_ping_responder_on_the_same_socket() {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint, moon_tcp::FIRST_STREAM_SOCKET};

    let address = "192.0.2.10:9993".parse().unwrap();
    let endpoint = ResolvedMoonEndpoint::stream(13, SERVER, address, FIRST_STREAM_SOCKET).unwrap();
    let server_path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: FIRST_STREAM_SOCKET + 1,
        remote: "192.0.2.20:46000".parse().unwrap(),
    };
    let client_path = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket: FIRST_STREAM_SOCKET,
        remote: address,
    };
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
    let (reply, mut result) = tokio::sync::oneshot::channel();
    let start = Instant::now();
    client.measure_moon(
        &mut cw,
        endpoint,
        NETWORK,
        (
            PeerSpeedTestOptions::unpaced(1_000),
            PeerMeasurementMode::Ping,
        ),
        (reply, PeerMeasurementObserver::default()),
        start,
    );
    let mut fallback = false;
    for tick in 1..600 {
        let now = start + TICK * tick;
        for (packet, route) in std::mem::take(&mut cw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut cw.routes))
        {
            assert!(
                matches!(route, Route::Moon { socket: Some(s), .. } if s == FIRST_STREAM_SOCKET)
            );
            match message(&packet) {
                Message::OpenTcpOperation(..) => {
                    assert_eq!(packet[1], 31);
                    continue; // tag 31 is not understood by the legacy responder
                }
                Message::OpenOperation(Operation::Ping, _) => {
                    assert_eq!(packet[1], 23);
                    assert!(now >= start + SUITE_FALLBACK);
                    fallback = true;
                }
                _ => {}
            }
            server.receive_direct(&mut sw, server_path, &packet, now);
        }
        for packet in std::mem::take(&mut sw.outgoing) {
            client.receive_direct(&mut cw, client_path, &packet, now);
        }
        client.tick(&mut cw, now);
        server.tick(&mut sw, now);
        if let Ok(result) = result.try_recv() {
            let result = result.unwrap();
            assert!(fallback);
            assert_eq!(result.local_socket, FIRST_STREAM_SOCKET);
            assert!(!result.measurement.rtt.is_zero());
            return;
        }
    }
    panic!("legacy responder did not complete bounded Ping after fallback");
}
