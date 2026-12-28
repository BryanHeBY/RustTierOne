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
    reject_challenge: bool,
}

impl TestLink {
    fn new(peer: u64) -> Self {
        Self {
            peer,
            authorized: true,
            outgoing: Vec::new(),
            routes: Vec::new(),
            reject_complete: 0,
            reject_challenge: false,
        }
    }
}

impl Link for TestLink {
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        Ok(self.authorized && peer == self.peer && network == NETWORK)
    }

    fn send(&mut self, peer: u64, route: Route, payload: &[u8]) -> Result<bool, RuntimeError> {
        assert_eq!(peer, self.peer);
        if self.reject_complete > 0 && message(payload) == Message::Complete {
            self.reject_complete -= 1;
            return Ok(false);
        }
        if self.reject_challenge && matches!(message(payload), Message::Challenge(_)) {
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

    // Rejecting an open must not throttle the next authorized admission.
    assert!(server.next_admission.is_none());
    wire.authorized = true;
    server.receive_from(&mut wire, CLIENT, Route::Peer, &open, start);
    assert_eq!(server.next_admission, Some(start + ADMISSION_INTERVAL));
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
fn only_queued_peer_challenge_charges_admission_cooldown() {
    let mut server = Engine::default();
    let mut wire = TestLink::new(CLIENT);
    let start = Instant::now();
    let open = Message::Open(options()).encode(
        Key {
            session: 19,
            network: NETWORK,
        },
        &[0; PAYLOAD_BYTES],
    );

    wire.reject_challenge = true;
    server.receive_from(&mut wire, CLIENT, Route::Peer, &open, start);
    assert!(!server.active());
    assert!(wire.outgoing.is_empty());
    assert!(server.next_admission.is_none());

    wire.reject_challenge = false;
    server.receive_from(&mut wire, CLIENT, Route::Peer, &open, start);
    assert!(server.active());
    assert_eq!(server.next_admission, Some(start + ADMISSION_INTERVAL));
    assert!(matches!(message(&wire.outgoing[0]), Message::Challenge(_)));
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
        train.send(options, now, None, |_| Ok(true)).unwrap();
        let sent_bytes = u128::from(train.sent) * PAYLOAD_BYTES as u128;
        assert!(
            sent_bytes * SECOND
                <= u128::from(options.max_bytes_per_second) * (now - start).as_nanos()
        );
    }
    assert_eq!(
        train
            .send(
                options,
                start + options.duration(),
                None,
                |_| unreachable!()
            )
            .unwrap(),
        Some(TrainReport {
            sent: 15,
            elapsed_us: 500_000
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

#[cfg(feature = "moon-endpoints")]
#[test]
fn independent_authorized_moon_opens_get_overlapping_response_windows() {
    use crate::DirectUserMessagePath;

    let start = Instant::now();
    let mut responder = Engine::default();
    let mut wire = TestLink::new(CLIENT);
    let pattern = [0; PAYLOAD_BYTES];

    // A second normal authorized client should get its own challenge while
    // the first window is still awaiting confirmation. Space the Opens by
    // the global admission interval to isolate the session limit.
    for (j, peer, operation, remote) in [
        (1, CLIENT, Operation::Download, "192.0.2.10:59010"),
        (2, CLIENT + 1, Operation::Upload, "192.0.2.11:59011"),
    ] {
        let path = DirectUserMessagePath {
            origin: NodeId(peer),
            socket: 5,
            remote: remote.parse().unwrap(),
        };
        let key = Key {
            session: j,
            network: NETWORK,
        };
        wire.peer = peer;
        responder.receive_direct(
            &mut wire,
            path,
            &Message::OpenOperation(operation, options()).encode(key, &pattern),
            start + ADMISSION_INTERVAL * (j - 1) as u32,
        );
        let response = wire
            .outgoing
            .pop()
            .expect("an independent authorized Moon Open must get its own challenge");
        let (response_key, response) = Message::decode(&response).unwrap();
        assert_eq!(response_key, key);
        assert!(matches!(
            response,
            Message::ChallengeOperation(kind, proof) if kind == operation && proof != 0
        ));
        assert!(matches!(wire.routes.pop(), Some(Route::DirectReply(actual)) if actual == path));
    }
}

#[test]
fn distinct_authorized_peers_do_not_exceed_responder_capacity() {
    let start = Instant::now();
    let mut engine = Engine::default();
    let mut link = TestLink::new(CLIENT);
    let pattern = [0; PAYLOAD_BYTES];
    let open = |peer: u64,
                nonce: u64,
                offset: u32,
                auth: bool,
                engine: &mut Engine,
                link: &mut TestLink| {
        link.peer = peer;
        link.authorized = auth;
        let frame = Message::OpenOperation(Operation::Ping, options()).encode(
            Key {
                session: nonce,
                network: NETWORK,
            },
            &pattern,
        );
        engine.receive_from(
            link,
            peer,
            Route::Peer,
            &frame,
            start + ADMISSION_INTERVAL * offset,
        );
        let accepted = link.outgoing.pop().is_some();
        link.routes.clear();
        accepted
    };
    assert!(open(CLIENT, 1, 0, true, &mut engine, &mut link));
    assert!(!open(CLIENT, 2, 1, true, &mut engine, &mut link));
    assert!(!open(CLIENT + 20, 3, 2, false, &mut engine, &mut link));
    for index in 1..MAX_RESPONDERS {
        assert!(open(
            CLIENT + index as u64,
            3 + index as u64,
            2 + index as u32,
            true,
            &mut engine,
            &mut link
        ));
    }
    assert!(!open(
        CLIENT + MAX_RESPONDERS as u64,
        100,
        8,
        true,
        &mut engine,
        &mut link
    ));
    assert_eq!(engine.responders.len(), MAX_RESPONDERS);
}

#[test]
fn concurrent_responses_share_one_unpaced_tick_budget() {
    #[derive(Default)]
    struct RecordingLink(Vec<u64>);
    impl Link for RecordingLink {
        fn authorize(&mut self, _: u64, _: u64) -> Result<bool, RuntimeError> {
            Ok(true)
        }
        fn send(&mut self, peer: u64, _: Route, payload: &[u8]) -> Result<bool, RuntimeError> {
            assert!(matches!(message(payload), Message::Download(_)));
            self.0.push(peer);
            Ok(true)
        }
    }
    let start = Instant::now();
    let mut engine = Engine::default();
    let mut wire = RecordingLink::default();
    let opts = PeerSpeedTestOptions {
        duration_ms: 500,
        max_bytes_per_second: 0,
        max_bytes_per_direction: 0,
    };
    assert!(opts.is_unpaced());
    for index in 0..2 {
        engine.responders.push(
            Session::new(
                CLIENT + index,
                Key {
                    session: index + 1,
                    network: NETWORK,
                },
                Route::Peer,
                opts,
                Stage::SendDownload(SendTrain::new(start)),
                start,
            )
            .unwrap(),
        );
    }
    for first in [CLIENT, CLIENT + 1] {
        engine.tick(&mut wire, start + TICK);
        assert_eq!(wire.0.len(), UNPACED_BATCH);
        assert_eq!(*wire.0.first().unwrap(), first);
        assert_eq!(
            wire.0.iter().filter(|&&peer| peer == CLIENT).count(),
            UNPACED_BATCH / 2
        );
        wire.0.clear();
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
    prep.pending[0] = Some((1, start));
    assert_eq!(prep.observe(2, start + Duration::from_millis(8)), None);
    assert_eq!(prep.mean_rtt(), None);
    assert_eq!(prep.observe(1, start + Duration::from_millis(15)), None);
    assert_eq!(prep.mean_rtt(), Some(Duration::from_millis(15)));
    prep.pending[1] = Some((2, start + PREP_INTERVAL));
    assert_eq!(
        prep.observe(2, start + PREP_INTERVAL + Duration::from_millis(23)),
        Some(Duration::from_millis(8))
    );
    assert_eq!(prep.mean_rtt(), Some(Duration::from_millis(19)));
    prep.pending[2] = Some((3, start + PREP_INTERVAL * 2));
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
fn immediate_local_measurement_uses_fresh_session_without_bypassing_admission() {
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
    let (first_key, _) = Message::decode(&cw.outgoing[0]).unwrap();
    let finish = (1..400)
        .find_map(|tick| {
            let now = start + TICK * tick;
            step(now, &mut client, &mut cw, &mut server, &mut sw);
            first.try_recv().ok().map(|result| {
                result.expect("first upload must be confirmed");
                now
            })
        })
        .expect("first measurement did not complete");
    assert!(!client.active());
    assert!(!client.available(finish));
    cw.outgoing.clear();

    cw.authorized = false;
    let (reply, mut denied) = tokio::sync::oneshot::channel();
    client.measure(
        &mut cw,
        SERVER,
        NETWORK,
        (options(), PeerMeasurementMode::Ping),
        (reply, PeerMeasurementObserver::default()),
        finish,
    );
    assert!(
        matches!(denied.try_recv(), Ok(Err(PeerSpeedTestError::Unauthorized))),
        "idle local cooldown should not mask authorization"
    );
    assert!(cw.outgoing.is_empty());
    cw.authorized = true;

    let (reply, mut second) = tokio::sync::oneshot::channel();
    client.measure(
        &mut cw,
        SERVER,
        NETWORK,
        (options(), PeerMeasurementMode::Ping),
        (reply, PeerMeasurementObserver::default()),
        finish,
    );
    assert!(
        client.active(),
        "idle local cooldown blocked new measurement"
    );
    let (second_key, _) = Message::decode(&cw.outgoing[0]).unwrap();
    assert_ne!(first_key, second_key);
    let (reply, mut busy) = tokio::sync::oneshot::channel();
    client.measure(
        &mut cw,
        SERVER,
        NETWORK,
        (options(), PeerMeasurementMode::Ping),
        (reply, PeerMeasurementObserver::default()),
        finish,
    );
    assert!(matches!(busy.try_recv(), Ok(Err(PeerSpeedTestError::Busy))));

    for tick in 1..800 {
        step(
            finish + TICK * tick,
            &mut client,
            &mut cw,
            &mut server,
            &mut sw,
        );
        if let Ok(result) = second.try_recv() {
            result.expect("fresh measurement retries until the responder is ready");
            return;
        }
    }
    panic!("second measurement did not complete");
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
fn pinned_moon_open_avoids_fanout_race_with_a_one_way_path() {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let reachable = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: 19,
        remote: "192.0.2.20:46000".parse().unwrap(),
    };
    let one_way = DirectUserMessagePath {
        remote: "192.0.2.21:46001".parse().unwrap(),
        ..reachable
    };
    let root = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket: 17,
        remote: "192.0.2.10:9993".parse().unwrap(),
    };
    for endpoint in [
        ResolvedMoonEndpoint::udp(13, SERVER, root.remote),
        ResolvedMoonEndpoint::udp_on_socket(13, SERVER, root.remote, root.socket).unwrap(),
    ] {
        let (mut client, mut server) = (Engine::default(), Engine::default());
        let (mut cw, mut sw) = (TestLink::new(SERVER), TestLink::new(CLIENT));
        let (reply, mut result) = tokio::sync::oneshot::channel();
        let start = Instant::now();
        client.measure_moon(
            &mut cw,
            endpoint,
            NETWORK,
            (options(), PeerMeasurementMode::Ping),
            (reply, PeerMeasurementObserver::default()),
            start,
        );
        let mut challenge_paths = Vec::new();
        for tick in 1..=600 {
            let now = start + TICK * tick;
            for (packet, route) in std::mem::take(&mut cw.outgoing)
                .into_iter()
                .zip(std::mem::take(&mut cw.routes))
            {
                let Route::Moon { socket, .. } = route else {
                    panic!("not a Moon request")
                };
                // Fanout delivers the same Open twice. The one-way copy always
                // arrives first and the responder binds that key to its source.
                if socket.is_none() {
                    server.receive_direct(&mut sw, one_way, &packet, now);
                } else {
                    assert_eq!(socket, Some(root.socket));
                }
                server.receive_direct(&mut sw, reachable, &packet, now);
            }
            for (packet, route) in std::mem::take(&mut sw.outgoing)
                .into_iter()
                .zip(std::mem::take(&mut sw.routes))
            {
                let Route::DirectReply(path) = route else {
                    panic!("not a direct response")
                };
                if matches!(
                    message(&packet),
                    Message::ChallengeOperation(Operation::Ping, _)
                ) {
                    challenge_paths.push(path);
                }
                // Only the route determines whether the response gets back.
                if path == reachable {
                    client.receive_direct(&mut cw, root, &packet, now);
                } else {
                    assert_eq!(path, one_way);
                }
            }
            client.tick(&mut cw, now);
            server.tick(&mut sw, now);
            if !client.active() {
                break;
            }
        }
        assert!(!challenge_paths.is_empty());
        let result = result.try_recv().unwrap();
        if endpoint.local_socket().is_some() {
            assert!(challenge_paths.iter().all(|&path| path == reachable));
            assert_eq!(result.unwrap().local_socket, root.socket);
        } else {
            assert!(challenge_paths.iter().all(|&path| path == one_way));
            assert!(matches!(
                result,
                Err(PeerSpeedTestError::MeasurementUnconfirmed)
            ));
        }
    }
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn composed_moon_plan_keeps_the_first_authenticated_socket_across_keys() {
    let address = "192.0.2.10:9993".parse().unwrap();
    run_composed_moon_plan(crate::ResolvedMoonEndpoint::udp(13, SERVER, address));
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn composed_moon_plan_pins_even_the_first_open_to_the_authenticated_udp_socket() {
    let address = "[fd30:1::2]:9993".parse().unwrap();
    run_composed_moon_plan(
        crate::ResolvedMoonEndpoint::udp_on_socket(13, SERVER, address, 17).unwrap(),
    );
}

#[cfg(feature = "moon-endpoints")]
fn run_composed_moon_plan(endpoint: crate::ResolvedMoonEndpoint) {
    use crate::DirectUserMessagePath;

    let server_path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: 19,
        remote: if endpoint.address.is_ipv4() {
            "192.0.2.20:46000".parse().unwrap()
        } else {
            "[fd30:1::1]:46000".parse().unwrap()
        },
    };
    let client_path = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket: 17,
        remote: endpoint.address,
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
            PeerMeasurementMode::Both,
        ),
        (reply, PeerMeasurementObserver::default()),
        start,
    );
    for tick in 1..1200 {
        let now = start + TICK * tick;
        assert_eq!(cw.outgoing.len(), cw.routes.len());
        for (packet, route) in std::mem::take(&mut cw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut cw.routes))
        {
            let expected = if matches!(message(&packet), Message::OpenOperation(Operation::Ping, _))
            {
                endpoint.local_socket()
            } else {
                Some(17)
            };
            assert!(matches!(route, Route::Moon { endpoint: selected, socket }
                if selected == endpoint && socket == expected));
            server.receive_direct(&mut sw, server_path, &packet, now);
        }
        for (packet, route) in std::mem::take(&mut sw.outgoing)
            .into_iter()
            .zip(std::mem::take(&mut sw.routes))
        {
            assert!(matches!(route, Route::DirectReply(received) if received == server_path));
            if let Message::ChallengeOperation(operation, _) = message(&packet)
                && (operation != Operation::Ping || endpoint.local_socket().is_some())
            {
                client.receive_direct(
                    &mut cw,
                    DirectUserMessagePath {
                        socket: 18,
                        ..client_path
                    },
                    &packet,
                    now,
                );
                assert!(matches!(
                    client.session.as_ref().unwrap().stage,
                    Stage::Opening
                ));
            }
            client.receive_direct(&mut cw, client_path, &packet, now);
        }
        client.tick(&mut cw, now);
        server.tick(&mut sw, now);
        if !client.active() && !server.active() {
            break;
        }
    }
    let result = result.try_recv().unwrap().unwrap();
    assert_eq!(result.endpoint, endpoint);
    assert_eq!(result.local_socket, 17);
    assert_eq!(result.measurement.network_id, NETWORK);
    assert!(result.measurement.download.unwrap().bytes_received > 8 * 1024 * 1024);
    assert!(result.measurement.upload.unwrap().bytes_received > 8 * 1024 * 1024);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn pinned_moon_rejects_unrelated_replies_and_cancels_only_on_the_selected_socket() {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let address = "192.0.2.10:9993".parse().unwrap();
    let endpoint = ResolvedMoonEndpoint::udp_on_socket(13, SERVER, address, 17).unwrap();
    let mut engine = Engine::default();
    let mut wire = TestLink::new(SERVER);
    let start = Instant::now();
    let mut begin = |network| {
        let (reply, result) = tokio::sync::oneshot::channel();
        engine.measure_moon(
            &mut wire,
            endpoint,
            network,
            (options(), PeerMeasurementMode::Both),
            (reply, PeerMeasurementObserver::default()),
            start,
        );
        result
    };
    assert!(matches!(
        begin(NETWORK + 1).try_recv().unwrap(),
        Err(PeerSpeedTestError::Unauthorized)
    ));
    let result = begin(NETWORK);
    assert_eq!(wire.outgoing.len(), 1);
    let (key, _) = Message::decode(&wire.outgoing[0]).unwrap();
    let challenge =
        Message::ChallengeOperation(Operation::Ping, 39).encode(key, &[0; PAYLOAD_BYTES]);

    for (origin, socket, remote) in [
        (SERVER + 1, 17, address),
        (SERVER, 18, address),
        (SERVER, -2, address), // Relay
        (SERVER, 17, "192.0.2.11:9993".parse().unwrap()),
        (SERVER, 17, "192.0.2.10:9994".parse().unwrap()),
    ] {
        let other = DirectUserMessagePath {
            origin: NodeId(origin),
            socket,
            remote,
        };
        assert!(!Route::moon(endpoint).accepts(Route::DirectReply(other)));
        engine.receive_direct(&mut wire, other, &challenge, start + TICK);
    }
    engine.receive_from(&mut wire, SERVER, Route::Peer, &challenge, start + TICK);
    assert!(matches!(
        engine.session.as_ref().unwrap().stage,
        Stage::Opening
    ));
    drop(result);
    engine.tick(&mut wire, start + TICK * 2);
    assert!(!engine.active());
    assert_eq!(wire.outgoing.len(), 2);
    assert_eq!(message(&wire.outgoing[1]), Message::Cancel);
    assert_eq!(wire.routes.len(), 2);
    for route in wire.routes {
        assert!(matches!(
            route,
            Route::Moon { endpoint: sent_to, socket: Some(17) } if sent_to == endpoint
        ));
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
    // In the third case Done arrives before the local window closes. In
    // all three cases a repeated Done must not restart the settlement timer.
    for (report_arrival_ms, first_ms, expected) in
        [(3_900, 100, 1), (2_200, 100, 1), (2_200, 350, 2)]
    {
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
            start + Duration::from_millis(first_ms),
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
        assert_eq!(download.bytes_received, expected * PAYLOAD_BYTES as u64);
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
fn early_upload_done_waits_for_the_receiver_cutoff() {
    let mut responder = Engine::default();
    let mut link = TestLink::new(CLIENT);
    let start = Instant::now();
    let key = Key {
        session: 1,
        network: NETWORK,
    };
    let options = PeerSpeedTestOptions::unpaced(1_000);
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
    let inject = |engine: &mut Engine, path: &mut TestLink, millis, message: Message| {
        engine.receive_from(
            path,
            CLIENT,
            Route::Peer,
            &message.encode(key, &[0; PAYLOAD_BYTES]),
            start + Duration::from_millis(millis),
        );
    };
    inject(&mut responder, &mut link, 400, Message::Upload(0));
    let done = Message::UploadDone(TrainReport {
        sent: 3,
        elapsed_us: 1_000_000,
    });
    inject(&mut responder, &mut link, 1_010, done);
    responder.tick(&mut link, start + Duration::from_millis(1_161));
    assert!(matches!(
        responder.session.as_ref().unwrap().stage,
        Stage::ReceiveUpload(_)
    ));
    inject(&mut responder, &mut link, 1_180, done);
    inject(&mut responder, &mut link, 1_200, Message::Upload(1));
    inject(&mut responder, &mut link, 1_300, Message::Upload(1));
    inject(&mut responder, &mut link, 1_400, Message::Upload(2));
    responder.tick(&mut link, start + Duration::from_millis(1_400));
    assert!(matches!(
        responder.session.as_ref().unwrap().stage,
        Stage::WaitReverseComplete
    ));
    // The transition queues its terminal; the next owner tick sends it.
    responder.tick(&mut link, start + Duration::from_millis(1_410));
    assert_eq!(
        link.outgoing
            .iter()
            .map(|packet| message(packet))
            .collect::<Vec<_>>(),
        [Message::UploadReport(2)]
    );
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
        // The second payload arrived during settlement but outside the
        // receive window that began at +100 ms.
        [Message::UploadReport(1)]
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
fn confirmed_download_survives_a_later_unconfirmed_upload_open() {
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
    let mut withheld = 0;
    for tick in 1..1600 {
        let now = start + TICK * tick;
        for payload in std::mem::take(&mut cw.outgoing) {
            match message(&payload) {
                Message::OpenOperation(Operation::Upload, _) => {
                    let saved = snapshot.borrow().unwrap();
                    assert_eq!((saved.peer_id, saved.network_id), (SERVER, NETWORK));
                    assert!(saved.download.unwrap().bytes_received > 0);
                    assert!(saved.upload.is_none());
                    withheld += 1;
                }
                Message::Upload(_) => panic!("unconfirmed upload must not start a data train"),
                _ => server.receive_from(&mut sw, CLIENT, Route::Peer, &payload, now),
            }
        }
        for payload in std::mem::take(&mut sw.outgoing) {
            client.receive_from(&mut cw, SERVER, Route::Peer, &payload, now);
        }
        client.tick(&mut cw, now);
        server.tick(&mut sw, now);
        if !client.active() {
            break;
        }
    }
    assert!(withheld > 0);
    assert!(matches!(
        result.try_recv().unwrap(),
        Err(PeerSpeedTestError::MeasurementUnconfirmed)
    ));
    let saved = snapshot.borrow().unwrap();
    assert_eq!((saved.peer_id, saved.network_id), (SERVER, NETWORK));
    assert!(saved.download.unwrap().bytes_received > 0);
    assert!(saved.upload.is_none());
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
fn moon_tcp_download_closes_its_local_window_without_a_sender_report() {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let address = "127.0.0.1:9993".parse().unwrap();
    let socket = crate::moon_tcp::FIRST_STREAM_SOCKET;
    let endpoint = ResolvedMoonEndpoint::stream(3, SERVER, address, socket).unwrap();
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
            data(&mut engine, &mut wire, source, 2_099, 1);
            data(&mut engine, &mut wire, source, 2_100, 2);
        }
        engine.tick(&mut wire, start + Duration::from_millis(2_099));
        assert!(matches!(
            result.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        if deliver_payload {
            let event = progress.try_recv().unwrap();
            assert_eq!(event.elapsed, Duration::from_millis(1_999));
            // A late scheduler tick cannot enlarge the fixed sampling interval.
            engine.tick(&mut wire, start + Duration::from_millis(2_500));
            let download = result.try_recv().unwrap().unwrap().download.unwrap();
            assert_eq!(download.duration, Duration::from_secs(2));
            assert_eq!(download.bytes_received, (2 * PAYLOAD_BYTES) as u64);
            assert_eq!(download.bytes_sent, 0);
            assert!(!engine.active());
        } else {
            engine.tick(&mut wire, start + Duration::from_secs(4));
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
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

    let address = "192.0.2.10:9993".parse().unwrap();
    let slot = crate::moon_tcp::FIRST_STREAM_SOCKET;
    let endpoint = ResolvedMoonEndpoint::stream(13, SERVER, address, slot).unwrap();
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
    let start = Instant::now();
    client.measure_moon(
        &mut cw,
        endpoint,
        NETWORK,
        (
            PeerSpeedTestOptions::unpaced(2_000),
            PeerMeasurementMode::Both,
        ),
        (reply, PeerMeasurementObserver::default()),
        start,
    );
    let mut forward_download_from = None;
    for tick in 1..1600 {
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
                assert!(matches!(
                    client.session.as_ref().unwrap().stage,
                    Stage::Opening
                ));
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
    let result = result.try_recv().unwrap().unwrap();
    assert_eq!(result.endpoint, endpoint);
    assert_eq!(result.local_socket, slot);
    assert_eq!(result.measurement.network_id, NETWORK);
    let download = result.measurement.download.unwrap();
    assert!(download.bytes_received > 0);
    assert_eq!(download.duration, Duration::from_secs(2));
    assert_eq!(download.bytes_sent, 0);
    assert!(result.measurement.upload.unwrap().bytes_received > 8 * 1024 * 1024);
}

#[test]
fn paced_deadline_counts_the_blocked_tail_but_not_time_after_a_volume_cutoff() {
    let start = Instant::now();
    let opts = PeerSpeedTestOptions::default();
    let mut tx = SendTrain::new(start);
    let mut rx = ReceiveTrain::new(opts, start);
    tx.send(opts, start + TICK, None, |sequence| {
        rx.receive(sequence);
        Ok(true)
    })
    .unwrap();
    let end = start + opts.duration();
    tx.send(opts, end - TICK, None, |_| Ok(false)).unwrap();
    let report = tx
        .send(opts, end, None, |_| unreachable!())
        .unwrap()
        .unwrap();
    rx.finish(report, opts, end);
    let (report, count) = rx.result(rx.settle_deadline().unwrap()).unwrap();
    let delivered = direction(report, count);
    assert_eq!(delivered.bytes_received, 5120);
    assert_eq!(delivered.duration, opts.duration());
    assert_eq!(delivered.bits_per_second(), 20_480.0);

    let mut empty = SendTrain::new(start);
    assert_eq!(
        empty.send(opts, end, None, |_| unreachable!()).unwrap(),
        Some(TrainReport::default())
    );

    let capped = PeerSpeedTestOptions {
        max_bytes_per_direction: PAYLOAD_BYTES as u32,
        ..opts
    };
    let mut short = SendTrain::new(start);
    let completed = short
        .send(capped, start + TICK, None, |_| Ok(true))
        .unwrap()
        .unwrap();
    assert_eq!(completed.sent, 1);
    assert_eq!(completed.duration(), TICK);
    assert_eq!(
        short.send(capped, end, None, |_| unreachable!()).unwrap(),
        Some(completed)
    );
}

#[derive(Default)]
struct BudgetLink {
    slots: usize,
    counts: [usize; MAX_RESPONDERS + 1],
}

impl Link for BudgetLink {
    fn authorize(&mut self, _: u64, _: u64) -> Result<bool, RuntimeError> {
        Ok(true)
    }

    fn bulk_ready(&self) -> bool {
        self.slots > 0
    }

    fn send(&mut self, peer: u64, route: Route, payload: &[u8]) -> Result<bool, RuntimeError> {
        if matches!(message(payload), Message::Upload(_) | Message::Download(_)) {
            if !route.has_stream_queue() {
                self.slots = self.slots.checked_sub(1).expect("shared reserve consumed");
            }
            self.counts[(peer - CLIENT) as usize] += 1;
        }
        Ok(true)
    }
}

fn sending_session(index: usize, opts: PeerSpeedTestOptions, start: Instant) -> Session {
    let stage = if index == 0 {
        Stage::SendUpload(SendTrain::new(start))
    } else {
        Stage::SendDownload(SendTrain::new(start))
    };
    Session::new(
        CLIENT + index as u64,
        Key {
            session: index as u64 + 1,
            network: NETWORK,
        },
        Route::Peer,
        opts,
        stage,
        start,
    )
    .unwrap()
}

#[test]
fn shared_egress_serves_every_sender_even_with_intermittent_capacity() {
    let start = Instant::now();
    let opts = PeerSpeedTestOptions::unpaced(2_000);
    for primary in [false, true] {
        for responders in 0..=MAX_RESPONDERS {
            let senders = responders + usize::from(primary);
            if senders == 0 {
                continue;
            }
            for slots in [1, 9, 32, UNPACED_BATCH] {
                let mut engine = Engine::default();
                let (reply, _receive) = tokio::sync::oneshot::channel();
                if primary {
                    let mut session = sending_session(0, opts, start);
                    session.operation = Some(Operation::Upload);
                    session.reply = Some(Reply::Measurement(reply));
                    engine.session = Some(session);
                }
                for i in 1..=responders {
                    let mut session = sending_session(i, opts, start);
                    session.operation = Some(Operation::Download);
                    engine.responders.push(session);
                }
                let mut link = BudgetLink::default();
                // With one slot per productive tick, rotating only the
                // responders in sync with the primary used to starve some.
                for tick in 1..=2 * senders {
                    link.slots = if tick % 2 == 0 { slots } else { 0 };
                    engine.tick(&mut link, start + TICK * tick as u32);
                }
                let expected = slots.min(UNPACED_BATCH / senders * senders);
                for count in &link.counts[usize::from(!primary)..=responders] {
                    assert_eq!(
                        *count, expected,
                        "primary={primary}, slots={slots}, responders={responders}"
                    );
                }
            }
        }
    }
}

#[test]
fn responder_removal_while_wrapping_does_not_skip_or_double_poll_survivors() {
    let start = Instant::now();
    let opts = PeerSpeedTestOptions::unpaced(2_000);
    let mut engine = Engine::default();
    for i in 1..=4 {
        engine.responders.push(sending_session(i, opts, start));
    }
    engine.bulk_cursor = 3;
    engine.responders[2].expiry = start;
    engine.responders[0].expiry = start;
    let mut link = BudgetLink {
        slots: 128,
        ..Default::default()
    };
    engine.tick(&mut link, start + TICK);
    assert_eq!(link.counts, [0, 0, 32, 0, 32]);
    assert_eq!(engine.responders.len(), 2);
    link.slots = 1;
    engine.tick(&mut link, start + TICK * 2);
    assert_eq!(link.counts, [0, 0, 33, 0, 32]);
}

#[test]
fn paced_payload_respects_the_shared_reserve_even_when_credit_is_available() {
    let start = Instant::now();
    let mut session = sending_session(0, PeerSpeedTestOptions::default(), start);
    let mut link = BudgetLink::default();
    session.poll(&mut link, start + TICK, None).unwrap();
    assert_eq!(session.bulk_sent(), Some(0));
    link.slots = 2;
    session.poll(&mut link, start + TICK * 2, None).unwrap();
    assert_eq!(session.bulk_sent(), Some(2));
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_tcp_uses_its_own_queue_on_both_paths_while_udp_shares_egress() {
    use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};
    let start = Instant::now();
    let address = "192.0.2.9:4567".parse().unwrap();
    let socket = crate::moon_tcp::FIRST_STREAM_SOCKET;
    let path = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket,
        remote: address,
    };
    let tcp = ResolvedMoonEndpoint::stream(3, CLIENT, address, socket).unwrap();
    let udp = ResolvedMoonEndpoint::udp(3, CLIENT, address);
    for (route, independent) in [
        (Route::moon(tcp), true),
        (Route::DirectReply(path), true),
        (Route::moon(udp), false),
        (
            Route::DirectReply(DirectUserMessagePath { socket: 3, ..path }),
            false,
        ),
    ] {
        let mut session = sending_session(0, PeerSpeedTestOptions::unpaced(500), start);
        session.route = route;
        let mut link = BudgetLink::default();
        session.poll(&mut link, start + TICK, Some(1)).unwrap();
        assert_eq!(session.bulk_sent(), Some(u32::from(independent)));
    }
}

#[test]
fn valid_payload_stops_only_the_matching_start_retry() {
    let start = Instant::now();
    let opts = options();
    for retry in [Message::Ready, Message::ReadyUpload, Message::StartDownload] {
        let download = retry == Message::StartDownload;
        let train = ReceiveTrain::new(opts, start);
        let stage = if download {
            Stage::ReceiveDownload(train)
        } else {
            Stage::ReceiveUpload(train)
        };
        let mut session = Session::new(
            CLIENT,
            Key {
                session: 1,
                network: NETWORK,
            },
            Route::Peer,
            opts,
            stage,
            start,
        )
        .unwrap();
        let payload: fn(u32) -> Message = if download {
            Message::Download
        } else {
            Message::Upload
        };
        let mut wire = TestLink::new(CLIENT);
        session.retry = Some((retry, start));
        session
            .receive(&mut wire, payload(opts.packet_limit()), start)
            .unwrap();
        session.tick(&mut wire, start, None).unwrap();
        assert_eq!(message(&wire.outgoing.pop().unwrap()), retry);
        session
            .receive(&mut wire, payload(1), start + TICK)
            .unwrap();
        session.tick(&mut wire, start + RETRY, None).unwrap();
        assert!(wire.outgoing.is_empty());
        session.retry = Some((Message::UploadReport(1), start + RETRY));
        session
            .receive(&mut wire, payload(1), start + RETRY)
            .unwrap();
        assert!(session.retry.is_some());
    }
}

#[test]
fn ping_replies_crossing_probe_intervals_can_start_the_download_within_budget() {
    for rtt_ms in [549, 550, 600] {
        let start = Instant::now();
        let rtt = Duration::from_millis(rtt_ms);
        let mut engine = Engine::default();
        let mut wire = TestLink::new(SERVER);
        let (reply, _receive) = tokio::sync::oneshot::channel();
        engine.measure(
            &mut wire,
            SERVER,
            NETWORK,
            (
                PeerSpeedTestOptions::unpaced(2_000),
                PeerMeasurementMode::Both,
            ),
            (reply, PeerMeasurementObserver::default()),
            start,
        );
        let session = engine.session.as_mut().unwrap();
        session.advance(
            Stage::Preparing(Prep::with_interval(start, PING_INTERVAL)),
            None,
            HANDSHAKE,
            start,
        );
        wire.outgoing.clear();
        let mut replies = std::collections::VecDeque::new();
        // Drive the real stage using a synthetic clock. A reply at exactly
        // 550 ms can race the next scheduled send, so poll the sender first.
        for ms in 0..=1_710 {
            let now = start + Duration::from_millis(ms);
            session.tick(&mut wire, now, None).unwrap();
            for frame in wire.outgoing.drain(..) {
                if let Message::PrepProbe(nonce) = message(&frame) {
                    replies.push_back((now + rtt, nonce));
                }
            }
            if let Some(&(due, nonce)) = replies.front()
                && now == due
            {
                replies.pop_front();
                session
                    .receive(&mut wire, Message::PrepReply(nonce), now)
                    .unwrap();
                session
                    .receive(
                        &mut wire,
                        Message::PrepReply(nonce),
                        now + Duration::from_micros(1),
                    )
                    .unwrap();
            }
        }
        assert_eq!(session.operation, Some(Operation::Download));
        let result = &session.plan.as_ref().unwrap().result;
        assert_eq!(result.rtt, rtt);
        assert_eq!(result.jitter, Some(Duration::ZERO));
    }
}

#[test]
fn ping_reorders_replies_and_ignores_arrivals_at_the_budget_boundary() {
    let start = Instant::now();
    let mut prep = Prep::with_interval(start, PING_INTERVAL);
    for i in 0..PREP_COUNT {
        prep.pending[i as usize] = Some((u64::from(i) + 1, start + PING_INTERVAL * i));
    }
    let mut session = Session::new(
        SERVER,
        Key {
            session: 1,
            network: NETWORK,
        },
        Route::Peer,
        PeerSpeedTestOptions::unpaced(2_000),
        Stage::Preparing(prep),
        start,
    )
    .unwrap();
    session.operation = Some(Operation::Ping);
    let mut wire = TestLink::new(SERVER);
    for (nonce, delay) in [(2, 1200), (1, 1250), (1, 1300), (3, 1750)] {
        session
            .receive(
                &mut wire,
                Message::PrepReply(nonce),
                start + Duration::from_millis(delay),
            )
            .unwrap();
    }
    let Stage::Preparing(prep) = session.stage else {
        panic!("unexpected stage");
    };
    assert_eq!(prep.samples, 2);
    assert_eq!(prep.mean_rtt(), Some(Duration::from_millis(950)));
    assert_eq!(prep.jitter(), Some(Duration::from_millis(600)));
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn an_independent_stream_cannot_spend_another_senders_shared_turn() {
    let start = Instant::now();
    let opts = PeerSpeedTestOptions::unpaced(2_000);
    let mut engine = Engine::default();
    let mut primary = sending_session(0, opts, start);
    primary.route = Route::moon(
        crate::ResolvedMoonEndpoint::stream(
            3,
            CLIENT,
            "192.0.2.9:4567".parse().unwrap(),
            crate::moon_tcp::FIRST_STREAM_SOCKET,
        )
        .unwrap(),
    );
    let (reply, _receive) = tokio::sync::oneshot::channel();
    primary.reply = Some(Reply::Measurement(reply));
    engine.session = Some(primary);
    for i in 1..=2 {
        engine.responders.push(sending_session(i, opts, start));
    }
    let mut link = BudgetLink::default();
    for tick in 0..8 {
        // The private stream always accepts. If it advanced the shared
        // cursor on every empty tick, responder 2 would never be first.
        link.slots = (tick % 2) as usize;
        engine.tick(&mut link, start + TICK * tick);
    }
    assert_eq!(link.counts, [8 * (UNPACED_BATCH / 3), 2, 2, 0, 0]);
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn responder_stops_moon_tcp_download_immediately_on_complete() {
    let start = Instant::now();
    let opts = PeerSpeedTestOptions::unpaced(5_000);
    let mut session = sending_session(0, opts, start);
    session.reply = None;
    session.operation = Some(Operation::Download);
    session.stage = Stage::SendDownload(SendTrain::new(start));
    let mut wire = TestLink::new(CLIENT);
    let outcome = session
        .receive(
            &mut wire,
            Message::Complete,
            start + Duration::from_millis(50),
        )
        .unwrap();
    assert!(matches!(outcome, Outcome::RemoteCompleted));
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn disconnected_moon_tcp_upload_fails_immediately_preserving_confirmed_download() {
    struct DisconnectedLink;
    impl Link for DisconnectedLink {
        fn authorize(&mut self, _peer: u64, _network: u64) -> Result<bool, RuntimeError> {
            Ok(true)
        }
        fn send(
            &mut self,
            _peer: u64,
            _route: Route,
            _payload: &[u8],
        ) -> Result<bool, RuntimeError> {
            Err(io::Error::from(io::ErrorKind::NotConnected).into())
        }
    }

    let start = Instant::now();
    let opts = PeerSpeedTestOptions::unpaced(5_000);
    let address = "192.0.2.10:9993".parse().unwrap();
    let endpoint = crate::ResolvedMoonEndpoint::stream(
        13,
        SERVER,
        address,
        crate::moon_tcp::FIRST_STREAM_SOCKET,
    )
    .unwrap();
    let mut session = sending_session(0, opts, start);
    session.route = Route::moon(endpoint);
    session.operation = Some(Operation::Upload);
    session.stage = Stage::SendUpload(SendTrain::new(start));
    let (confirmed_tx, confirmed_rx) = tokio::sync::watch::channel(None);
    let download = PeerSpeedTestDirection {
        bytes_sent: 0,
        bytes_received: 4096,
        duration: Duration::from_secs(5),
    };
    let partial = PeerMeasurementResult {
        peer_id: SERVER,
        network_id: NETWORK,
        rtt: Duration::from_millis(10),
        jitter: None,
        upload: None,
        download: Some(download),
    };
    confirmed_tx.send_replace(Some(partial));
    let (reply, mut result_rx) = tokio::sync::oneshot::channel();
    session.reply = Some(Reply::MoonMeasurement(reply));
    session.plan = Some(ClientPlan {
        mode: PeerMeasurementMode::Both,
        result: partial,
        confirmed: Some(confirmed_tx),
    });
    let mut engine = Engine {
        session: Some(session),
        ..Engine::default()
    };
    let mut link = DisconnectedLink;
    engine.tick(&mut link, start + Duration::from_millis(10));
    assert!(!engine.active());
    assert!(matches!(
        result_rx.try_recv().unwrap(),
        Err(PeerSpeedTestError::Timeout)
    ));
    assert_eq!(confirmed_rx.borrow().unwrap().download, Some(download));
}

#[cfg(feature = "moon-endpoints")]
#[test]
fn moon_tcp_upload_resets_probe_schedule_and_reports_loaded_latency_when_bulk_blocked() {
    struct ControlReservedLink {
        block_bulk: bool,
        block_probe: bool,
        probes: Vec<u64>,
    }

    impl Link for ControlReservedLink {
        fn authorize(&mut self, _peer: u64, _network: u64) -> Result<bool, RuntimeError> {
            Ok(true)
        }

        fn send(
            &mut self,
            _peer: u64,
            _route: Route,
            payload: &[u8],
        ) -> Result<bool, RuntimeError> {
            match message(payload) {
                Message::Upload(_) if self.block_bulk => Ok(false),
                Message::LatencyProbe(nonce) => {
                    if self.block_probe {
                        Ok(false)
                    } else {
                        self.probes.push(nonce);
                        Ok(true)
                    }
                }
                _ => Ok(true),
            }
        }
    }

    let start = Instant::now();
    let opts = PeerSpeedTestOptions::unpaced(5_000);
    let address = "192.0.2.11:9993".parse().unwrap();
    let endpoint = crate::ResolvedMoonEndpoint::stream(
        13,
        SERVER,
        address,
        crate::moon_tcp::FIRST_STREAM_SOCKET,
    )
    .unwrap();
    let mut session = sending_session(0, opts, start);
    session.route = Route::moon(endpoint);
    let (progress_tx, mut progress_rx) = tokio::sync::mpsc::channel(16);
    let mut tap = ProgressTap::new(progress_tx);
    tap.sample(
        PeerSpeedTestPhase::Download,
        0,
        Duration::from_millis(20),
        start,
    );
    let stale_probe_at = tap.probe_at.unwrap();
    let upload_start = start + Duration::from_millis(100);
    tap.sample(
        PeerSpeedTestPhase::Upload,
        0,
        Duration::from_millis(20),
        upload_start,
    );
    assert_eq!(tap.probe_at, Some(upload_start + FIRST_LATENCY_SAMPLE));
    assert_ne!(tap.probe_at, Some(stale_probe_at));

    session.stage = Stage::SendUpload(SendTrain::new(upload_start));
    session.progress = Some(tap);
    let mut link = ControlReservedLink {
        block_bulk: true,
        block_probe: true,
        probes: Vec::new(),
    };
    let probe_time = upload_start + FIRST_LATENCY_SAMPLE;
    session.tick(&mut link, probe_time, None).unwrap();
    assert!(link.probes.is_empty());
    // Blocked probe must retry immediately rather than sleeping a full LATENCY_INTERVAL.
    assert_eq!(
        session.progress.as_ref().unwrap().probe_at,
        Some(probe_time)
    );

    link.block_probe = false;
    let retry_time = probe_time + Duration::from_millis(10);
    session.tick(&mut link, retry_time, None).unwrap();
    assert_eq!(link.probes.len(), 1);
    let reply_nonce = link.probes[0];
    let reply_time = retry_time + Duration::from_millis(45);
    session
        .receive(&mut link, Message::LatencyReply(reply_nonce), reply_time)
        .unwrap();
    let mut saw_loaded = false;
    while let Ok(sample) = progress_rx.try_recv() {
        if sample.phase == PeerSpeedTestPhase::Upload
            && sample.loaded_rtt == Some(Duration::from_millis(45))
        {
            saw_loaded = true;
        }
    }
    assert!(
        saw_loaded,
        "expected loaded RTT sample during blocked bulk upload"
    );
}
