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
}

impl TestLink {
    fn new(peer: u64) -> Self {
        Self {
            peer,
            authorized: true,
            outgoing: Vec::new(),
            routes: Vec::new(),
        }
    }
}

impl Link for TestLink {
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        Ok(self.authorized && peer == self.peer && network == NETWORK)
    }

    fn send(&mut self, peer: u64, route: Route, payload: &[u8]) -> Result<bool, RuntimeError> {
        assert_eq!(peer, self.peer);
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
    for payload in std::mem::take(&mut client_wire.outgoing) {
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
    client.start(&mut client_wire, SERVER, NETWORK, options(), reply, start);

    // Drop the initial Challenge response to check retransmission without amplification.
    let open = std::mem::take(&mut client_wire.outgoing).pop().unwrap();
    server.receive_from(&mut server_wire, CLIENT, Route::Peer, &open, start + TICK);
    assert!(matches!(
        message(&server_wire.outgoing.pop().unwrap()),
        Message::Challenge(_)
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
    assert!(result.rtt >= RETRY);
    assert_eq!(result.upload.bytes_sent, 10 * 1024);
    assert_eq!(result.upload.bytes_received, 9 * 1024);
    assert_eq!(result.download.bytes_sent, 10 * 1024);
    assert_eq!(result.download.bytes_received, 8 * 1024);
    assert_eq!(result.upload.duration, Duration::from_millis(320));
    assert_eq!(result.download.duration, Duration::from_millis(320));
    assert_eq!(result.download.bits_per_second(), 8_192.0 * 8.0 / 0.32);
    assert!(!server.active());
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
    client.start(&mut client_wire, SERVER, NETWORK, options(), reply, start);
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
    client.start(&mut client_wire, SERVER, NETWORK, options(), reply, start);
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
        client.start_moon(&mut wire, endpoint, NETWORK, options(), reply, start);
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

        client.receive_direct(&mut wire, actual, &challenge, start + TICK * 2);
        client.tick(&mut wire, start + TICK * 2);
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
        assert_eq!(message(&wire.outgoing.pop().unwrap()), Message::Upload(0));
        assert!(
            matches!(wire.routes.pop(), Some(Route::Moon { socket: Some(bound), .. }) if bound == actual.socket)
        );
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
    client.start(&mut client_wire, SERVER, NETWORK, options(), active, start);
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
