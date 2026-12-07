//! Direct transport admission without a global endpoint lock.

use super::*;
use crate::{DirectUserMessagePath, ResolvedMoonEndpoint};

const CLIENT: u64 = 0x12345;
const SERVER: u64 = 0x67890;
const NETWORK: u64 = 0x0123_4567_89ab_cdef;

#[derive(Default)]
struct Wire {
    frames: Vec<Vec<u8>>,
    unauthorized: bool,
    credential_advertisements: Vec<(u64, u64)>,
}

impl Link for Wire {
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        Ok(!self.unauthorized && matches!(peer, CLIENT | SERVER) && network == NETWORK)
    }

    fn prepare_support(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        self.credential_advertisements.push((peer, network));
        self.authorize(peer, network)
    }

    fn send(&mut self, _peer: u64, _route: Route, frame: &[u8]) -> Result<bool, RuntimeError> {
        self.frames.push(frame.to_vec());
        Ok(true)
    }
}

fn paths(
    tcp: bool,
) -> (
    ResolvedMoonEndpoint,
    DirectUserMessagePath,
    DirectUserMessagePath,
) {
    let address = "192.0.2.1:9993".parse().unwrap();
    let socket = if tcp {
        crate::moon_tcp::FIRST_STREAM_SOCKET
    } else {
        11
    };
    let endpoint = if tcp {
        ResolvedMoonEndpoint::stream(13, SERVER, address, socket).unwrap()
    } else {
        ResolvedMoonEndpoint::udp_on_socket(13, SERVER, address, socket).unwrap()
    };
    let at_client = DirectUserMessagePath {
        origin: NodeId(SERVER),
        socket,
        remote: address,
    };
    let at_server = DirectUserMessagePath {
        origin: NodeId(CLIENT),
        socket: socket + 1,
        remote: "192.0.2.2:41000".parse().unwrap(),
    };
    (endpoint, at_client, at_server)
}

type MoonResult =
    tokio::sync::oneshot::Receiver<Result<super::super::MoonMeasurementResult, PeerSpeedTestError>>;

fn measure(
    engine: &mut Engine,
    wire: &mut Wire,
    endpoint: ResolvedMoonEndpoint,
    now: Instant,
) -> MoonResult {
    let (reply, result) = tokio::sync::oneshot::channel();
    engine.measure_moon(
        wire,
        endpoint,
        NETWORK,
        (
            PeerSpeedTestOptions::unpaced(500),
            PeerMeasurementMode::Ping,
        ),
        (reply, PeerMeasurementObserver::default()),
        now,
    );
    result
}

#[test]
fn same_exact_moon_endpoint_completes_twice_while_third_is_cancelled_or_expires() {
    for tcp in [false, true] {
        for cancel in [false, true] {
            let start = Instant::now();
            let (endpoint, at_client, at_server) = paths(tcp);
            let (mut client, mut server) = (Engine::default(), Engine::default());
            let (mut cw, mut sw) = (Wire::default(), Wire::default());
            let mut first = measure(&mut client, &mut cw, endpoint, start);
            let mut second = measure(&mut client, &mut cw, endpoint, start);
            let third = measure(&mut client, &mut cw, endpoint, start);
            let third_key = client.moon.back().unwrap().key;
            assert_eq!(client.moon.len(), 3);
            let mut third = Some(third);
            for tick in 0..650 {
                let now = start + TICK * tick;
                for frame in std::mem::take(&mut cw.frames) {
                    let (key, _) = Message::decode(&frame).unwrap();
                    server.receive_direct(&mut sw, at_server, &frame, now);
                    if tick == 0 {
                        // Includes duplicate admissions for the very same endpoint.
                        server.receive_direct(&mut sw, at_server, &frame, now);
                        assert!(server.moon.iter().any(|session| session.key == key));
                    }
                }
                if tick == 0 {
                    assert_eq!(server.moon.len(), 3);
                    if cancel {
                        drop(third.take());
                    }
                }
                for frame in std::mem::take(&mut sw.frames) {
                    let (key, _) = Message::decode(&frame).unwrap();
                    if key != third_key {
                        client.receive_direct(&mut cw, at_client, &frame, now);
                    }
                }
                client.tick(&mut cw, now);
                server.tick(&mut sw, now);
            }
            for result in [&mut first, &mut second] {
                assert!(result.try_recv().unwrap().is_ok());
            }
            if let Some(mut third) = third {
                assert!(matches!(
                    third.try_recv().unwrap(),
                    Err(PeerSpeedTestError::MeasurementUnconfirmed)
                ));
            }
            assert!(!client.active());
            assert!(!server.active());
        }
    }
}

#[test]
fn local_moon_queue_is_bounded_fifo_and_expiry_or_cancel_releases_it() {
    let start = Instant::now();
    let (endpoint, _, _) = paths(false);
    let mut engine = Engine::default();
    let mut wire = Wire::default();
    let mut live: Vec<_> = (0..MOON_OUTGOING)
        .map(|_| measure(&mut engine, &mut wire, endpoint, start))
        .collect();
    let mut pending: Vec<_> = (0..MOON_PENDING)
        .map(|_| measure(&mut engine, &mut wire, endpoint, start))
        .collect();
    assert_eq!(wire.frames.len(), MOON_OUTGOING);
    assert!(matches!(
        measure(&mut engine, &mut wire, endpoint, start)
            .try_recv()
            .unwrap(),
        Err(PeerSpeedTestError::Busy)
    ));
    drop(pending.remove(0));
    let before = wire.frames.len();
    drop(live.remove(0));
    engine.tick(&mut wire, start + TICK);
    assert_eq!(engine.moon.len(), MOON_OUTGOING);
    assert_eq!(engine.pending_moon.len(), MOON_PENDING - 2);
    assert_eq!(wire.frames.len() - before, 2); // One Cancel and one new Open.
    engine.tick(&mut wire, start + MOON_QUEUE_TIMEOUT);
    assert!(engine.pending_moon.is_empty());
    assert!(matches!(
        pending.last_mut().unwrap().try_recv().unwrap(),
        Err(PeerSpeedTestError::Busy)
    ));
}

#[test]
fn inbound_capacity_retries_and_retired_duplicate_opens_cannot_take_a_slot() {
    let start = Instant::now();
    let (_, _, at_server) = paths(false);
    let mut server = Engine::default();
    let mut wire = Wire::default();
    let key = |sequence: usize| Key {
        session: (sequence as u64) + 1,
        network: NETWORK,
    };
    let open = |sequence| {
        Message::OpenOperation(Operation::Ping, PeerSpeedTestOptions::unpaced(500))
            .encode(key(sequence), &[0; PAYLOAD_BYTES])
    };
    wire.unauthorized = true;
    server.receive_direct(&mut wire, at_server, &open(0), start);
    assert!(!server.active());
    wire.unauthorized = false;
    for index in 0..=MOON_INCOMING {
        server.receive_direct(&mut wire, at_server, &open(index), start);
    }
    assert_eq!(server.moon.len(), MOON_INCOMING);
    assert_eq!(wire.frames.len(), MOON_INCOMING);
    let mismatched = DirectUserMessagePath {
        socket: at_server.socket + 1,
        ..at_server
    };
    let cancel = Message::Cancel.encode(key(0), &[0; PAYLOAD_BYTES]);
    server.receive_direct(&mut wire, mismatched, &cancel, start + TICK);
    assert_eq!(server.moon.len(), MOON_INCOMING);
    server.receive_direct(&mut wire, at_server, &cancel, start + TICK);
    assert_eq!(server.moon.len(), MOON_INCOMING - 1);
    server.receive_direct(&mut wire, at_server, &open(0), start + TICK);
    assert_eq!(server.moon.len(), MOON_INCOMING - 1);
    server.receive_direct(&mut wire, at_server, &open(MOON_INCOMING), start + TICK);
    assert_eq!(server.moon.len(), MOON_INCOMING);
    assert!(
        server
            .moon
            .iter()
            .any(|session| session.key == key(MOON_INCOMING))
    );
}

#[test]
fn concurrent_opposite_directions_count_each_bulk_packet_once() {
    let start = Instant::now();
    let (endpoint, at_client, at_server) = paths(false);
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (Wire::default(), Wire::default());
    let options = PeerSpeedTestOptions {
        duration_ms: 500,
        max_bytes_per_second: 32 * 1024,
        max_bytes_per_direction: 10 * 1024,
    };
    let mut pending = [PeerMeasurementMode::Download, PeerMeasurementMode::Upload].map(|mode| {
        let (reply, result) = tokio::sync::oneshot::channel();
        client.measure_moon(
            &mut cw,
            endpoint,
            NETWORK,
            (options, mode),
            (reply, PeerMeasurementObserver::default()),
            start,
        );
        result
    });
    let mut duplicated = [0, 0];
    for tick in 0..400 {
        let now = start + TICK * tick;
        for frame in std::mem::take(&mut cw.frames) {
            server.receive_direct(&mut sw, at_server, &frame, now);
            if matches!(Message::decode(&frame).unwrap().1, Message::Upload(_)) {
                server.receive_direct(&mut sw, at_server, &frame, now);
                duplicated[0] += 1;
            }
        }
        for frame in std::mem::take(&mut sw.frames) {
            client.receive_direct(&mut cw, at_client, &frame, now);
            if matches!(Message::decode(&frame).unwrap().1, Message::Download(_)) {
                client.receive_direct(&mut cw, at_client, &frame, now);
                duplicated[1] += 1;
            }
        }
        client.tick(&mut cw, now);
        server.tick(&mut sw, now);
    }
    assert!(duplicated.iter().all(|count| *count > 0));
    let [download, upload] = pending
        .each_mut()
        .map(|reply| reply.try_recv().unwrap().unwrap().measurement);
    assert!(download.upload.is_none());
    assert!(upload.download.is_none());
    for (count, report) in duplicated
        .iter()
        .zip([upload.upload.unwrap(), download.download.unwrap()])
    {
        assert_eq!(report.bytes_received, count * PAYLOAD_BYTES as u64);
    }
}

#[test]
fn udp_open_refreshes_asymmetric_cached_credentials_and_retries_one_lost_advertisement() {
    for lose_first in [false, true] {
        let start = Instant::now();
        let (endpoint, at_client, at_server) = paths(false);
        let (mut client, mut server) = (Engine::default(), Engine::default());
        let (mut cw, mut sw) = (
            Wire::default(),
            Wire {
                unauthorized: true,
                ..Wire::default()
            },
        );
        let mut result = measure(&mut client, &mut cw, endpoint, start);
        let mut attempted = 0;
        for tick in 0..400 {
            let now = start + TICK * tick;
            for credentials in std::mem::take(&mut cw.credential_advertisements) {
                assert_eq!(credentials, (SERVER, NETWORK));
                attempted += 1;
                if attempted > usize::from(lose_first) {
                    sw.unauthorized = false;
                }
            }
            for frame in std::mem::take(&mut cw.frames) {
                server.receive_direct(&mut sw, at_server, &frame, now);
                if sw.unauthorized {
                    assert!(!server.active());
                    assert!(sw.frames.is_empty());
                }
            }
            for frame in std::mem::take(&mut sw.frames) {
                client.receive_direct(&mut cw, at_client, &frame, now);
            }
            client.tick(&mut cw, now);
            server.tick(&mut sw, now);
        }
        assert!(result.try_recv().unwrap().is_ok());
        assert_eq!(attempted, 1 + usize::from(lose_first));
    }
}

#[test]
fn udp_credential_refresh_never_replaces_local_authorization() {
    let start = Instant::now();
    let (endpoint, _, _) = paths(false);
    let mut client = Engine::default();
    let mut cw = Wire {
        unauthorized: true,
        ..Wire::default()
    };
    assert!(matches!(
        measure(&mut client, &mut cw, endpoint, start)
            .try_recv()
            .unwrap(),
        Err(PeerSpeedTestError::Unauthorized)
    ));
    assert!(cw.frames.is_empty() && cw.credential_advertisements.is_empty());

    cw.unauthorized = false;
    let mut result = measure(&mut client, &mut cw, endpoint, start);
    assert_eq!(cw.credential_advertisements.len(), 1);
    cw.unauthorized = true;
    client.tick(&mut cw, start + UDP_OPEN_CREDENTIAL_REFRESH);
    assert!(matches!(
        result.try_recv().unwrap(),
        Err(PeerSpeedTestError::Unauthorized)
    ));
    assert_eq!(cw.credential_advertisements.len(), 1);
    assert!(!client.active());
}

#[test]
fn udp_challenge_on_selected_route_is_confirmed_support_even_when_ready_is_lost() {
    let start = Instant::now();
    let (endpoint, at_client, at_server) = paths(false);
    let (mut client, mut server) = (Engine::default(), Engine::default());
    let (mut cw, mut sw) = (Wire::default(), Wire::default());
    let mut result = measure(&mut client, &mut cw, endpoint, start);
    let mut dropped_ready = 0;
    for tick in 0..400 {
        let now = start + TICK * tick;
        for frame in std::mem::take(&mut cw.frames) {
            server.receive_direct(&mut sw, at_server, &frame, now);
        }
        for frame in std::mem::take(&mut sw.frames) {
            match Message::decode(&frame).unwrap().1 {
                Message::Ready => dropped_ready += 1,
                _ => client.receive_direct(&mut cw, at_client, &frame, now),
            }
        }
        client.tick(&mut cw, now);
        server.tick(&mut sw, now);
    }
    assert!(dropped_ready > 1);
    assert!(matches!(
        result.try_recv().unwrap(),
        Err(PeerSpeedTestError::Timeout)
    ));
}
