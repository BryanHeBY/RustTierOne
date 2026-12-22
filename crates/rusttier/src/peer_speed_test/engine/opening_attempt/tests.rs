use std::time::{Duration, Instant};

use super::*;
use crate::peer_speed_test::{
    MoonMeasurementReply, MoonMeasurementResult, PeerMeasurementMode, PeerMeasurementObserver,
    PeerSpeedTestOptions,
    engine::{Engine, Link, OPERATION_OPEN_TIMEOUT, PendingCompletion, TICK},
    protocol::{Message, Operation, PAYLOAD_BYTES},
};
use crate::{DirectUserMessagePath, NodeId, ResolvedMoonEndpoint, RuntimeError};

const PEER: u64 = 0x23456;
const NETWORK: u64 = 42;
const SOCKET: i64 = crate::moon_tcp::FIRST_STREAM_SOCKET + 21;

#[derive(Default)]
struct Wire {
    sent: Vec<Message>,
    admit_payload: bool,
}

impl Link for Wire {
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        Ok(peer == PEER && network == NETWORK)
    }

    fn send(&mut self, _: u64, _: Route, bytes: &[u8]) -> Result<bool, RuntimeError> {
        let (_, message) = Message::decode(bytes).unwrap();
        if matches!(message, Message::Upload(_)) && !self.admit_payload {
            return Ok(false);
        }
        self.sent.push(message);
        Ok(true)
    }
}

struct Harness {
    engine: Engine,
    wire: Wire,
    now: Instant,
    path: DirectUserMessagePath,
    closed: broadcast::Sender<i64>,
    public: oneshot::Receiver<Result<MoonMeasurementResult, PeerSpeedTestError>>,
    terminal: oneshot::Receiver<Terminal>,
}

impl Harness {
    fn new(mode: PeerMeasurementMode, observer_socket: i64) -> Self {
        let mut engine = Engine::default();
        let mut wire = Wire::default();
        let now = Instant::now();
        let address = "127.0.0.1:9913".parse().unwrap();
        let path = DirectUserMessagePath {
            origin: NodeId(PEER),
            socket: SOCKET,
            remote: address,
        };
        let endpoint = ResolvedMoonEndpoint::stream(13, PEER, address, SOCKET).unwrap();
        let (closed, detach) = broadcast::channel(2);
        let (sender, terminal) = oneshot::channel();
        let (reply, public): (MoonMeasurementReply, _) = oneshot::channel();
        engine.measure_moon_inner(
            &mut wire,
            endpoint,
            NETWORK,
            (PeerSpeedTestOptions::unpaced(500), mode),
            (reply, PeerMeasurementObserver::default()),
            Some(Attempt::new(observer_socket, detach, sender)),
            now,
        );
        Self {
            engine,
            wire,
            now,
            path,
            closed,
            public,
            terminal,
        }
    }

    fn receive(&mut self, message: Message) {
        let key = self.engine.session.as_ref().unwrap().key;
        self.now += TICK;
        self.engine.receive_direct(
            &mut self.wire,
            self.path,
            &message.encode(key, &[0; PAYLOAD_BYTES]),
            self.now,
        );
    }

    fn expire(&mut self) {
        self.engine.tick(&mut self.wire, self.now);
        self.now += OPERATION_OPEN_TIMEOUT + Duration::from_secs(2);
        self.engine.tick(&mut self.wire, self.now);
    }

    fn read(&mut self) -> Terminal {
        self.terminal.try_recv().unwrap()
    }
}

#[test]
fn exact_opening_detach_has_private_witness_without_changing_public_error() {
    let mut h = Harness::new(PeerMeasurementMode::Upload, SOCKET);
    let nonce = h.engine.session.as_ref().unwrap().key.session;
    h.closed.send(SOCKET + 1).unwrap();
    h.closed.send(SOCKET).unwrap();
    h.expire();
    assert!(matches!(
        h.public.try_recv(),
        Ok(Err(PeerSpeedTestError::MeasurementUnconfirmed))
    ));
    assert_eq!(
        h.read(),
        Terminal::FirstOpeningDetach(OpeningDetachWitness {
            socket: SOCKET,
            first_nonce: nonce
        })
    );
    assert!(
        !h.wire
            .sent
            .iter()
            .any(|message| matches!(message, Message::Confirm(_) | Message::Upload(_)))
    );
}

#[test]
fn other_socket_and_missing_detach_do_not_mint_a_witness() {
    let mut h = Harness::new(PeerMeasurementMode::Upload, SOCKET);
    h.closed.send(SOCKET + 1).unwrap();
    h.expire();
    assert_eq!(h.read(), Terminal::NoExactDetach);
}

#[test]
fn wrong_observer_and_lagged_detach_feed_fail_closed() {
    let mut wrong = Harness::new(PeerMeasurementMode::Upload, SOCKET + 1);
    wrong.closed.send(SOCKET + 1).unwrap();
    wrong.expire();
    assert_eq!(wrong.read(), Terminal::ObservationLost);

    let mut lagged = Harness::new(PeerMeasurementMode::Upload, SOCKET);
    for socket in [SOCKET + 1, SOCKET + 2, SOCKET] {
        lagged.closed.send(socket).unwrap();
    }
    lagged.expire();
    assert_eq!(lagged.read(), Terminal::ObservationLost);
}

#[test]
fn confirming_and_exact_detach_share_the_same_public_error_but_no_witness() {
    let mut h = Harness::new(PeerMeasurementMode::Upload, SOCKET);
    h.receive(Message::ChallengeOperation(Operation::Upload, 21));
    assert!(matches!(
        h.engine.session.as_ref().unwrap().stage,
        Stage::Confirming
    ));
    assert!(!h.wire.sent.contains(&Message::Confirm(21)));
    h.closed.send(SOCKET).unwrap();
    h.expire();
    assert!(matches!(
        h.public.try_recv(),
        Ok(Err(PeerSpeedTestError::MeasurementUnconfirmed))
    ));
    assert_eq!(h.read(), Terminal::ConfirmingOrLater);
}

#[test]
fn accepted_payload_is_distinguished_from_backpressure() {
    for admit_payload in [false, true] {
        let mut h = Harness::new(PeerMeasurementMode::Upload, SOCKET);
        h.wire.admit_payload = admit_payload;
        h.receive(Message::ChallengeOperation(Operation::Upload, 21));
        h.engine.tick(&mut h.wire, h.now);
        assert!(h.wire.sent.contains(&Message::Confirm(21)));
        h.receive(Message::Ready);
        h.engine.tick(&mut h.wire, h.now);
        assert_eq!(
            h.wire
                .sent
                .iter()
                .any(|message| matches!(message, Message::Upload(_))),
            admit_payload
        );
        h.closed.send(SOCKET).unwrap();
        h.expire();
        assert!(matches!(
            h.public.try_recv(),
            Ok(Err(PeerSpeedTestError::Timeout))
        ));
        assert_eq!(
            h.read(),
            if admit_payload {
                Terminal::ApplicationTraffic
            } else {
                Terminal::ConfirmingOrLater
            }
        );
    }
}

#[test]
fn later_opening_never_requalifies_after_confirmed_ping() {
    let mut h = Harness::new(PeerMeasurementMode::Both, SOCKET);
    h.receive(Message::ChallengeOperation(Operation::Ping, 21));
    h.receive(Message::Ready);
    let current = h.engine.session.as_mut().unwrap();
    assert!(matches!(current.stage, Stage::Preparing(_)));
    assert!(matches!(
        current
            .finish_completion(
                PendingCompletion::Independent {
                    operation: Operation::Ping,
                    transfer: None,
                    ping: Some((TICK, None)),
                },
                h.now,
            )
            .unwrap(),
        Outcome::Active
    ));
    assert!(matches!(current.stage, Stage::Opening));
    assert_eq!(current.operation, Some(Operation::Download));
    h.closed.send(SOCKET).unwrap();
    h.expire();
    assert!(matches!(
        h.public.try_recv(),
        Ok(Err(PeerSpeedTestError::MeasurementUnconfirmed))
    ));
    assert_eq!(h.read(), Terminal::ConfirmingOrLater);
}

#[test]
fn local_reply_cancellation_dominates_even_with_an_exact_detach() {
    let mut h = Harness::new(PeerMeasurementMode::Upload, SOCKET);
    h.closed.send(SOCKET).unwrap();
    h.public.close();
    h.engine.tick(&mut h.wire, h.now);
    assert_eq!(h.read(), Terminal::CallerDropped);
}

#[test]
fn detach_first_observed_at_or_after_expiry_does_not_mint_a_witness() {
    let mut h = Harness::new(PeerMeasurementMode::Upload, SOCKET);
    h.closed.send(SOCKET).unwrap();
    let expiry = h.engine.session.as_ref().unwrap().expiry;
    h.engine.tick(&mut h.wire, expiry);
    assert_eq!(h.read(), Terminal::NoExactDetach);
}

#[test]
fn cancellation_after_classification_before_public_reply_still_discards_witness() {
    let mut h = Harness::new(PeerMeasurementMode::Upload, SOCKET);
    h.closed.send(SOCKET).unwrap();
    h.engine.tick(&mut h.wire, h.now);
    let session = h.engine.session.as_mut().unwrap();
    let observed = session
        .opening_attempt
        .take()
        .unwrap()
        .classify(session, &Err(PeerSpeedTestError::MeasurementUnconfirmed));
    assert!(matches!(&observed.result, Terminal::FirstOpeningDetach(_)));
    h.public.close();
    let Some(Reply::MoonMeasurement(reply)) = session.reply.take() else {
        panic!("expected the caller's original reply");
    };
    observed.report(
        reply
            .send(Err(PeerSpeedTestError::MeasurementUnconfirmed))
            .is_ok(),
    );
    assert_eq!(h.read(), Terminal::CallerDropped);
}
