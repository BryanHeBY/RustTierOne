//! Pace two one-way transfers and admit only controller-authorized peers.

#[cfg(all(test, feature = "moon-endpoints"))]
pub(crate) mod opening_attempt;
mod route;
#[cfg(feature = "speed-diagnostics")]
mod sequence;
#[cfg(all(target_os = "android", feature = "speed-diagnostics"))]
pub use sequence::{AndroidSequenceCapture, arm_android_sequence};
mod support;
mod train;

#[cfg(test)]
mod tests;

use std::io;
use std::time::{Duration, Instant};

use crate::{Node, NodeId, RuntimeError, StateStore};

use super::protocol::{Key, Message, Operation, PAYLOAD_BYTES, TYPE_ID, TrainReport, direction};
use super::{
    PeerMeasurementMode, PeerMeasurementObserver, PeerMeasurementResult, PeerReply,
    PeerSpeedTestDirection, PeerSpeedTestError, PeerSpeedTestOptions, PeerSpeedTestPhase,
    PeerSpeedTestProgress, PeerSpeedTestResult, ProgressSender, Reply, SupportReply,
};

use route::Route;
use train::{ReceiveTrain, SendTrain, UNPACED_BATCH};

const HANDSHAKE: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_millis(200);
const COOLDOWN: Duration = Duration::from_secs(1);
// A previous one-shot operation can still occupy the remote slot while its
// terminal message is lost or a diagnostic stream closes. Give the new
// independently authenticated Open time for remote expiry, cooldown, and retries.
const OPERATION_OPEN_TIMEOUT: Duration =
    HANDSHAKE.saturating_add(HANDSHAKE).saturating_add(COOLDOWN);
const CHECK_AUTHORIZATION: Duration = Duration::from_millis(100);
const ADMISSION_INTERVAL: Duration = Duration::from_millis(40);
// One independently authenticated operation per remote peer. A legacy session
// still runs exclusively so its previous scheduling and cooldown are preserved.
const MAX_RESPONDERS: usize = 4;
// A one-second cooldown with one admission per 40 ms plus the active slots.
const MAX_RESPONDER_COOLDOWNS: usize = 32;
const TICK: Duration = Duration::from_millis(10);
const FIRST_LATENCY_SAMPLE: Duration = Duration::from_millis(250);
const LATENCY_INTERVAL: Duration = Duration::from_secs(1);
// Permit modest compression of receive intervals when path delay decreases.
// Origins still emit at most one probe per second.
const PLAN_RETRY: Duration = Duration::from_millis(175);
const PLAN_FALLBACK: Duration = Duration::from_millis(350);
const PREP_INTERVAL: Duration = Duration::from_millis(240);
const PREP_BUDGET: Duration = Duration::from_millis(900);
const PREP_COUNT: u32 = 3;
const PING_INTERVAL: Duration = Duration::from_millis(550);
const PING_BUDGET: Duration = Duration::from_millis(1750);
const LATENCY_REPLY_INTERVAL: Duration = Duration::from_millis(800);

pub(crate) trait Link {
    fn bulk_ready(&self) -> bool {
        true
    }
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError>;
    fn prepare_support(&mut self, _peer: u64, _network: u64) -> Result<bool, RuntimeError> {
        Ok(false)
    }
    fn send(&mut self, peer: u64, route: Route, payload: &[u8]) -> Result<bool, RuntimeError>;
}

impl<S: StateStore> Link for Node<S> {
    fn bulk_ready(&self) -> bool {
        self.speed_test_egress_ready()
    }
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        Ok(self.peer_has_network_credentials(peer, network))
    }

    fn prepare_support(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        self.prepare_peer_speed_test(peer, network)
            .map_err(Into::into)
    }

    fn send(&mut self, peer: u64, route: Route, payload: &[u8]) -> Result<bool, RuntimeError> {
        let result = match route {
            Route::Peer => self
                .send_user_message(peer, TYPE_ID, payload)
                .map(|()| true)
                .map_err(RuntimeError::from),
            #[cfg(feature = "moon-endpoints")]
            Route::Moon { endpoint, socket } => {
                self.send_moon_speed_message(endpoint, socket, payload)
            }
            #[cfg(feature = "moon-endpoints")]
            Route::DirectReply(path) => self.reply_moon_speed_message(path, payload),
        };
        #[cfg(feature = "speed-diagnostics")]
        sequence::submitted(
            payload,
            match &result {
                Ok(true) => "admitted",
                Ok(false) => "blocked",
                Err(error) => sequence::runtime_failure(error),
            },
        );
        result
    }
}

struct Target {
    peer: u64,
    network: u64,
    route: Route,
}

// The plan is only owned by the local initiator; the remote sees one
// operation per freshly authenticated key, with no implicit continuation.
struct ClientPlan {
    mode: PeerMeasurementMode,
    result: PeerMeasurementResult,
    confirmed: Option<tokio::sync::watch::Sender<Option<PeerMeasurementResult>>>,
}

impl ClientPlan {
    fn first(mode: PeerMeasurementMode) -> Operation {
        match mode {
            PeerMeasurementMode::Ping | PeerMeasurementMode::Both => Operation::Ping,
            PeerMeasurementMode::Download => Operation::Download,
            PeerMeasurementMode::Upload => Operation::Upload,
        }
    }

    fn next(&self, current: Operation) -> Option<Operation> {
        if self.mode != PeerMeasurementMode::Both {
            return None;
        }
        match current {
            Operation::Ping => Some(Operation::Download),
            Operation::Download => Some(Operation::Upload),
            Operation::Upload => None,
        }
    }
}

pub(crate) struct Engine {
    respondent: bool,
    session: Option<Session>,
    cooldown: Option<Instant>,
    next_admission: Option<Instant>,
    responders: Vec<Session>,
    responder_cooldowns: Vec<(u64, Instant)>,
    bulk_cursor: usize,
    support: support::Checks,
}

impl Default for Engine {
    fn default() -> Self {
        Self::with_respondent(true)
    }
}

impl Engine {
    pub(crate) fn with_respondent(respondent: bool) -> Self {
        Self {
            respondent,
            session: None,
            cooldown: None,
            next_admission: None,
            responders: Vec::new(),
            responder_cooldowns: Vec::new(),
            bulk_cursor: 0,
            support: support::Checks::default(),
        }
    }

    #[cfg(test)]
    fn active(&self) -> bool {
        self.session.is_some() || !self.responders.is_empty()
    }

    pub(crate) fn delay(&self, now: Instant) -> Option<Duration> {
        self.session
            .iter()
            .chain(&self.responders)
            .map(Session::delay)
            .chain(self.support.delay(now))
            .min()
    }

    pub(crate) fn check_support(
        &mut self,
        link: &mut impl Link,
        peer: u64,
        network: u64,
        reply: SupportReply,
        now: Instant,
    ) {
        self.support.start(link, peer, network, reply, now);
    }

    pub(crate) fn set_respondent(&mut self, link: &mut impl Link, enabled: bool, now: Instant) {
        self.respondent = enabled;
        if !enabled {
            while let Some(session) = self.responders.pop() {
                session.cancel(link);
                self.remember_responder_cooldown(session.peer, now);
            }
            if self.session.as_ref().is_some_and(Session::is_responder)
                && let Some(session) = self.session.take()
            {
                session.cancel(link);
                self.cooldown = Some(now + COOLDOWN);
            }
        }
    }

    pub(crate) fn start(
        &mut self,
        link: &mut impl Link,
        peer: u64,
        network: u64,
        options: PeerSpeedTestOptions,
        (reply, progress): (PeerReply, ProgressSender),
        now: Instant,
    ) {
        self.begin(
            link,
            Target {
                peer,
                network,
                route: Route::Peer,
            },
            options,
            (Reply::Peer(reply), progress),
            now,
        );
    }

    #[cfg(feature = "moon-endpoints")]
    pub(crate) fn start_moon(
        &mut self,
        link: &mut impl Link,
        endpoint: crate::ResolvedMoonEndpoint,
        network: u64,
        options: PeerSpeedTestOptions,
        (reply, progress): (super::MoonReply, ProgressSender),
        now: Instant,
    ) {
        self.begin(
            link,
            Target {
                peer: endpoint.root,
                network,
                route: Route::moon(endpoint),
            },
            options,
            (Reply::Moon(reply), progress),
            now,
        );
    }

    pub(crate) fn measure(
        &mut self,
        link: &mut impl Link,
        peer: u64,
        network: u64,
        (options, mode): (PeerSpeedTestOptions, PeerMeasurementMode),
        (reply, observer): (super::MeasurementReply, PeerMeasurementObserver),
        now: Instant,
    ) {
        self.begin_measurement(
            link,
            Target {
                peer,
                network,
                route: Route::Peer,
            },
            options,
            mode,
            (Reply::Measurement(reply), observer),
            #[cfg(all(test, feature = "moon-endpoints"))]
            None,
            now,
        );
    }

    #[cfg(feature = "moon-endpoints")]
    pub(crate) fn measure_moon(
        &mut self,
        link: &mut impl Link,
        endpoint: crate::ResolvedMoonEndpoint,
        network: u64,
        (options, mode): (PeerSpeedTestOptions, PeerMeasurementMode),
        (reply, observer): (super::MoonMeasurementReply, PeerMeasurementObserver),
        now: Instant,
    ) {
        self.measure_moon_inner(
            link,
            endpoint,
            network,
            (options, mode),
            (reply, observer),
            #[cfg(all(test, feature = "moon-endpoints"))]
            None,
            now,
        );
    }

    #[cfg(feature = "moon-endpoints")]
    #[allow(clippy::too_many_arguments)] // The extra argument is test-only.
    pub(crate) fn measure_moon_inner(
        &mut self,
        link: &mut impl Link,
        endpoint: crate::ResolvedMoonEndpoint,
        network: u64,
        (options, mode): (PeerSpeedTestOptions, PeerMeasurementMode),
        (reply, observer): (super::MoonMeasurementReply, PeerMeasurementObserver),
        #[cfg(all(test, feature = "moon-endpoints"))] attempt: Option<opening_attempt::Attempt>,
        now: Instant,
    ) {
        self.begin_measurement(
            link,
            Target {
                peer: endpoint.root,
                network,
                route: Route::moon(endpoint),
            },
            options,
            mode,
            (Reply::MoonMeasurement(reply), observer),
            #[cfg(all(test, feature = "moon-endpoints"))]
            attempt,
            now,
        );
    }

    #[allow(clippy::too_many_arguments)] // The extra argument is test-only.
    fn begin_measurement(
        &mut self,
        link: &mut impl Link,
        Target {
            peer,
            network,
            route,
        }: Target,
        options: PeerSpeedTestOptions,
        mode: PeerMeasurementMode,
        (reply, observer): (Reply, PeerMeasurementObserver),
        #[cfg(all(test, feature = "moon-endpoints"))] attempt: Option<opening_attempt::Attempt>,
        now: Instant,
    ) {
        if reply.is_closed() {
            return;
        }
        let start = (|| {
            let options = options.validate_measurement()?;
            if peer == 0 || peer >> 40 != 0 || network == 0 {
                return Err(PeerSpeedTestError::InvalidOptions);
            }
            // A finished local request holds no resources. The responder
            // still enforces its cooldown; this fresh Open is retried within
            // its normal bounded deadline until the peer can accept it.
            if self.session.is_some() {
                return Err(PeerSpeedTestError::Busy);
            }
            if !link.authorize(peer, network)? {
                return Err(PeerSpeedTestError::Unauthorized);
            }
            let key = Key {
                session: nonce()?,
                network,
            };
            let mut session = Session::new(peer, key, route, options, Stage::Opening, now)?;
            let operation = ClientPlan::first(mode);
            session.operation = Some(operation);
            session.expiry = now + OPERATION_OPEN_TIMEOUT;
            session.send(link, Message::OpenOperation(operation, options))?;
            session.retry = Some((Message::OpenOperation(operation, options), now + RETRY));
            Ok(session)
        })();
        match start {
            Ok(mut session) => {
                session.plan = Some(ClientPlan {
                    mode,
                    result: PeerMeasurementResult {
                        peer_id: peer,
                        network_id: network,
                        rtt: Duration::ZERO,
                        jitter: None,
                        upload: None,
                        download: None,
                    },
                    confirmed: observer.confirmed,
                });
                session.reply = Some(reply);
                session.progress = observer.progress.map(ProgressTap::new);
                #[cfg(all(test, feature = "moon-endpoints"))]
                {
                    session.opening_attempt = attempt.map(|attempt| attempt.bind(&session));
                }
                self.session = Some(session);
            }
            Err(error) => reply.fail(error),
        }
    }

    fn begin(
        &mut self,
        link: &mut impl Link,
        Target {
            peer,
            network,
            route,
        }: Target,
        options: PeerSpeedTestOptions,
        (reply, progress): (Reply, ProgressSender),
        now: Instant,
    ) {
        if reply.is_closed() {
            return;
        }
        let start = (|| {
            let options = options.validate()?;
            if peer == 0 || peer >> 40 != 0 || network == 0 {
                return Err(PeerSpeedTestError::InvalidOptions);
            }
            if !self.available(now) {
                return Err(PeerSpeedTestError::Busy);
            }
            if !link.authorize(peer, network)? {
                return Err(PeerSpeedTestError::Unauthorized);
            }
            let key = Key {
                session: nonce()?,
                network,
            };
            let session = Session::new(peer, key, route, options, Stage::Opening, now)?;
            let message = if progress.is_some() {
                Message::OpenReversed(options)
            } else {
                Message::Open(options)
            };
            session.send(link, message)?;
            Ok(session)
        })();
        match start {
            Ok(mut session) => {
                session.proposed_plan = progress.is_some();
                session.retry = Some(if session.proposed_plan {
                    (Message::OpenReversed(options), now + PLAN_RETRY)
                } else {
                    (Message::Open(options), now + RETRY)
                });
                session.reply = Some(reply);
                session.progress = progress.map(ProgressTap::new);
                self.session = Some(session);
            }
            Err(error) => {
                reply.fail(error);
            }
        }
    }

    pub(crate) fn receive(
        &mut self,
        link: &mut impl Link,
        origin: NodeId,
        bytes: &[u8],
        now: Instant,
    ) {
        self.receive_from(link, origin.as_u64(), Route::Peer, bytes, now);
    }

    #[cfg(feature = "moon-endpoints")]
    pub(crate) fn receive_direct(
        &mut self,
        link: &mut impl Link,
        path: crate::DirectUserMessagePath,
        bytes: &[u8],
        now: Instant,
    ) {
        self.receive_from(
            link,
            path.origin.as_u64(),
            Route::DirectReply(path),
            bytes,
            now,
        );
    }

    fn receive_from(
        &mut self,
        link: &mut impl Link,
        peer: u64,
        source: Route,
        bytes: &[u8],
        now: Instant,
    ) {
        let Some((key, message)) = Message::decode(bytes) else {
            return;
        };
        match message {
            Message::CapabilityQuery => {
                if self.respondent && matches!(source, Route::Peer) {
                    self.support.respond(link, peer, key, now);
                }
                return;
            }
            Message::CapabilityReply { moon_endpoint } => {
                if matches!(source, Route::Peer) {
                    self.support.confirm(link, peer, key, moon_endpoint, now);
                }
                return;
            }
            _ => {}
        }
        if let Some(session) = self.session.as_mut()
            && session.matches_identity(peer, key)
        {
            if let Some(outcome) = session.receive_on(link, source, message, bytes, now) {
                self.finish(outcome, now);
            }
            return;
        }
        if let Some(index) = self
            .responders
            .iter()
            .position(|session| session.matches_identity(peer, key))
        {
            if let Some(outcome) =
                self.responders[index].receive_on(link, source, message, bytes, now)
            {
                self.finish_responder(index, outcome, now);
            }
            return;
        }
        let (options, reversed, operation) = match message {
            Message::Open(options) => (options, false, None),
            Message::OpenReversed(options) => (options, true, None),
            Message::OpenOperation(operation, options) => (options, false, Some(operation)),
            _ => return,
        };
        self.responder_cooldowns.retain(|&(_, expiry)| now < expiry);
        let admitted = if operation.is_some() {
            self.session
                .as_ref()
                .is_none_or(|session| !session.is_responder() && session.operation.is_some())
                && self.responders.len() < MAX_RESPONDERS
                && self.responder_cooldowns.len() < MAX_RESPONDER_COOLDOWNS
                && !self.responders.iter().any(|session| session.peer == peer)
                && !self
                    .responder_cooldowns
                    .iter()
                    .any(|&(known, _)| known == peer)
        } else {
            self.available(now)
        };
        if !self.respondent || !admitted || self.next_admission.is_some_and(|next| now < next) {
            return;
        }
        if !link.authorize(peer, key.network).unwrap_or(false) {
            #[cfg(feature = "speed-diagnostics")]
            sequence::event(
                key.session,
                "rx",
                "admission",
                bytes,
                "authorization-denied",
            );
            return;
        }
        #[cfg(feature = "speed-diagnostics")]
        sequence::event(key.session, "rx", "admission", bytes, "authorized-open");
        let Ok(proof) = nonce() else {
            return;
        };
        if let Ok(mut session) =
            Session::new(peer, key, source, options, Stage::Unconfirmed(proof), now)
        {
            session.reversed = reversed;
            session.operation = operation;
            if matches!(session.send(link, session.challenge(proof)), Ok(true)) {
                self.next_admission = Some(now + ADMISSION_INTERVAL);
                if operation.is_some() {
                    self.responders.push(session);
                } else {
                    self.session = Some(session);
                }
            }
        }
    }

    pub(crate) fn tick(&mut self, link: &mut impl Link, now: Instant) {
        self.support.tick(link, now);
        let senders = self
            .session
            .iter()
            .chain(&self.responders)
            .filter(|session| session.bulk_sent().is_some())
            .count();
        let quantum = (senders > 1).then(|| (UNPACED_BATCH / senders).max(1));
        // Slot 0 is the primary, slots 1..=n are the responders. Rotating
        // those two groups separately can keep the same responder in the
        // middle forever when the shared queue has only one slot left.
        let slots = self.responders.len() + 1;
        let mut slot = self.bulk_cursor % slots;
        let mut advanced = false;
        for _ in 0..slots {
            if slot > self.responders.len() {
                slot = 0;
            }
            let session = if slot == 0 {
                let Some(primary) = &mut self.session else {
                    slot += 1;
                    continue;
                };
                primary
            } else {
                &mut self.responders[slot - 1]
            };
            let before = session.bulk_sent();
            let outcome = session.poll(link, now, quantum);
            // Advance past the first successful shared-queue sender. A
            // private TCP queue can progress while that queue is full and
            // must not consume a shared turn. Still poll every session for
            // cancellation, authorization and control frames.
            if !advanced
                && !session.route.has_stream_queue()
                && let (Some(old), Some(new)) = (before, session.bulk_sent())
                && new > old
            {
                self.bulk_cursor = slot + 1;
                advanced = true;
            }
            if slot == 0 {
                self.finish(outcome, now);
            } else if !matches!(outcome, Ok(Outcome::Active)) {
                self.finish_responder(slot - 1, outcome, now);
                // Removal shifts the next responder into the same slot.
                continue;
            }
            slot += 1;
        }
    }

    fn available(&self, now: Instant) -> bool {
        self.session.is_none()
            && self.responders.is_empty()
            && self.cooldown.is_none_or(|expiry| now >= expiry)
    }

    fn remember_responder_cooldown(&mut self, peer: u64, now: Instant) {
        self.responder_cooldowns.retain(|&(_, expiry)| now < expiry);
        self.responder_cooldowns.push((peer, now + COOLDOWN));
    }

    fn finish_responder(
        &mut self,
        index: usize,
        outcome: Result<Outcome, PeerSpeedTestError>,
        now: Instant,
    ) {
        if matches!(outcome, Ok(Outcome::Active)) {
            return;
        }
        let session = self.responders.remove(index);
        if self.bulk_cursor > index + 1 {
            self.bulk_cursor -= 1;
        }
        #[cfg(feature = "speed-diagnostics")]
        session.record_end(&outcome);
        self.remember_responder_cooldown(session.peer, now);
    }

    fn finish(&mut self, outcome: Result<Outcome, PeerSpeedTestError>, now: Instant) {
        if matches!(outcome, Ok(Outcome::Active)) {
            return;
        }
        self.cooldown = Some(now + COOLDOWN);
        let Some(session) = self.session.take() else {
            return;
        };
        #[cfg(all(test, feature = "moon-endpoints"))]
        let mut session = session;
        #[cfg(all(test, feature = "moon-endpoints"))]
        let observed = session
            .opening_attempt
            .take()
            .map(|attempt| attempt.classify(&session, &outcome));
        #[cfg(all(test, feature = "moon-endpoints"))]
        let mut delivered = false;
        #[cfg(feature = "speed-diagnostics")]
        session.record_end(&outcome);
        if let Some(reply) = session.reply {
            match outcome {
                Ok(Outcome::Completed(result)) => match reply {
                    Reply::Peer(reply) => {
                        let _ = reply.send(Ok(result));
                    }
                    #[cfg(feature = "moon-endpoints")]
                    Reply::Moon(reply) => {
                        let result = match session.route {
                            Route::Moon {
                                endpoint,
                                socket: Some(local_socket),
                            } => Ok(super::MoonSpeedTestResult {
                                endpoint,
                                local_socket,
                                measurement: result,
                            }),
                            _ => Err(PeerSpeedTestError::Unavailable),
                        };
                        let _ = reply.send(result);
                    }
                    _ => reply.fail(PeerSpeedTestError::Unavailable),
                },
                Ok(Outcome::Measured(result)) => match reply {
                    Reply::Measurement(reply) => {
                        let _ = reply.send(Ok(result));
                    }
                    #[cfg(feature = "moon-endpoints")]
                    Reply::MoonMeasurement(reply) => {
                        let result = match session.route {
                            Route::Moon {
                                endpoint,
                                socket: Some(local_socket),
                            } => Ok(super::MoonMeasurementResult {
                                endpoint,
                                local_socket,
                                measurement: result,
                            }),
                            _ => Err(PeerSpeedTestError::Unavailable),
                        };
                        let _ = reply.send(result);
                    }
                    _ => reply.fail(PeerSpeedTestError::Unavailable),
                },
                Err(error) => {
                    #[cfg(all(test, feature = "moon-endpoints"))]
                    match reply {
                        Reply::MoonMeasurement(reply) => {
                            delivered = reply.send(Err(error)).is_ok();
                        }
                        reply => reply.fail(error),
                    }
                    #[cfg(not(all(test, feature = "moon-endpoints")))]
                    reply.fail(error);
                }
                _ => {}
            }
        }
        #[cfg(all(test, feature = "moon-endpoints"))]
        if let Some(observed) = observed {
            observed.report(delivered);
        }
    }
}

fn nonce() -> Result<u64, RuntimeError> {
    getrandom::u64()
        .map(|value| value.max(1))
        .map_err(|error| io::Error::other(error.to_string()).into())
}

enum Outcome {
    Active,
    Completed(PeerSpeedTestResult),
    Measured(PeerMeasurementResult),
    RemoteCompleted,
    Dropped,
}

enum Stage {
    Opening,
    Unconfirmed(u64),
    Confirming,
    SendUpload(SendTrain),
    ReceiveUpload(ReceiveTrain),
    WaitUploadReport(TrainReport),
    WaitDownloadStart,
    SendDownload(SendTrain),
    ReceiveDownload(ReceiveTrain),
    WaitComplete,
    Preparing(Prep),
    WaitPingComplete,
    WaitUploadStart,
    AwaitUploadReady,
    WaitReverseComplete,
    SendComplete {
        pending: PendingCompletion,
        retry_at: Instant,
    },
}

#[cfg(feature = "speed-diagnostics")]
impl Stage {
    fn label(&self) -> &'static str {
        match self {
            Self::Opening => "opening",
            Self::Unconfirmed(_) => "unconfirmed",
            Self::Confirming => "confirming",
            Self::SendUpload(_) => "send-upload",
            Self::ReceiveUpload(_) => "receive-upload",
            Self::WaitUploadReport(_) => "wait-upload-report",
            Self::WaitDownloadStart => "wait-download-start",
            Self::SendDownload(_) => "send-download",
            Self::ReceiveDownload(_) => "receive-download",
            Self::WaitComplete => "wait-complete",
            Self::Preparing(_) => "preparing",
            Self::WaitPingComplete => "wait-ping-complete",
            Self::WaitUploadStart => "wait-upload-start",
            Self::AwaitUploadReady => "await-upload-ready",
            Self::WaitReverseComplete => "wait-reverse-complete",
            Self::SendComplete { .. } => "send-complete",
        }
    }
}

#[derive(Clone, Copy)]
enum PendingCompletion {
    Independent {
        operation: Operation,
        transfer: Option<PeerSpeedTestDirection>,
        ping: Option<(Duration, Option<Duration>)>,
    },
    Legacy(PeerSpeedTestResult),
}

struct Prep {
    interval: Duration,
    started: Instant,
    next: Instant,
    probes: u32,
    // Ping spacing limits the probe rate, not the RTT. Keep each nonce
    // until its first reply or the end of this bounded preparation stage.
    pending: [Option<(u64, Instant)>; PREP_COUNT as usize],
    previous: Option<Duration>,
    rtt_sum: Duration,
    samples: u32,
    delta_sum: Duration,
    deltas: u32,
}

impl Prep {
    fn new(now: Instant) -> Self {
        Self::with_interval(now, PREP_INTERVAL)
    }

    fn with_interval(now: Instant, interval: Duration) -> Self {
        Self {
            interval,
            started: now,
            next: now,
            probes: 0,
            pending: [None; PREP_COUNT as usize],
            previous: None,
            rtt_sum: Duration::ZERO,
            samples: 0,
            delta_sum: Duration::ZERO,
            deltas: 0,
        }
    }

    fn mean_rtt(&self) -> Option<Duration> {
        self.rtt_sum.checked_div(self.samples)
    }

    fn jitter(&self) -> Option<Duration> {
        self.delta_sum.checked_div(self.deltas)
    }

    fn observe(&mut self, reply: u64, now: Instant) -> Option<Duration> {
        let pending = self
            .pending
            .iter_mut()
            .find(|slot| slot.is_some_and(|(nonce, _)| nonce == reply))?;
        let (_, sent) = pending.take()?;
        // The legacy warmup still samples one interval at a time.
        if self.interval == PREP_INTERVAL && now >= sent + self.interval {
            return None;
        }
        let sample = now.saturating_duration_since(sent);
        self.rtt_sum += sample;
        self.samples += 1;
        if let Some(previous) = self.previous.replace(sample) {
            self.delta_sum += previous.abs_diff(sample);
            self.deltas += 1;
        }
        self.jitter()
    }
}

struct ProgressTap {
    sender: tokio::sync::mpsc::Sender<PeerSpeedTestProgress>,
    phase: PeerSpeedTestPhase,
    started: Option<Instant>,
    last: Option<(Instant, u32)>,
    probe_at: Option<Instant>,
    pending_probe: Option<(u64, Instant, PeerSpeedTestPhase)>,
    loaded_rtt: Option<Duration>,
    idle_rtt: Option<Duration>,
    jitter: Option<Duration>,
}

impl ProgressTap {
    fn new(sender: tokio::sync::mpsc::Sender<PeerSpeedTestProgress>) -> Self {
        Self {
            sender,
            phase: PeerSpeedTestPhase::Latency,
            started: None,
            last: None,
            probe_at: None,
            pending_probe: None,
            loaded_rtt: None,
            idle_rtt: None,
            jitter: None,
        }
    }

    fn ping(&self, rtt: Duration) {
        let _ = self.sender.try_send(PeerSpeedTestProgress {
            phase: PeerSpeedTestPhase::Latency,
            elapsed: Duration::ZERO,
            bits_per_second: None,
            rtt: Some(self.idle_rtt.unwrap_or(rtt)),
            loaded_rtt: None,
            jitter: self.jitter,
        });
    }

    fn sample(&mut self, phase: PeerSpeedTestPhase, packets: u32, rtt: Duration, now: Instant) {
        if self.phase != phase {
            self.phase = phase;
            self.started = Some(now);
            self.last = Some((now, packets));
            self.probe_at = Some(now + FIRST_LATENCY_SAMPLE);
            self.pending_probe = None;
            self.loaded_rtt = None;
            let _ = self.sender.try_send(PeerSpeedTestProgress {
                phase,
                elapsed: Duration::ZERO,
                bits_per_second: None,
                rtt: Some(self.idle_rtt.unwrap_or(rtt)),
                loaded_rtt: None,
                jitter: self.jitter,
            });
            return;
        }
        let (Some(started), Some((last, previous))) = (self.started, self.last) else {
            return;
        };
        let span = now.saturating_duration_since(last);
        if span < Duration::from_millis(125) {
            return;
        }
        self.last = Some((now, packets));
        let bits = f64::from(packets.saturating_sub(previous)) * (PAYLOAD_BYTES as f64) * 8.0;
        let _ = self.sender.try_send(PeerSpeedTestProgress {
            phase,
            elapsed: now.saturating_duration_since(started),
            bits_per_second: Some(bits / span.as_secs_f64()),
            rtt: Some(self.idle_rtt.unwrap_or(rtt)),
            loaded_rtt: self.loaded_rtt,
            jitter: self.jitter,
        });
    }

    fn prepare_probe(&mut self, now: Instant) -> Option<u64> {
        if now < self.probe_at? {
            return None;
        }
        self.probe_at = Some(now + LATENCY_INTERVAL);
        self.pending_probe = None;
        let nonce = nonce().ok()?;
        self.pending_probe = Some((nonce, now, self.phase));
        Some(nonce)
    }

    fn defer_probe(&mut self, now: Instant) {
        self.pending_probe = None;
        self.probe_at = Some(now);
    }

    fn lookup_reply(&mut self, reply: u64, rtt: Duration, now: Instant) {
        let Some((nonce, sent, phase)) = self.pending_probe else {
            return;
        };
        if nonce != reply
            || phase != self.phase
            || now.saturating_duration_since(sent) >= LATENCY_INTERVAL
        {
            return;
        }
        let Some(started) = self.started else { return };
        self.pending_probe = None;
        let loaded_rtt = now.saturating_duration_since(sent);
        self.loaded_rtt = Some(loaded_rtt);
        let _ = self.sender.try_send(PeerSpeedTestProgress {
            phase,
            elapsed: now.saturating_duration_since(started),
            bits_per_second: None,
            rtt: Some(self.idle_rtt.unwrap_or(rtt)),
            loaded_rtt: Some(loaded_rtt),
            jitter: self.jitter,
        });
    }
}

struct Session {
    peer: u64,
    key: Key,
    route: Route,
    options: PeerSpeedTestOptions,
    pattern: [u8; PAYLOAD_BYTES],
    opened: Instant,
    rtt: Duration,
    expiry: Instant,
    authorization: Instant,
    retry: Option<(Message, Instant)>,
    stage: Stage,
    reply: Option<Reply>,
    upload: Option<PeerSpeedTestDirection>,
    download: Option<PeerSpeedTestDirection>,
    operation: Option<Operation>,
    plan: Option<ClientPlan>,
    proposed_plan: bool,
    reversed: bool,
    prep_nonces: [u64; PREP_COUNT as usize],
    legacy_opened: Option<Instant>,
    progress: Option<ProgressTap>,
    last_latency_reply: Option<Instant>,
    #[cfg(all(test, feature = "moon-endpoints"))]
    opening_attempt: Option<opening_attempt::Attempt>,
}

impl Session {
    fn new(
        peer: u64,
        key: Key,
        route: Route,
        options: PeerSpeedTestOptions,
        stage: Stage,
        now: Instant,
    ) -> Result<Self, RuntimeError> {
        let mut pattern = [0; PAYLOAD_BYTES];
        getrandom::fill(&mut pattern).map_err(|error| io::Error::other(error.to_string()))?;
        Ok(Self {
            peer,
            key,
            route,
            options,
            pattern,
            opened: now,
            rtt: Duration::ZERO,
            expiry: now + HANDSHAKE,
            authorization: now + CHECK_AUTHORIZATION,
            retry: None,
            stage,
            reply: None,
            upload: None,
            download: None,
            operation: None,
            plan: None,
            proposed_plan: false,
            reversed: false,
            prep_nonces: [0; PREP_COUNT as usize],
            legacy_opened: None,
            progress: None,
            last_latency_reply: None,
            #[cfg(all(test, feature = "moon-endpoints"))]
            opening_attempt: None,
        })
    }

    fn matches_identity(&self, peer: u64, key: Key) -> bool {
        self.peer == peer && self.key == key
    }

    fn is_responder(&self) -> bool {
        self.reply.is_none()
    }

    fn bulk_sent(&self) -> Option<u32> {
        match &self.stage {
            Stage::SendUpload(train) | Stage::SendDownload(train) => Some(train.sent),
            _ => None,
        }
    }

    fn delay(&self) -> Duration {
        if self.options.is_unpaced()
            && let Stage::SendUpload(train) | Stage::SendDownload(train) = &self.stage
        {
            return train.retry_delay();
        }
        TICK
    }

    fn receive_on(
        &mut self,
        link: &mut impl Link,
        source: Route,
        message: Message,
        _bytes: &[u8],
        now: Instant,
    ) -> Option<Result<Outcome, PeerSpeedTestError>> {
        let matches_path = self.route.accepts(source);
        #[cfg(feature = "speed-diagnostics")]
        sequence::event(
            self.key.session,
            "rx",
            self.stage.label(),
            _bytes,
            match (&self.stage, message) {
                _ if !matches_path => "wrong-path",
                (Stage::ReceiveDownload(train), Message::Download(_))
                | (Stage::ReceiveUpload(train), Message::Upload(_))
                    if train.past_window(now) =>
                {
                    "tail"
                }
                _ => "matched",
            },
        );
        if !matches_path {
            return None;
        }
        #[cfg(feature = "moon-endpoints")]
        if matches!(self.stage, Stage::Opening) && self.accepts_challenge(message) {
            self.route.bind(source);
        }
        let outcome = self
            .receive(link, message, now)
            .map_err(|error| self.map_error(error));
        if matches!(&outcome, Err(error) if !matches!(error, PeerSpeedTestError::Cancelled)) {
            self.cancel(link);
        }
        Some(outcome)
    }

    fn poll(
        &mut self,
        link: &mut impl Link,
        now: Instant,
        quantum: Option<usize>,
    ) -> Result<Outcome, PeerSpeedTestError> {
        let outcome = self
            .tick(link, now, quantum)
            .map_err(|error| self.map_error(error));
        if outcome.is_err() || matches!(outcome, Ok(Outcome::Dropped)) {
            self.cancel(link);
        }
        outcome
    }

    fn map_error(&self, error: PeerSpeedTestError) -> PeerSpeedTestError {
        if self.route.is_moon_tcp()
            && matches!(
                &error,
                PeerSpeedTestError::Runtime(RuntimeError::Io(io))
                    if matches!(io.kind(), io::ErrorKind::NotConnected | io::ErrorKind::BrokenPipe)
            )
        {
            if matches!(self.stage, Stage::Opening | Stage::Confirming) {
                PeerSpeedTestError::MeasurementUnconfirmed
            } else {
                PeerSpeedTestError::Timeout
            }
        } else {
            error
        }
    }

    #[cfg(feature = "speed-diagnostics")]
    fn record_end(&self, outcome: &Result<Outcome, PeerSpeedTestError>) {
        sequence::event(
            self.key.session,
            "end",
            self.stage.label(),
            &[],
            match outcome {
                Ok(Outcome::Measured(_) | Outcome::Completed(_)) => "complete",
                Ok(Outcome::RemoteCompleted) => "remote-complete",
                Ok(Outcome::Dropped) => "dropped",
                Ok(Outcome::Active) => "active",
                Err(PeerSpeedTestError::Timeout) => "timeout",
                Err(PeerSpeedTestError::MeasurementUnconfirmed) => "unconfirmed",
                Err(PeerSpeedTestError::Cancelled) => "cancelled",
                Err(PeerSpeedTestError::Runtime(error)) => sequence::runtime_failure(error),
                Err(_) => "error",
            },
        );
    }

    fn accepts_challenge(&self, message: Message) -> bool {
        if let Some(expected) = self.operation {
            return matches!(message, Message::ChallengeOperation(op, proof) if op == expected && proof != 0);
        }
        match message {
            Message::Challenge(proof) => proof != 0,
            Message::ChallengeReversed(proof) => proof != 0 && self.proposed_plan,
            _ => false,
        }
    }

    fn challenge(&self, nonce: u64) -> Message {
        if let Some(operation) = self.operation {
            Message::ChallengeOperation(operation, nonce)
        } else if self.reversed {
            Message::ChallengeReversed(nonce)
        } else {
            Message::Challenge(nonce)
        }
    }

    fn send(&self, link: &mut impl Link, message: Message) -> Result<bool, RuntimeError> {
        link.send(
            self.peer,
            self.route,
            &message.encode(self.key, &self.pattern),
        )
    }

    fn cancel(&self, link: &mut impl Link) {
        if !matches!(self.stage, Stage::Unconfirmed(_)) {
            let _ = self.send(link, Message::Cancel);
        }
    }

    fn advance(&mut self, stage: Stage, retry: Option<Message>, timeout: Duration, now: Instant) {
        let receiver_owned = self.receiver_owned_download();
        if let Some(progress) = &mut self.progress {
            let phase = match stage {
                Stage::SendUpload(_) => Some(PeerSpeedTestPhase::Upload),
                Stage::ReceiveDownload(_) if !receiver_owned => Some(PeerSpeedTestPhase::Download),
                _ => None,
            };
            if let Some(phase) = phase {
                progress.sample(phase, 0, self.rtt, now);
            }
        }
        #[cfg(feature = "speed-diagnostics")]
        sequence::event(
            self.key.session,
            "stage",
            self.stage.label(),
            &[],
            stage.label(),
        );
        #[cfg(all(test, feature = "moon-endpoints"))]
        if let Some(attempt) = &mut self.opening_attempt {
            attempt.enter(&stage);
        }
        self.stage = stage;
        self.retry = retry.map(|message| (message, now));
        self.expiry = now + timeout;
    }

    fn check(&mut self, link: &mut impl Link, now: Instant) -> Result<(), PeerSpeedTestError> {
        if !link.authorize(self.peer, self.key.network)? {
            return Err(PeerSpeedTestError::Unauthorized);
        }
        self.authorization = now + CHECK_AUTHORIZATION;
        Ok(())
    }

    fn receive(
        &mut self,
        link: &mut impl Link,
        message: Message,
        now: Instant,
    ) -> Result<Outcome, PeerSpeedTestError> {
        if matches!(message, Message::Cancel) {
            return Err(PeerSpeedTestError::Cancelled);
        }
        let receive_deadline = self
            .expiry
            .max(self.settle_deadline().unwrap_or(self.expiry));
        if now >= receive_deadline || self.reply.as_ref().is_some_and(Reply::is_closed) {
            #[cfg(feature = "speed-diagnostics")]
            sequence::event(
                self.key.session,
                "reject",
                self.stage.label(),
                &[],
                "deadline-or-closed",
            );
            return Ok(Outcome::Active);
        }
        // Route, nonce key, identity, and session were checked by receive_from.
        // Optional probes neither extend the session deadline nor change a result.
        let receiver_owned = self.receiver_owned_download();
        match message {
            Message::PrepProbe(probe)
                if self.reply.is_none()
                    && ((self.reversed && matches!(self.stage, Stage::WaitDownloadStart))
                        || (self.operation == Some(Operation::Ping)
                            && matches!(self.stage, Stage::WaitPingComplete)))
                    && self.prep_nonces.contains(&0)
                    && !self.prep_nonces.contains(&probe)
                    && self
                        .last_latency_reply
                        .is_none_or(|last| now >= last + Duration::from_millis(180)) =>
            {
                self.check(link, now)?;
                if let Some(slot) = self.prep_nonces.iter_mut().find(|nonce| **nonce == 0) {
                    *slot = probe;
                }
                self.last_latency_reply = Some(now);
                let _ = self.send(link, Message::PrepReply(probe));
                return Ok(Outcome::Active);
            }
            Message::PrepReply(reply) => {
                if let Stage::Preparing(prep) = &mut self.stage
                    && now
                        < prep.started
                            + if self.operation == Some(Operation::Ping) {
                                PING_BUDGET
                            } else {
                                PREP_BUDGET
                            }
                {
                    let previous = prep.samples;
                    let jitter = prep.observe(reply, now);
                    if prep.samples != previous
                        && let Some(progress) = &mut self.progress
                    {
                        if self.operation == Some(Operation::Ping) {
                            if let Some(rtt) = prep.mean_rtt() {
                                progress.idle_rtt = Some(rtt);
                                progress.jitter = jitter;
                                progress.ping(rtt);
                            }
                        } else if let Some(jitter) = jitter {
                            progress.jitter = Some(jitter);
                            progress.ping(self.rtt);
                        }
                    }
                }
                return Ok(Outcome::Active);
            }
            Message::LatencyProbe(probe)
                if self.reply.is_none()
                    && matches!(self.stage, Stage::ReceiveUpload(_) | Stage::SendDownload(_))
                    && self
                        .last_latency_reply
                        .is_none_or(|last| now >= last + LATENCY_REPLY_INTERVAL) =>
            {
                self.check(link, now)?;
                self.last_latency_reply = Some(now);
                let _ = self.send(link, Message::LatencyReply(probe));
                return Ok(Outcome::Active);
            }
            Message::LatencyReply(reply)
                if matches!(self.stage, Stage::SendUpload(_) | Stage::ReceiveDownload(_)) =>
            {
                if let Some(progress) = &mut self.progress {
                    progress.lookup_reply(reply, self.rtt, now);
                }
                return Ok(Outcome::Active);
            }
            _ => {}
        }
        let transfer_timeout = if self.operation == Some(Operation::Ping) {
            HANDSHAKE
        } else {
            self.options.duration() + HANDSHAKE
        };
        let challenge_accepted = self.accepts_challenge(message);
        match (&mut self.stage, message) {
            (
                Stage::Opening,
                Message::Challenge(proof)
                | Message::ChallengeReversed(proof)
                | Message::ChallengeOperation(_, proof),
            ) if challenge_accepted => {
                self.reversed = matches!(message, Message::ChallengeReversed(_));
                self.check(link, now)?;
                let opened = if self.reversed {
                    self.opened
                } else {
                    self.legacy_opened.unwrap_or(self.opened)
                };
                self.rtt = self
                    .plan
                    .as_ref()
                    .filter(|plan| {
                        plan.mode == PeerMeasurementMode::Both
                            && self.operation != Some(Operation::Ping)
                    })
                    .map_or_else(
                        || now.saturating_duration_since(opened),
                        |plan| plan.result.rtt,
                    );
                if self.operation.is_none()
                    && let Some(progress) = &self.progress
                {
                    progress.ping(self.rtt);
                }
                self.advance(
                    Stage::Confirming,
                    Some(Message::Confirm(proof)),
                    HANDSHAKE,
                    now,
                );
            }
            (
                Stage::Unconfirmed(proof),
                open @ (Message::Open(_) | Message::OpenReversed(_) | Message::OpenOperation(..)),
            ) if match self.operation {
                Some(op) => open == Message::OpenOperation(op, self.options),
                None => matches!(open, Message::Open(_) | Message::OpenReversed(_)),
            } && now >= self.opened + if self.reversed { PLAN_RETRY } else { RETRY } =>
            {
                // A repeated Open can recover one lost Challenge. Each such response
                // is smaller than its request, and no response is sent from a timer.
                let proof = *proof;
                self.check(link, now)?;
                self.opened = now;
                self.send(link, self.challenge(proof))?;
            }
            (Stage::Unconfirmed(proof), Message::Confirm(answer)) if *proof == answer => {
                self.check(link, now)?;
                self.advance(
                    match self.operation {
                        Some(Operation::Ping) => Stage::WaitPingComplete,
                        Some(Operation::Download) => Stage::WaitDownloadStart,
                        Some(Operation::Upload) => {
                            Stage::ReceiveUpload(ReceiveTrain::new(self.options, now))
                        }
                        None if self.reversed => Stage::WaitDownloadStart,
                        None => Stage::ReceiveUpload(ReceiveTrain::new(self.options, now)),
                    },
                    Some(Message::Ready),
                    transfer_timeout,
                    now,
                );
            }
            (Stage::Confirming, Message::Ready) => {
                self.check(link, now)?;
                let (stage, start) = match self.operation {
                    Some(Operation::Download) => (
                        Stage::ReceiveDownload(ReceiveTrain::new(self.options, now)),
                        Some(Message::StartDownload),
                    ),
                    Some(Operation::Ping) => (
                        Stage::Preparing(Prep::with_interval(now, PING_INTERVAL)),
                        None,
                    ),
                    Some(Operation::Upload) => (Stage::SendUpload(SendTrain::new(now)), None),
                    None if self.reversed => (Stage::Preparing(Prep::new(now)), None),
                    None => (Stage::SendUpload(SendTrain::new(now)), None),
                };
                self.advance(stage, start, transfer_timeout, now);
            }
            (Stage::ReceiveDownload(train), Message::Download(sequence)) if receiver_owned => {
                let before = train.unique;
                train.receive_in_window(sequence, now, self.options.duration(), self.expiry);
                if before == 0
                    && train.unique != 0
                    && let Some(progress) = &mut self.progress
                {
                    progress.sample(PeerSpeedTestPhase::Download, 0, self.rtt, now);
                }
                if train.unique != 0 {
                    #[cfg(all(test, feature = "moon-endpoints"))]
                    if let Some(attempt) = &mut self.opening_attempt {
                        attempt.application_traffic();
                    }
                    self.retry = None;
                }
            }
            // The sender report is not a prerequisite for a local TCP window.
            (Stage::ReceiveDownload(_), Message::DownloadDone(_)) if receiver_owned => {}
            (Stage::ReceiveUpload(train), Message::Upload(sequence))
            | (Stage::ReceiveDownload(train), Message::Download(sequence)) => {
                if !train.past_window(now) {
                    train.receive_measured(sequence, now, self.options.duration());
                    // A valid payload on this authenticated session proves
                    // that its start message arrived. Never retire a final
                    // report or a different stage's retry on that evidence.
                    if train.unique != 0
                        && matches!(
                            self.retry,
                            Some((
                                Message::Ready | Message::ReadyUpload | Message::StartDownload,
                                _
                            ))
                        )
                    {
                        self.retry = None;
                    }
                    #[cfg(all(test, feature = "moon-endpoints"))]
                    if train.unique != 0
                        && let Some(attempt) = &mut self.opening_attempt
                    {
                        attempt.application_traffic();
                    }
                }
            }
            (Stage::ReceiveUpload(train), Message::UploadDone(report))
            | (Stage::ReceiveDownload(train), Message::DownloadDone(report)) => {
                train.finish(report, self.options, now);
                if train.settle_deadline().is_some() {
                    self.retry = None;
                }
            }
            (Stage::WaitUploadReport(report), Message::UploadReport(received))
                if received <= report.sent =>
            {
                if report.sent == 0 {
                    return Err(PeerSpeedTestError::Timeout);
                }
                let upload = direction(*report, received);
                self.check(link, now)?;
                if self.operation == Some(Operation::Upload) {
                    return self.complete_operation(
                        link,
                        Operation::Upload,
                        Some(upload),
                        None,
                        now,
                    );
                }
                if let Some(download) = self.download {
                    return self.start_completion(
                        link,
                        PendingCompletion::Legacy(self.measurement(upload, download)),
                        now,
                    );
                }
                self.upload = Some(upload);
                self.advance(
                    Stage::ReceiveDownload(ReceiveTrain::new(self.options, now)),
                    Some(Message::StartDownload),
                    transfer_timeout,
                    now,
                );
            }
            (Stage::WaitDownloadStart, Message::StartDownload) => {
                self.check(link, now)?;
                self.last_latency_reply = None;
                self.advance(
                    Stage::SendDownload(SendTrain::new(now)),
                    None,
                    transfer_timeout,
                    now,
                );
            }
            (Stage::WaitUploadStart, Message::StartUpload) => {
                self.check(link, now)?;
                self.advance(
                    Stage::ReceiveUpload(ReceiveTrain::new(self.options, now)),
                    Some(Message::ReadyUpload),
                    transfer_timeout,
                    now,
                );
            }
            (Stage::AwaitUploadReady, Message::ReadyUpload) => {
                self.check(link, now)?;
                self.advance(
                    Stage::SendUpload(SendTrain::new(now)),
                    None,
                    transfer_timeout,
                    now,
                );
            }
            (
                Stage::WaitComplete | Stage::WaitReverseComplete | Stage::WaitPingComplete,
                Message::Complete,
            ) => {
                return Ok(Outcome::RemoteCompleted);
            }
            (Stage::SendDownload(_), Message::Complete)
                if self.reply.is_none() && self.operation == Some(Operation::Download) =>
            {
                return Ok(Outcome::RemoteCompleted);
            }
            _ => {}
        }
        Ok(Outcome::Active)
    }

    fn complete_operation(
        &mut self,
        link: &mut impl Link,
        operation: Operation,
        transfer: Option<PeerSpeedTestDirection>,
        ping: Option<(Duration, Option<Duration>)>,
        now: Instant,
    ) -> Result<Outcome, PeerSpeedTestError> {
        self.start_completion(
            link,
            PendingCompletion::Independent {
                operation,
                transfer,
                ping,
            },
            now,
        )
    }

    fn start_completion(
        &mut self,
        link: &mut impl Link,
        pending: PendingCompletion,
        now: Instant,
    ) -> Result<Outcome, PeerSpeedTestError> {
        self.check(link, now)?;
        if self.send(link, Message::Complete)? {
            return self.finish_completion(pending, now);
        }
        // Temporary local backpressure must not discard a validated result. Retain
        // the same authenticated operation and retry only its terminal message.
        self.advance(
            Stage::SendComplete {
                pending,
                retry_at: now + RETRY,
            },
            None,
            HANDSHAKE,
            now,
        );
        Ok(Outcome::Active)
    }

    fn finish_completion(
        &mut self,
        pending: PendingCompletion,
        now: Instant,
    ) -> Result<Outcome, PeerSpeedTestError> {
        let (operation, transfer, ping) = match pending {
            PendingCompletion::Independent {
                operation,
                transfer,
                ping,
            } => (operation, transfer, ping),
            PendingCompletion::Legacy(result) => return Ok(Outcome::Completed(result)),
        };
        let plan = self.plan.as_mut().expect("initiator-only result");
        match operation {
            Operation::Ping => {
                let (rtt, jitter) = ping.expect("authenticated ping timing");
                plan.result.rtt = rtt;
                plan.result.jitter = jitter;
            }
            Operation::Download => plan.result.download = transfer,
            Operation::Upload => plan.result.upload = transfer,
        }
        if plan.mode != PeerMeasurementMode::Both && operation != Operation::Ping {
            plan.result.rtt = self.rtt;
        }
        if let Some(confirmed) = &plan.confirmed {
            confirmed.send_replace(Some(plan.result));
        }
        let Some(next) = plan.next(operation) else {
            return Ok(Outcome::Measured(plan.result));
        };

        // Reserve the same local slot and exact bound route across independent
        // operations. A lost Complete can keep the remote busy until its own
        // deadline and cooldown; retry only the new Open, not previous data.
        self.key.session = nonce()?;
        self.operation = Some(next);
        self.opened = now;
        self.last_latency_reply = None;
        self.advance(
            Stage::Opening,
            Some(Message::OpenOperation(next, self.options)),
            OPERATION_OPEN_TIMEOUT,
            now,
        );
        Ok(Outcome::Active)
    }

    fn measurement(
        &self,
        upload: PeerSpeedTestDirection,
        download: PeerSpeedTestDirection,
    ) -> PeerSpeedTestResult {
        PeerSpeedTestResult {
            peer_id: self.peer,
            network_id: self.key.network,
            rtt: self.rtt,
            upload,
            download,
        }
    }

    fn receiver_owned_download(&self) -> bool {
        self.operation == Some(Operation::Download)
            && self.options.is_unpaced()
            && self.route.is_moon_tcp()
    }

    fn settle_deadline(&self) -> Option<Instant> {
        match &self.stage {
            Stage::ReceiveDownload(train) | Stage::ReceiveUpload(train) => train.settle_deadline(),
            _ => None,
        }
    }

    fn tick(
        &mut self,
        link: &mut impl Link,
        now: Instant,
        quantum: Option<usize>,
    ) -> Result<Outcome, PeerSpeedTestError> {
        if self.reply.as_ref().is_some_and(Reply::is_closed) {
            return Ok(Outcome::Dropped);
        }
        #[cfg(all(test, feature = "moon-endpoints"))]
        if now < self.expiry
            && let Some(attempt) = &mut self.opening_attempt
        {
            attempt.poll_detach();
        }
        if self.receiver_owned_download()
            && let Stage::ReceiveDownload(train) = &self.stage
            && let Some(received) = train.local_result(now)
        {
            self.check(link, now)?;
            let result = PeerSpeedTestDirection {
                bytes_sent: 0, // unknown: no sender report was required
                bytes_received: u64::from(received) * PAYLOAD_BYTES as u64,
                duration: self.options.duration(),
            };
            // The responder is independently time-bounded. Losing our best-effort
            // Complete cannot invalidate bytes already received in the local window.
            let _ = self.send(link, Message::Complete);
            return self.finish_completion(
                PendingCompletion::Independent {
                    operation: Operation::Download,
                    transfer: Some(result),
                    ping: None,
                },
                now,
            );
        }
        // Expiry is the deadline for accepting a report, not for consuming it.
        // Once accepted, settlement is bounded by the report's immutable
        // deadline; the next tick can finish it even if the executor ran late.
        if now >= self.expiry && self.settle_deadline().is_none() {
            return Err(
                if self.operation.is_some()
                    && matches!(self.stage, Stage::Opening | Stage::Confirming)
                {
                    PeerSpeedTestError::MeasurementUnconfirmed
                } else if matches!(self.stage, Stage::Opening | Stage::Confirming) {
                    PeerSpeedTestError::Unavailable
                } else {
                    PeerSpeedTestError::Timeout
                },
            );
        }
        if now >= self.authorization && !matches!(self.stage, Stage::Unconfirmed(_)) {
            self.check(link, now)?;
        }
        if let Stage::SendComplete { pending, retry_at } = self.stage {
            if now < retry_at {
                return Ok(Outcome::Active);
            }
            self.check(link, now)?;
            if self.send(link, Message::Complete)? {
                return self.finish_completion(pending, now);
            }
            self.stage = Stage::SendComplete {
                pending,
                retry_at: now + RETRY,
            };
            return Ok(Outcome::Active);
        }
        if let Some((message, retry)) = self.retry
            && now >= retry
        {
            if let Message::OpenReversed(options) = message {
                let fallback = self.opened + PLAN_FALLBACK;
                if now < fallback {
                    self.send(link, message)?;
                    self.retry = Some((Message::Open(options), fallback));
                } else {
                    self.legacy_opened = Some(now);
                    self.send(link, Message::Open(options))?;
                    self.retry = Some((Message::Open(options), now + RETRY));
                }
            } else {
                if self.proposed_plan && matches!(message, Message::Open(_)) {
                    self.legacy_opened.get_or_insert(now);
                }
                self.send(link, message)?;
                self.retry = Some((message, now + RETRY));
            }
        }

        if let Stage::Preparing(prep) = &mut self.stage {
            let budget = if self.operation == Some(Operation::Ping) {
                PING_BUDGET
            } else {
                PREP_BUDGET
            };
            if now >= prep.started + budget
                || (prep.probes == PREP_COUNT
                    && (prep.pending.iter().all(Option::is_none)
                        || (self.operation != Some(Operation::Ping) && now >= prep.next)))
            {
                if self.operation == Some(Operation::Ping) {
                    let ping = (
                        prep.mean_rtt().ok_or(PeerSpeedTestError::Timeout)?,
                        prep.jitter(),
                    );
                    return self.complete_operation(link, Operation::Ping, None, Some(ping), now);
                }
                self.advance(
                    Stage::ReceiveDownload(ReceiveTrain::new(self.options, now)),
                    Some(Message::StartDownload),
                    self.options.duration() + HANDSHAKE,
                    now,
                );
            } else if prep.probes < PREP_COUNT && now >= prep.next {
                let probe = nonce()?;
                let slot = if self.operation == Some(Operation::Ping) {
                    prep.probes as usize
                } else {
                    0
                };
                prep.pending[slot] = Some((probe, now));
                prep.probes += 1;
                prep.next = now + prep.interval;
                self.send(link, Message::PrepProbe(probe))?;
            }
            return Ok(Outcome::Active);
        }

        let peer = self.peer;
        let key = self.key;
        let route = self.route;
        let pattern = &self.pattern;
        let waiting_for_download_payload = self.receiver_owned_download()
            && matches!(&self.stage, Stage::ReceiveDownload(train) if train.unique == 0);
        #[cfg(all(test, feature = "moon-endpoints"))]
        let opening_attempt = &mut self.opening_attempt;
        let transition = match &mut self.stage {
            Stage::SendUpload(train) => train
                .send(self.options, now, quantum, |sequence| {
                    if !route.has_stream_queue() && !link.bulk_ready() {
                        return Ok(false);
                    }
                    let admitted =
                        link.send(peer, route, &Message::Upload(sequence).encode(key, pattern));
                    #[cfg(all(test, feature = "moon-endpoints"))]
                    if matches!(admitted, Ok(true))
                        && let Some(attempt) = opening_attempt
                    {
                        attempt.application_traffic();
                    }
                    admitted
                })?
                .map(|sent| (Stage::WaitUploadReport(sent), Message::UploadDone(sent))),
            Stage::SendDownload(train) => train
                .send(self.options, now, quantum, |sequence| {
                    if !route.has_stream_queue() && !link.bulk_ready() {
                        return Ok(false);
                    }
                    link.send(
                        peer,
                        route,
                        &Message::Download(sequence).encode(key, pattern),
                    )
                })?
                .map(|sent| {
                    (
                        if self.reversed {
                            Stage::WaitUploadStart
                        } else {
                            Stage::WaitComplete
                        },
                        Message::DownloadDone(sent),
                    )
                }),
            Stage::ReceiveUpload(train) => train.result(now).map(|(_, received)| {
                (
                    if self.reversed || self.operation == Some(Operation::Upload) {
                        Stage::WaitReverseComplete
                    } else {
                        Stage::WaitDownloadStart
                    },
                    Message::UploadReport(received),
                )
            }),
            Stage::ReceiveDownload(train) => {
                if let Some((report, received)) = train.result(now) {
                    if report.sent == 0 {
                        return Err(PeerSpeedTestError::Timeout);
                    }
                    self.check(link, now)?;
                    let download = direction(report, received);
                    if self.operation == Some(Operation::Download) {
                        return self.complete_operation(
                            link,
                            Operation::Download,
                            Some(download),
                            None,
                            now,
                        );
                    }
                    if self.reversed {
                        self.download = Some(download);
                        Some((Stage::AwaitUploadReady, Message::StartUpload))
                    } else {
                        let upload = self
                            .upload
                            .expect("legacy download follows acknowledged upload");
                        return self.start_completion(
                            link,
                            PendingCompletion::Legacy(self.measurement(upload, download)),
                            now,
                        );
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(progress) = &mut self.progress {
            use PeerSpeedTestPhase::{Download, Upload};
            match &self.stage {
                Stage::SendUpload(train) => progress.sample(Upload, train.sent, self.rtt, now),
                Stage::ReceiveDownload(train) if !waiting_for_download_payload => {
                    progress.sample(Download, train.unique, self.rtt, now)
                }
                _ => {}
            }
        }
        // Emit optional probes only while data is flowing, and after the paced payload.
        if transition.is_none()
            && !waiting_for_download_payload
            && matches!(self.stage, Stage::SendUpload(_) | Stage::ReceiveDownload(_))
            && let Some(probe) = self.progress.as_mut().and_then(|p| p.prepare_probe(now))
            && !matches!(self.send(link, Message::LatencyProbe(probe)), Ok(true))
            && let Some(progress) = &mut self.progress
        {
            progress.defer_probe(now);
        }
        if let Some((stage, message)) = transition {
            self.check(link, now)?;
            self.advance(stage, Some(message), HANDSHAKE, now);
        }
        Ok(Outcome::Active)
    }
}
