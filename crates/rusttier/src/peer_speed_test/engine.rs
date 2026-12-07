//! Pace two one-way transfers and admit only controller-authorized peers.

mod route;
mod support;
mod train;

#[cfg(all(test, feature = "moon-endpoints"))]
mod concurrency_tests;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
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
use train::{ReceiveTrain, SendTrain, TCP_CREDIT_BATCH};

const HANDSHAKE: Duration = Duration::from_secs(2);
// A queued Ready is not a wire delivery. Allow a bounded Ready/first-data
// round trip separately from the receiver's selected measurement duration.
const TCP_UPLOAD_FIRST_BYTE: Duration = HANDSHAKE.saturating_mul(2);
// Once the sender's selected duration ends, the final data and the peer's
// report can still be in transit. This never extends either measuring window.
const TCP_UPLOAD_REPORT_WAIT: Duration = HANDSHAKE.saturating_mul(2);
// The UDP receiver has separate first-data and sender-finish budgets. The
// client's report deadline is relative to its own measurement window, which
// can end before the responder's first-data-relative finish allowance.
const UDP_UPLOAD_REPORT_WAIT: Duration = HANDSHAKE.saturating_mul(2);
const RETRY: Duration = Duration::from_millis(200);
const SUITE_FALLBACK: Duration = Duration::from_secs(1);
const COOLDOWN: Duration = Duration::from_secs(1);
// A previous one-shot operation can still occupy the remote slot while its
// terminal message is lost or a diagnostic stream closes. Give the new
// independently authenticated Open time for remote expiry, cooldown, and retries.
const OPERATION_OPEN_TIMEOUT: Duration =
    HANDSHAKE.saturating_add(HANDSHAKE).saturating_add(COOLDOWN);
// Only the UDP download-to-upload handoff gets extra recovery time.
const UDP_HANDOFF_OPEN_TIMEOUT: Duration = Duration::from_secs(8);
const UDP_HANDOFF_COMPLETE_RETRIES: u8 = 5;
// Native membership advertisements are rate-limited to once per second.
const UDP_OPEN_CREDENTIAL_REFRESH: Duration = Duration::from_millis(1_100);
const CHECK_AUTHORIZATION: Duration = Duration::from_millis(100);
const ADMISSION_INTERVAL: Duration = Duration::from_millis(40);
// Each direction of ownership has its own quota so inbound saturation cannot
// displace locally initiated measurements. These limits bound state, not Mbps.
const MOON_INCOMING: usize = 8;
const MOON_OUTGOING: usize = 8;
#[cfg(feature = "moon-endpoints")]
const MOON_PENDING: usize = 8;
const MOON_RETIRED: usize = 64;
#[cfg(feature = "moon-endpoints")]
const MOON_QUEUE_TIMEOUT: Duration = OPERATION_OPEN_TIMEOUT;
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
        match route {
            Route::Peer => self
                .send_user_message(peer, TYPE_ID, payload)
                .map(|()| true),
            #[cfg(feature = "moon-endpoints")]
            Route::Moon { endpoint, socket } => {
                self.send_moon_speed_message(endpoint, socket, payload)
            }
            #[cfg(feature = "moon-endpoints")]
            Route::DirectReply(path) => self.reply_moon_speed_message(path, payload),
        }
        .map_err(Into::into)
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

struct PendingMoon {
    target: Target,
    options: PeerSpeedTestOptions,
    mode: PeerMeasurementMode,
    reply: Reply,
    observer: PeerMeasurementObserver,
    expires: Instant,
}

struct RetiredMoon {
    peer: u64,
    key: Key,
    expires: Instant,
}

pub(crate) struct Engine {
    respondent: bool,
    session: Option<Session>,
    moon: VecDeque<Session>,
    pending_moon: VecDeque<PendingMoon>,
    retired_moon: VecDeque<RetiredMoon>,
    cooldown: Option<Instant>,
    next_admission: Option<Instant>,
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
            moon: VecDeque::new(),
            pending_moon: VecDeque::new(),
            retired_moon: VecDeque::new(),
            cooldown: None,
            next_admission: None,
            support: support::Checks::default(),
        }
    }

    #[cfg(test)]
    fn active(&self) -> bool {
        self.session.is_some() || !self.moon.is_empty() || !self.pending_moon.is_empty()
    }

    pub(crate) fn delay(&self, now: Instant) -> Option<Duration> {
        self.session
            .iter()
            .chain(&self.moon)
            .map(|session| {
                if session.options.is_unpaced()
                    && let Stage::SendUpload(train) | Stage::SendDownload(train) = &session.stage
                {
                    return train.retry_delay();
                }
                TICK
            })
            .chain(self.support.delay(now))
            .chain((!self.pending_moon.is_empty()).then_some(TICK))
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
        if enabled {
            return;
        }
        if self
            .session
            .as_ref()
            .is_some_and(|session| session.reply.is_none())
        {
            if let Some(session) = self.session.take() {
                session.cancel(link);
            }
            self.cooldown = Some(now + COOLDOWN);
        }
        for _ in 0..self.moon.len() {
            let Some(session) = self.moon.pop_front() else {
                break;
            };
            if session.reply.is_none() {
                session.cancel(link);
                self.retire_moon(&session, now);
            } else {
                self.moon.push_back(session);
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
        let target = Target {
            peer: endpoint.root,
            network,
            route: Route::moon(endpoint),
        };
        let reply = Reply::MoonMeasurement(reply);
        if reply.is_closed() {
            return;
        }
        if let Err(error) = options.validate_measurement() {
            reply.fail(error);
            return;
        }
        if target.peer == 0 || target.peer >> 40 != 0 || target.network == 0 {
            reply.fail(PeerSpeedTestError::InvalidOptions);
            return;
        }
        // A completed/cancelled waiter should not take a slot from a live request.
        self.poll_pending_moon(link, now);
        if self.moon_outgoing_available() {
            self.begin_measurement(link, target, options, mode, (reply, observer), now);
        } else if self.pending_moon.len() < MOON_PENDING {
            match link.authorize(target.peer, network) {
                Ok(true) => {}
                Ok(false) => {
                    reply.fail(PeerSpeedTestError::Unauthorized);
                    return;
                }
                Err(error) => {
                    reply.fail(error.into());
                    return;
                }
            }
            self.pending_moon.push_back(PendingMoon {
                target,
                options,
                mode,
                reply,
                observer,
                expires: now + MOON_QUEUE_TIMEOUT,
            });
        } else {
            reply.fail(PeerSpeedTestError::Busy);
        }
    }

    fn moon_outgoing_available(&self) -> bool {
        self.moon
            .iter()
            .filter(|session| session.reply.is_some())
            .count()
            < MOON_OUTGOING
    }

    fn poll_pending_moon(&mut self, link: &mut impl Link, now: Instant) {
        self.pending_moon
            .retain(|pending| !pending.reply.is_closed());
        while self
            .pending_moon
            .front()
            .is_some_and(|pending| now >= pending.expires || self.moon_outgoing_available())
        {
            let Some(pending) = self.pending_moon.pop_front() else {
                break;
            };
            if now >= pending.expires {
                pending.reply.fail(PeerSpeedTestError::Busy);
            } else {
                self.begin_measurement(
                    link,
                    pending.target,
                    pending.options,
                    pending.mode,
                    (pending.reply, pending.observer),
                    now,
                );
            }
        }
    }

    fn add_session(&mut self, session: Session, direct: bool) {
        if direct {
            self.moon.push_back(session);
        } else {
            self.session = Some(session);
        }
    }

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
            if if route.is_moon() {
                !self.moon_outgoing_available()
            } else {
                !self.available(now)
            } {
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
            session.suite = route.is_moon() && mode == PeerMeasurementMode::Both;
            session.tcp_credit = route.is_moon_tcp();
            session.expiry = now + OPERATION_OPEN_TIMEOUT;
            let open = if session.suite {
                // Separate log correlation from the opaque wire/session key.
                let id = ((nonce()? >> 32) as u32).max(1);
                session.suite_trace_id = Some(id);
                session.suite_open(id)
            } else if session.tcp_credit {
                Message::OpenTcpOperation(operation, options)
            } else {
                Message::OpenOperation(operation, options)
            };
            session.refresh_udp_open_credentials(link, now);
            session.send(link, open)?;
            session.retry = Some((open, now + RETRY));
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
                self.add_session(session, route.is_moon());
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
            if if route.is_moon() {
                !self.moon_outgoing_available()
            } else {
                !self.available(now)
            } {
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
                self.add_session(session, route.is_moon());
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
        let same_key = |session: &Session| session.key == key && session.peer == peer;
        if let Some(index) = self.moon.iter().position(same_key) {
            let Some(mut session) = self.moon.remove(index) else {
                return;
            };
            if session.route.accepts(source) {
                let outcome = Self::deliver(&mut session, link, source, message, now);
                if !matches!(outcome, Ok(Outcome::Active)) {
                    self.retire_moon(&session, now);
                    Self::reply(session, outcome);
                    return;
                }
            } else if session.suite
                && matches!(
                    message,
                    Message::ChallengeSuiteV1(_)
                        | Message::ChallengeSuiteV2(_)
                        | Message::Ready
                        | Message::ReadyUpload
                )
            {
                session.trace(
                    "suite-control-rejected",
                    format_args!("reason=path-mismatch"),
                );
            }
            self.moon.insert(index, session);
            return;
        }
        if self.session.as_ref().is_some_and(same_key) {
            if let Some(session) = self.session.as_mut()
                && session.route.accepts(source)
            {
                let outcome = Self::deliver(session, link, source, message, now);
                self.finish(outcome, now);
            }
            return;
        }
        let direct = !matches!(source, Route::Peer);
        if direct
            && self
                .retired_moon
                .iter()
                .any(|entry| entry.peer == peer && entry.key == key && now < entry.expires)
        {
            return;
        }
        let (options, reversed, operation, suite_id, tcp_credit) = match message {
            Message::Open(options) => (options, false, None, None, false),
            Message::OpenReversed(options) => (options, true, None, None, false),
            Message::OpenOperation(operation, options) => {
                (options, false, Some(operation), None, false)
            }
            #[cfg(feature = "moon-endpoints")]
            Message::OpenSuiteV1(options, id) if matches!(source, Route::DirectReply(_)) => {
                (options, false, Some(Operation::Ping), Some(id), false)
            }
            #[cfg(feature = "moon-endpoints")]
            Message::OpenTcpOperation(operation, options)
                if matches!(source, Route::DirectReply(_)) && source.is_moon_tcp() =>
            {
                (options, false, Some(operation), None, true)
            }
            #[cfg(feature = "moon-endpoints")]
            Message::OpenSuiteV2(options, id)
                if matches!(source, Route::DirectReply(_)) && source.is_moon_tcp() =>
            {
                (options, false, Some(Operation::Ping), Some(id), true)
            }
            _ => return,
        };
        let reject = if !self.respondent {
            Some("disabled")
        } else if direct {
            (self
                .moon
                .iter()
                .filter(|session| session.reply.is_none())
                .count()
                >= MOON_INCOMING)
                .then_some("capacity")
        } else {
            (!self.available(now) || self.next_admission.is_some_and(|next| now < next))
                .then_some("cooldown")
        };
        if let Some(reason) = reject {
            if let Some(id) = suite_id {
                crate::speed_diagnostics::record(format_args!(
                    "event=suite-admission side=responder suite_id={id} decision={reason}"
                ));
            }
            // The initiator's normal authenticated Open retry waits for capacity.
            // Do not queue unconfirmed inbound opens or allocate on rejected packets.
            return;
        }
        if !direct {
            self.next_admission = Some(now + ADMISSION_INTERVAL);
        }
        if !link.authorize(peer, key.network).unwrap_or(false) {
            if let Some(id) = suite_id {
                crate::speed_diagnostics::record(format_args!(
                    "event=suite-admission side=responder suite_id={id} decision=unauthorized"
                ));
            }
            return;
        }
        let Ok(proof) = nonce() else {
            return;
        };
        if let Ok(mut session) =
            Session::new(peer, key, source, options, Stage::Unconfirmed(proof), now)
        {
            session.reversed = reversed;
            session.operation = operation;
            session.suite = suite_id.is_some();
            session.tcp_credit = tcp_credit;
            session.suite_trace_id = suite_id;
            if session.suite {
                session.trace("suite-admission", format_args!("decision=accepted"));
            }
            if matches!(session.send(link, session.challenge(proof)), Ok(true)) {
                self.add_session(session, direct);
            }
        }
    }

    fn deliver(
        session: &mut Session,
        link: &mut impl Link,
        _source: Route,
        message: Message,
        now: Instant,
    ) -> Result<Outcome, PeerSpeedTestError> {
        #[cfg(feature = "moon-endpoints")]
        if matches!(session.stage, Stage::Opening) && session.accepts_challenge(message) {
            session.route.bind(_source);
        }
        let outcome = session.receive(link, message, now);
        if message != Message::Cancel
            && matches!(&outcome, Err(error) if !matches!(error, PeerSpeedTestError::Cancelled))
        {
            session.cancel(link);
        }
        outcome
    }

    fn retire_moon(&mut self, session: &Session, now: Instant) {
        // Late duplicate Opens for a recently finished operation must not
        // create a new responder or consume another admission slot.
        if self.retired_moon.len() >= MOON_RETIRED {
            self.retired_moon.pop_front();
        }
        self.retired_moon.push_back(RetiredMoon {
            peer: session.peer,
            key: session.key,
            expires: now + OPERATION_OPEN_TIMEOUT,
        });
    }

    pub(crate) fn tick(&mut self, link: &mut impl Link, now: Instant) {
        self.support.tick(link, now);
        if let Some(session) = self.session.as_mut() {
            let outcome = session.tick(link, now);
            if outcome.is_err() || matches!(outcome, Ok(Outcome::Dropped)) {
                session.cancel(link);
            }
            self.finish(outcome, now);
        }
        // Rotate even when all sessions remain live so a continuously ready
        // bulk flow is not always first in the shared transport queue.
        self.moon.rotate_left(usize::from(self.moon.len() > 1));
        for _ in 0..self.moon.len() {
            let Some(mut session) = self.moon.pop_front() else {
                break;
            };
            let outcome = session.tick(link, now);
            if matches!(outcome, Ok(Outcome::Active)) {
                self.moon.push_back(session);
            } else {
                if outcome.is_err() || matches!(outcome, Ok(Outcome::Dropped)) {
                    session.cancel(link);
                }
                self.retire_moon(&session, now);
                Self::reply(session, outcome);
            }
        }
        self.retired_moon.retain(|entry| now < entry.expires);
        self.poll_pending_moon(link, now);
    }

    fn available(&self, now: Instant) -> bool {
        self.session.is_none() && self.cooldown.is_none_or(|expiry| now >= expiry)
    }

    fn finish(&mut self, outcome: Result<Outcome, PeerSpeedTestError>, now: Instant) {
        if matches!(outcome, Ok(Outcome::Active)) {
            return;
        }
        self.cooldown = Some(now + COOLDOWN);
        let Some(session) = self.session.take() else {
            return;
        };
        Self::reply(session, outcome);
    }

    fn reply(session: Session, outcome: Result<Outcome, PeerSpeedTestError>) {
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
                    reply.fail(error);
                }
                _ => {}
            }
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
    QueueUploadDone(TrainReport),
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
    pending: Option<(u64, Instant)>,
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
            pending: None,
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
        let (nonce, sent) = self.pending?;
        if nonce != reply || now >= sent + self.interval {
            return None;
        }
        self.pending = None;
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
            self.probe_at.get_or_insert(now + FIRST_LATENCY_SAMPLE);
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
    diagnostic_id: u64,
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
    refresh_udp_credentials_at: Option<Instant>,
    previous_udp_completion: Option<(Key, u8)>,
    stage: Stage,
    reply: Option<Reply>,
    upload: Option<PeerSpeedTestDirection>,
    download: Option<PeerSpeedTestDirection>,
    operation: Option<Operation>,
    suite: bool,
    tcp_credit: bool,
    credit_sent: u32,
    suite_trace_id: Option<u32>,
    started: Instant,
    plan: Option<ClientPlan>,
    proposed_plan: bool,
    reversed: bool,
    prep_nonces: [u64; PREP_COUNT as usize],
    legacy_opened: Option<Instant>,
    progress: Option<ProgressTap>,
    last_latency_reply: Option<Instant>,
    remote_download_complete: bool,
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
            diagnostic_id: crate::speed_diagnostics::next_id(),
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
            refresh_udp_credentials_at: None,
            previous_udp_completion: None,
            stage,
            reply: None,
            upload: None,
            download: None,
            operation: None,
            suite: false,
            tcp_credit: false,
            credit_sent: 0,
            suite_trace_id: None,
            started: now,
            plan: None,
            proposed_plan: false,
            reversed: false,
            prep_nonces: [0; PREP_COUNT as usize],
            legacy_opened: None,
            progress: None,
            last_latency_reply: None,
            remote_download_complete: false,
        })
    }

    fn trace(&self, event: &str, details: std::fmt::Arguments<'_>) {
        crate::speed_diagnostics::record(format_args!(
            "event={event} test={} suite_id={:?} elapsed_ms={} socket={:?} side={} {details}",
            self.diagnostic_id,
            self.suite_trace_id,
            self.started.elapsed().as_millis(),
            self.route.diagnostic_socket(),
            if self.reply.is_some() || matches!(self.stage, Stage::Opening) {
                "client"
            } else {
                "responder"
            },
        ));
    }

    fn accepts_challenge(&self, message: Message) -> bool {
        if let Some(expected) = self.operation {
            return match message {
                Message::ChallengeSuiteV1(proof) => self.suite && !self.tcp_credit && proof != 0,
                Message::ChallengeSuiteV2(proof) => self.suite && self.tcp_credit && proof != 0,
                Message::ChallengeOperation(op, proof) => {
                    op == expected
                        && proof != 0
                        && ((!self.suite && !self.tcp_credit) || self.legacy_opened.is_some())
                }
                Message::ChallengeTcpOperation(op, proof) => {
                    op == expected && proof != 0 && self.tcp_credit && !self.suite
                }
                _ => false,
            };
        }
        match message {
            Message::Challenge(proof) => proof != 0,
            Message::ChallengeReversed(proof) => proof != 0 && self.proposed_plan,
            _ => false,
        }
    }

    fn suite_open(&self, id: u32) -> Message {
        if self.tcp_credit {
            Message::OpenSuiteV2(self.options, id)
        } else {
            Message::OpenSuiteV1(self.options, id)
        }
    }

    fn challenge(&self, nonce: u64) -> Message {
        if self.suite {
            if self.tcp_credit {
                Message::ChallengeSuiteV2(nonce)
            } else {
                Message::ChallengeSuiteV1(nonce)
            }
        } else if let Some(operation) = self.operation {
            if self.tcp_credit {
                Message::ChallengeTcpOperation(operation, nonce)
            } else {
                Message::ChallengeOperation(operation, nonce)
            }
        } else if self.reversed {
            Message::ChallengeReversed(nonce)
        } else {
            Message::Challenge(nonce)
        }
    }

    fn send(&self, link: &mut impl Link, message: Message) -> Result<bool, RuntimeError> {
        let result = link.send(
            self.peer,
            self.route,
            &message.encode(self.key, &self.pattern),
        );
        let operation = match message {
            Message::Complete => Some("complete"),
            Message::OpenSuiteV1(..) => Some("open-suite-v1"),
            Message::ChallengeSuiteV1(_) => Some("challenge-suite-v1"),
            Message::OpenSuiteV2(..) => Some("open-suite-v2"),
            Message::ChallengeSuiteV2(_) => Some("challenge-suite-v2"),
            Message::StartDownload if self.suite => Some("suite-start-download"),
            Message::StartUpload if self.suite => Some("suite-start-upload"),
            Message::ReadyUpload if self.suite => Some("suite-ready-upload"),
            Message::OpenOperation(Operation::Upload, _) => Some("open-upload"),
            Message::UploadDone(_) => Some("upload-done"),
            Message::UploadReport(_) => Some("upload-report"),
            _ => None,
        };
        if let Some(operation) = operation {
            let queue = match &result {
                Ok(true) => "accepted",
                Ok(false) => "blocked",
                Err(_) => "error",
            };
            self.trace(
                "control-send",
                format_args!("message={operation} queue={queue}"),
            );
        }
        result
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
        let phase = match &stage {
            Stage::ReceiveDownload(_) => Some("download-receive"),
            Stage::SendDownload(_) => Some("download-send"),
            Stage::SendUpload(_) => Some("upload-send"),
            Stage::ReceiveUpload(_) => Some("upload-receive"),
            Stage::QueueUploadDone(_) => Some("upload-drain"),
            Stage::WaitUploadReport(_) => Some("upload-wait-report"),
            _ => None,
        };
        if let Some(phase) = phase {
            self.trace(
                "phase",
                format_args!("phase={phase} budget_ms={}", timeout.as_millis()),
            );
        }
        self.stage = stage;
        self.credit_sent = 0;
        self.retry = retry.map(|message| (message, now));
        self.expiry = now + timeout;
    }

    fn refresh_udp_open_credentials(&mut self, link: &mut impl Link, now: Instant) {
        if !self.route.is_moon()
            || self.route.is_moon_tcp()
            || !matches!(self.stage, Stage::Opening)
            || self
                .refresh_udp_credentials_at
                .is_some_and(|next| now < next)
        {
            return;
        }
        self.refresh_udp_credentials_at = Some(now + UDP_OPEN_CREDENTIAL_REFRESH);
        // A cached remote COM doesn't prove the remote still has ours. Reuse
        // the existing signed control advertisement on this network while
        // Open is pending, never an alternate measurement path. A delayed or
        // unavailable advertisement does not relax either endpoint's check.
        let outcome = match link.prepare_support(self.peer, self.key.network) {
            Ok(true) => "requested",
            Ok(false) => "not-ready",
            Err(_) => "error",
        };
        self.trace("udp-open-credentials", format_args!("outcome={outcome}"));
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
            return Ok(Outcome::Active);
        }
        // Route, nonce key, identity, and session were checked by receive_from.
        // Optional probes neither extend the session deadline nor change a result.
        match message {
            Message::UploadDone(report) => self.trace(
                "control-receive",
                format_args!("message=upload-done frames={}", report.sent),
            ),
            Message::UploadReport(received) => self.trace(
                "control-receive",
                format_args!("message=upload-report frames={received}"),
            ),
            _ => {}
        }
        let receiver_owned = self.receiver_owned_download();
        let receiver_owned_upload = self.receiver_owned_upload();
        let unpaced_moon_udp = self.route.is_direct_udp() && self.options.is_unpaced();
        if receiver_owned_upload && let Message::UploadReport(received) = message {
            // A report may arrive while the sender's optional Done still
            // waits for queue admission. It is useful only after our own
            // window and can never confirm more data than we admitted.
            let report = match &self.stage {
                Stage::QueueUploadDone(report) | Stage::WaitUploadReport(report) => Some(*report),
                Stage::SendUpload(train) => train.window_report(self.options, now),
                _ => None,
            };
            if let Some(report) = report
                && received > 0
                && received <= report.sent
            {
                self.check(link, now)?;
                return self.complete_operation(
                    link,
                    Operation::Upload,
                    Some(direction(report, received)),
                    None,
                    now,
                );
            }
            return Ok(Outcome::Active);
        }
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
                    let matched = prep
                        .pending
                        .is_some_and(|(nonce, sent)| nonce == reply && now < sent + prep.interval);
                    let jitter = prep.observe(reply, now);
                    if matched && let Some(progress) = &mut self.progress {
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
        let replay_suite_open = self.suite_trace_id.map(|id| self.suite_open(id));
        match (&mut self.stage, message) {
            (
                Stage::Opening,
                Message::Challenge(proof)
                | Message::ChallengeReversed(proof)
                | Message::ChallengeOperation(_, proof)
                | Message::ChallengeTcpOperation(_, proof)
                | Message::ChallengeSuiteV1(proof)
                | Message::ChallengeSuiteV2(proof),
            ) if challenge_accepted => {
                self.suite = matches!(
                    message,
                    Message::ChallengeSuiteV1(_) | Message::ChallengeSuiteV2(_)
                );
                self.tcp_credit = matches!(
                    message,
                    Message::ChallengeSuiteV2(_) | Message::ChallengeTcpOperation(..)
                );
                if self.suite_trace_id.is_some() {
                    self.trace(
                        "suite-negotiated",
                        format_args!("suite={} tcp_credit={}", self.suite, self.tcp_credit),
                    );
                }
                self.previous_udp_completion = None;
                if self.operation == Some(Operation::Upload) {
                    self.trace("control-receive", format_args!("message=challenge-upload"));
                }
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
                open @ (Message::Open(_)
                | Message::OpenReversed(_)
                | Message::OpenOperation(..)
                | Message::OpenTcpOperation(..)
                | Message::OpenSuiteV1(..)
                | Message::OpenSuiteV2(..)),
            ) if if self.suite {
                replay_suite_open.is_some_and(|replay| open == replay)
                    || open == Message::OpenOperation(Operation::Ping, self.options)
            } else {
                match self.operation {
                    Some(op) if self.tcp_credit => {
                        open == Message::OpenTcpOperation(op, self.options)
                            || open == Message::OpenOperation(op, self.options)
                    }
                    Some(op) => open == Message::OpenOperation(op, self.options),
                    None => matches!(open, Message::Open(_) | Message::OpenReversed(_)),
                }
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
                    if receiver_owned_upload {
                        TCP_UPLOAD_FIRST_BYTE
                    } else if unpaced_moon_udp && self.operation == Some(Operation::Upload) {
                        HANDSHAKE
                    } else {
                        transfer_timeout
                    },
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
                    self.retry = None;
                }
            }
            // A sender report never extends or gates a receiver-owned Moon window.
            (Stage::ReceiveDownload(_), Message::DownloadDone(_)) if receiver_owned => {}
            (Stage::ReceiveUpload(train), Message::Upload(sequence)) if receiver_owned_upload => {
                let first = train.window_end().is_none();
                let duration = self.options.duration();
                // receive() already rejected traffic at the absolute
                // first-byte deadline. Start exactly one receiver window
                // after the first valid payload, not after Ready admission.
                train.receive_in_window(sequence, now, duration, self.expiry + duration);
                if first && let Some(end) = train.window_end() {
                    self.expiry = end + HANDSHAKE;
                    self.retry = None;
                    self.trace(
                        "upload-first-byte",
                        format_args!("window_ms={}", duration.as_millis()),
                    );
                }
            }
            (Stage::ReceiveUpload(_), Message::UploadDone(_)) if receiver_owned_upload => {}
            (Stage::ReceiveUpload(train), Message::Upload(sequence))
                if unpaced_moon_udp && self.operation == Some(Operation::Upload) =>
            {
                let first = train.unique == 0 && train.settle_deadline().is_none();
                if train
                    .settle_deadline()
                    .is_none_or(|deadline| now < deadline)
                {
                    train.receive(sequence);
                    if first && train.unique > 0 {
                        // Only first valid data fixes this deadline; subsequent
                        // packets cannot extend the session. The sender's Done
                        // still supplies the sequence bound and duration.
                        self.expiry = now + self.options.duration() + HANDSHAKE;
                        self.retry = None;
                        self.trace("upload-first-byte", format_args!("transport=udp"));
                    }
                }
            }
            (Stage::ReceiveUpload(train), Message::Upload(sequence))
            | (Stage::ReceiveDownload(train), Message::Download(sequence)) => {
                if train
                    .settle_deadline()
                    .is_none_or(|deadline| now < deadline)
                {
                    train.receive(sequence);
                    if self.suite && train.unique > 0 {
                        self.retry = None;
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
            (Stage::WaitPingComplete, Message::StartDownload) if self.suite => {
                self.check(link, now)?;
                self.operation = Some(Operation::Download);
                self.last_latency_reply = None;
                self.advance(
                    Stage::SendDownload(SendTrain::new(now)),
                    None,
                    self.options.duration() + HANDSHAKE,
                    now,
                );
            }
            (Stage::SendDownload(train), Message::DownloadCredit(received))
            | (Stage::SendUpload(train), Message::UploadCredit(received))
                if self.tcp_credit =>
            {
                train.acknowledge(received, now);
            }
            (stage @ (Stage::WaitComplete | Stage::SendDownload(_)), Message::StartUpload)
                if self.suite
                    && (matches!(stage, Stage::WaitComplete)
                        || (self.tcp_credit && self.options.is_unpaced())) =>
            {
                // In unpaced suite v2 the client owns the download window.
                // Stop generating this phase on its authenticated handoff;
                // previously admitted frames still drain in FIFO order.
                let outstanding = match stage {
                    Stage::SendDownload(train) => Some(train.outstanding()),
                    _ => None,
                };
                self.check(link, now)?;
                if let Some(outstanding) = outstanding {
                    self.trace(
                        "suite-download-stop",
                        format_args!("unacknowledged_frames={outstanding}"),
                    );
                }
                self.operation = Some(Operation::Upload);
                self.last_latency_reply = None;
                self.advance(
                    Stage::ReceiveUpload(ReceiveTrain::new(self.options, now)),
                    Some(Message::ReadyUpload),
                    if self.receiver_owned_upload() {
                        TCP_UPLOAD_FIRST_BYTE
                    } else if unpaced_moon_udp {
                        HANDSHAKE
                    } else {
                        self.options.duration() + HANDSHAKE
                    },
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
            #[cfg(feature = "moon-endpoints")]
            (Stage::SendDownload(_), Message::Complete)
                if !self.suite
                    && self.operation == Some(Operation::Download)
                    && self.options.is_unpaced()
                    && matches!(self.route, Route::DirectReply(_))
                    && !self.route.is_moon_tcp() =>
            {
                // The receiving Moon client owns its measurement window. Remember
                // its authenticated completion even if our sender has not yet
                // advanced to WaitComplete. Do not shorten our send window.
                self.check(link, now)?;
                if !self.remote_download_complete {
                    self.trace(
                        "download-complete-before-sender-transition",
                        format_args!(""),
                    );
                    self.remote_download_complete = true;
                }
            }
            (
                Stage::WaitComplete | Stage::WaitReverseComplete | Stage::WaitPingComplete,
                Message::Complete,
            ) if !self.suite || self.operation == Some(Operation::Upload) => {
                self.check(link, now)?;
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
        if self.suite
            && let PendingCompletion::Independent { operation, .. } = pending
        {
            if operation == Operation::Upload {
                // The authenticated report already confirms upload. The final close
                // is advisory: the responder retains its own bounded expiry.
                let _ = self.send(link, Message::Complete);
            }
            return self.finish_completion(pending, now);
        }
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

        if self.suite {
            self.operation = Some(next);
            self.last_latency_reply = None;
            let (stage, message, timeout) = match next {
                Operation::Download => (
                    Stage::ReceiveDownload(ReceiveTrain::new(self.options, now)),
                    Message::StartDownload,
                    self.options.duration() + HANDSHAKE,
                ),
                Operation::Upload => (Stage::AwaitUploadReady, Message::StartUpload, HANDSHAKE),
                Operation::Ping => unreachable!("ping is the first phase"),
            };
            self.advance(stage, Some(message), timeout, now);
            return Ok(Outcome::Active);
        }

        // Reserve the same local slot and exact bound route across independent
        // operations. A lost Complete can keep the remote busy until its own
        // deadline and cooldown; retry only the new Open, not previous data.
        let udp_handoff = operation == Operation::Download
            && next == Operation::Upload
            && self.receiver_owned_download()
            && !self.route.is_moon_tcp();
        if udp_handoff {
            self.previous_udp_completion = Some((self.key, UDP_HANDOFF_COMPLETE_RETRIES));
        }
        self.key.session = nonce()?;
        self.operation = Some(next);
        self.opened = now;
        self.last_latency_reply = None;
        self.advance(
            Stage::Opening,
            Some(Message::OpenOperation(next, self.options)),
            if udp_handoff {
                UDP_HANDOFF_OPEN_TIMEOUT
            } else {
                OPERATION_OPEN_TIMEOUT
            },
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
            && self.route.is_moon()
    }

    fn receiver_owned_upload(&self) -> bool {
        self.tcp_credit && self.operation == Some(Operation::Upload) && self.options.is_unpaced()
    }

    fn flush_tcp_credit(&mut self, link: &mut impl Link) -> Result<(), RuntimeError> {
        if !self.tcp_credit {
            return Ok(());
        }
        // TCP reads ordered frames. A higher authenticated sequence proves
        // the earlier bytes drained from the connection, even if the runtime
        // dropped one while dispatching. Measurement still counts unique data.
        let (train, credit): (_, fn(u32) -> Message) = match &self.stage {
            Stage::ReceiveDownload(train) => (train, Message::DownloadCredit),
            Stage::ReceiveUpload(train) => (train, Message::UploadCredit),
            _ => return Ok(()),
        };
        let watermark = train.tcp_watermark();
        let message = credit(watermark);
        if watermark.saturating_sub(self.credit_sent) >= TCP_CREDIT_BATCH
            && self.send(link, message)?
        {
            self.credit_sent = watermark;
        }
        Ok(())
    }

    fn settle_deadline(&self) -> Option<Instant> {
        match &self.stage {
            Stage::ReceiveDownload(train) | Stage::ReceiveUpload(train) => train.settle_deadline(),
            _ => None,
        }
    }

    fn tick(&mut self, link: &mut impl Link, now: Instant) -> Result<Outcome, PeerSpeedTestError> {
        if self.reply.as_ref().is_some_and(Reply::is_closed) {
            return Ok(Outcome::Dropped);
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
            if !self.suite {
                let _ = self.send(link, Message::Complete);
            }
            return self.finish_completion(
                PendingCompletion::Independent {
                    operation: Operation::Download,
                    transfer: Some(result),
                    ping: None,
                },
                now,
            );
        }
        if self.receiver_owned_upload()
            && let Stage::ReceiveUpload(train) = &self.stage
            && let Some(received) = train.local_result(now)
            && now < self.expiry
        {
            self.check(link, now)?;
            self.trace(
                "upload-report-ready",
                format_args!("received_frames={received}"),
            );
            // The peer-local result must not wait for a TCP control frame
            // queued behind the older bulk direction. Retry our report only
            // within the unextended grace from the end of the receive window.
            self.advance(
                Stage::WaitReverseComplete,
                Some(Message::UploadReport(received)),
                self.expiry.saturating_duration_since(now),
                now,
            );
        }
        // Expiry is the deadline for accepting a report, not for consuming it.
        // Once accepted, settlement is bounded by the report's immutable
        // deadline; the next tick can finish it even if the executor ran late.
        if now >= self.expiry && self.settle_deadline().is_none() {
            let stage = match &self.stage {
                Stage::Opening => "opening",
                Stage::Confirming => "confirming",
                Stage::AwaitUploadReady => "upload-await-ready",
                Stage::SendUpload(_) => "upload-send",
                Stage::ReceiveUpload(_) => "upload-receive",
                Stage::QueueUploadDone(_) => "upload-drain",
                Stage::WaitUploadReport(_) => "upload-wait-report",
                Stage::SendDownload(_) => "download-send",
                Stage::ReceiveDownload(_) => "download-receive",
                _ => "other",
            };
            self.trace("deadline", format_args!("stage={stage}"));
            if (self.receiver_owned_upload()
                || (self.route.is_direct_udp()
                    && self.options.is_unpaced()
                    && self.operation == Some(Operation::Upload)
                    && self.reply.is_none()))
                && matches!(
                    self.stage,
                    Stage::ReceiveUpload(_) | Stage::WaitReverseComplete
                )
            {
                // A responder deadline is not a remote user cancellation.
                // Let the client's bounded timeout preserve confirmed phases
                // instead of overwriting them with an ambiguous Cancel.
                return Ok(Outcome::RemoteCompleted);
            }
            if self.route.is_moon()
                && !self.route.is_moon_tcp()
                && self.options.is_unpaced()
                && self.operation == Some(Operation::Upload)
                && self
                    .plan
                    .as_ref()
                    .is_some_and(|plan| plan.result.download.is_some())
                && matches!(self.stage, Stage::Opening | Stage::Confirming)
            {
                // This peer already authenticated and completed download. Keep its
                // confirmed result via the normal partial-timeout path.
                return Err(PeerSpeedTestError::Timeout);
            }
            if self.route.is_moon()
                && !self.route.is_moon_tcp()
                && self.operation.is_some()
                && matches!(self.stage, Stage::Confirming)
            {
                // A matching Challenge already proved support on this exact UDP
                // route. Waiting for Ready is a timeout, not missing capability.
                return Err(PeerSpeedTestError::Timeout);
            }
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
        // Use the stream's bounded FIFO: do not overtake admitted payload.
        // Do not spend the peer report budget on retrying local queue admission.
        if let Stage::QueueUploadDone(report) = self.stage {
            if self.send(link, Message::UploadDone(report))? {
                self.advance(Stage::WaitUploadReport(report), None, HANDSHAKE, now);
            }
            return Ok(Outcome::Active);
        }
        if let Some((message, retry)) = self.retry
            && now >= retry
        {
            if self.operation.is_some() {
                self.refresh_udp_open_credentials(link, now);
            }
            if matches!(message, Message::OpenOperation(Operation::Upload, _))
                && let Some((key, remaining)) = self.previous_udp_completion
            {
                // Reuse only the retired download key on the same bound route.
                // A lost terminal packet must not stall the independently keyed upload.
                let completion = link.send(
                    self.peer,
                    self.route,
                    &Message::Complete.encode(key, &self.pattern),
                );
                let queue = match completion {
                    Ok(true) => "accepted",
                    Ok(false) => "blocked",
                    Err(_) => "error",
                };
                self.trace(
                    "control-send",
                    format_args!("message=retry-download-complete queue={queue}"),
                );
                self.previous_udp_completion = (remaining > 1).then_some((key, remaining - 1));
            }
            if let Message::OpenSuiteV1(options, _) | Message::OpenSuiteV2(options, _) = message {
                let fallback = self.opened + SUITE_FALLBACK;
                if now < fallback {
                    self.send(link, message)?;
                    self.retry = Some((message, (now + RETRY).min(fallback)));
                } else {
                    self.legacy_opened = Some(now);
                    self.trace(
                        "suite-fallback-offer",
                        format_args!("reason=no-suite-challenge"),
                    );
                    let old_open = Message::OpenOperation(Operation::Ping, options);
                    self.send(link, old_open)?;
                    self.retry = Some((old_open, now + RETRY));
                }
            } else if let Message::OpenTcpOperation(op, options) = message {
                let fallback = self.opened + SUITE_FALLBACK;
                if now < fallback {
                    self.send(link, message)?;
                    self.retry = Some((message, (now + RETRY).min(fallback)));
                } else {
                    self.legacy_opened = Some(now);
                    let old_open = Message::OpenOperation(op, options);
                    self.send(link, old_open)?;
                    self.retry = Some((old_open, now + RETRY));
                }
            } else if let Message::OpenReversed(options) = message {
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
                || (prep.probes == PREP_COUNT && (prep.pending.is_none() || now >= prep.next))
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
                prep.probes += 1;
                prep.next = now + prep.interval;
                prep.pending = Some((probe, now));
                self.send(link, Message::PrepProbe(probe))?;
            }
            return Ok(Outcome::Active);
        }

        self.flush_tcp_credit(link)?;
        let peer = self.peer;
        let key = self.key;
        let route = self.route;
        let pattern = &self.pattern;
        let waiting_for_download_payload = self.receiver_owned_download()
            && matches!(&self.stage, Stage::ReceiveDownload(train) if train.unique == 0);
        let transition = match &mut self.stage {
            Stage::SendUpload(train) => train
                .send_with_credit(self.options, now, self.tcp_credit, |sequence| {
                    if self.options.is_unpaced() && !route.is_moon_tcp() && !link.bulk_ready() {
                        return Ok(false);
                    }
                    link.send(peer, route, &Message::Upload(sequence).encode(key, pattern))
                })?
                .map(|sent| (Stage::WaitUploadReport(sent), Message::UploadDone(sent))),
            Stage::SendDownload(train) => train
                .send_with_credit(self.options, now, self.tcp_credit, |sequence| {
                    if self.options.is_unpaced() && !route.is_moon_tcp() && !link.bulk_ready() {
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
            progress.pending_probe = None;
        }
        if let Some((stage, message)) = transition {
            if self.remote_download_complete && matches!(message, Message::DownloadDone(_)) {
                self.check(link, now)?;
                return Ok(Outcome::RemoteCompleted);
            }
            match message {
                Message::UploadDone(report) => self.trace(
                    "upload-window-complete",
                    format_args!("accepted_frames={}", report.sent),
                ),
                Message::UploadReport(received) => self.trace(
                    "upload-report-ready",
                    format_args!("received_frames={received}"),
                ),
                _ => {}
            }
            self.check(link, now)?;
            if let Message::UploadDone(report) = message
                && route.is_moon_tcp()
            {
                if self.receiver_owned_upload() {
                    // The independently timed peer report is authoritative.
                    // Keep retrying advisory Done for older suite-v2 peers,
                    // but don't gate receipt or restart its grace on admission.
                    self.advance(
                        Stage::WaitUploadReport(report),
                        Some(Message::UploadDone(report)),
                        TCP_UPLOAD_REPORT_WAIT,
                        now,
                    );
                } else {
                    self.advance(Stage::QueueUploadDone(report), None, HANDSHAKE, now);
                }
            } else {
                let report_wait = if route.is_moon()
                    && !route.is_moon_tcp()
                    && self.options.is_unpaced()
                    && self.operation == Some(Operation::Upload)
                    && matches!(message, Message::UploadDone(_))
                {
                    UDP_UPLOAD_REPORT_WAIT
                } else {
                    HANDSHAKE
                };
                self.advance(stage, Some(message), report_wait, now);
            }
        }
        Ok(Outcome::Active)
    }
}
