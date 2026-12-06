//! Pace two one-way transfers and admit only controller-authorized peers.

mod route;
mod support;
mod train;

#[cfg(test)]
mod tests;

use std::io;
use std::time::{Duration, Instant};

use crate::{Node, NodeId, RuntimeError, StateStore};

use super::protocol::{Key, Message, PAYLOAD_BYTES, TYPE_ID, TrainReport, direction};
use super::{
    PeerReply, PeerSpeedTestDirection, PeerSpeedTestError, PeerSpeedTestOptions,
    PeerSpeedTestPhase, PeerSpeedTestProgress, PeerSpeedTestResult, ProgressSender, Reply,
    SupportReply,
};

use route::Route;
use train::{ReceiveTrain, SendTrain};

const HANDSHAKE: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_millis(200);
const COOLDOWN: Duration = Duration::from_secs(1);
const CHECK_AUTHORIZATION: Duration = Duration::from_millis(100);
const ADMISSION_INTERVAL: Duration = Duration::from_millis(40);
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
const LATENCY_REPLY_INTERVAL: Duration = Duration::from_millis(800);

pub(crate) trait Link {
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError>;
    fn prepare_support(&mut self, _peer: u64, _network: u64) -> Result<bool, RuntimeError> {
        Ok(false)
    }
    fn send(&mut self, peer: u64, route: Route, payload: &[u8]) -> Result<bool, RuntimeError>;
}

impl<S: StateStore> Link for Node<S> {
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

pub(crate) struct Engine {
    respondent: bool,
    session: Option<Session>,
    cooldown: Option<Instant>,
    next_admission: Option<Instant>,
    support: support::Checks,
}

impl Default for Engine {
    fn default() -> Self {
        Self {
            respondent: true,
            session: None,
            cooldown: None,
            next_admission: None,
            support: support::Checks::default(),
        }
    }
}

impl Engine {
    fn active(&self) -> bool {
        self.session.is_some()
    }

    pub(crate) fn delay(&self, now: Instant) -> Option<Duration> {
        if self.active() {
            Some(TICK)
        } else {
            self.support.delay(now)
        }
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
        if !enabled
            && self
                .session
                .as_ref()
                .is_some_and(|session| session.reply.is_none())
        {
            if let Some(session) = self.session.take() {
                session.cancel(link);
            }
            self.cooldown = Some(now + COOLDOWN);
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
        if let Some(session) = self.session.as_mut() {
            if session.key == key && session.peer == peer && session.route.accepts(source) {
                #[cfg(feature = "moon-endpoints")]
                if matches!(session.stage, Stage::Opening)
                    && matches!(message, Message::Challenge(proof) if proof != 0)
                    || matches!(session.stage, Stage::Opening)
                        && session.proposed_plan
                        && matches!(message, Message::ChallengeReversed(proof) if proof != 0)
                {
                    session.route.bind(source);
                }
                let outcome = session.receive(link, message, now);
                if matches!(&outcome, Err(error) if !matches!(error, PeerSpeedTestError::Cancelled))
                {
                    session.cancel(link);
                }
                self.finish(outcome, now);
            }
            return;
        }
        let (options, reversed) = match message {
            Message::Open(options) => (options, false),
            Message::OpenReversed(options) => (options, true),
            _ => return,
        };
        if !self.respondent
            || !self.available(now)
            || self.next_admission.is_some_and(|next| now < next)
        {
            return;
        }
        self.next_admission = Some(now + ADMISSION_INTERVAL);
        if !link.authorize(peer, key.network).unwrap_or(false) {
            return;
        }
        let Ok(proof) = nonce() else {
            return;
        };
        if let Ok(mut session) =
            Session::new(peer, key, source, options, Stage::Unconfirmed(proof), now)
        {
            session.reversed = reversed;
            if matches!(session.send(link, session.challenge(proof)), Ok(true)) {
                self.session = Some(session);
            }
        }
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
    WaitUploadStart,
    AwaitUploadReady,
    WaitReverseComplete,
}

struct Prep {
    started: Instant,
    next: Instant,
    probes: u32,
    pending: Option<(u64, Instant)>,
    previous: Option<Duration>,
    delta_sum: Duration,
    deltas: u32,
}

impl Prep {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            next: now,
            probes: 0,
            pending: None,
            previous: None,
            delta_sum: Duration::ZERO,
            deltas: 0,
        }
    }

    fn observe(&mut self, reply: u64, now: Instant) -> Option<Duration> {
        let (nonce, sent) = self.pending?;
        if nonce != reply || now >= sent + PREP_INTERVAL {
            return None;
        }
        self.pending = None;
        let sample = now.saturating_duration_since(sent);
        if let Some(previous) = self.previous.replace(sample) {
            self.delta_sum += previous.abs_diff(sample);
            self.deltas += 1;
        }
        self.delta_sum.checked_div(self.deltas)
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
            jitter: None,
        }
    }

    fn ping(&self, rtt: Duration) {
        let _ = self.sender.try_send(PeerSpeedTestProgress {
            phase: PeerSpeedTestPhase::Latency,
            elapsed: Duration::ZERO,
            bits_per_second: None,
            rtt: Some(rtt),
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
                rtt: Some(rtt),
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
            rtt: Some(rtt),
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
            rtt: Some(rtt),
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
    proposed_plan: bool,
    reversed: bool,
    prep_nonces: [u64; PREP_COUNT as usize],
    legacy_opened: Option<Instant>,
    progress: Option<ProgressTap>,
    last_latency_reply: Option<Instant>,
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
            proposed_plan: false,
            reversed: false,
            prep_nonces: [0; PREP_COUNT as usize],
            legacy_opened: None,
            progress: None,
            last_latency_reply: None,
        })
    }

    fn challenge(&self, nonce: u64) -> Message {
        if self.reversed {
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
        if let Some(progress) = &mut self.progress {
            let phase = match stage {
                Stage::SendUpload(_) => Some(PeerSpeedTestPhase::Upload),
                Stage::ReceiveDownload(_) => Some(PeerSpeedTestPhase::Download),
                _ => None,
            };
            if let Some(phase) = phase {
                progress.sample(phase, 0, self.rtt, now);
            }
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
        if now >= self.expiry || self.reply.as_ref().is_some_and(Reply::is_closed) {
            return Ok(Outcome::Active);
        }
        // Route, nonce key, identity, and session were checked by receive_from.
        // Optional probes neither extend the session deadline nor change a result.
        match message {
            Message::PrepProbe(probe)
                if self.reversed
                    && self.reply.is_none()
                    && matches!(self.stage, Stage::WaitDownloadStart)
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
                    && now < prep.started + PREP_BUDGET
                    && let Some(jitter) = prep.observe(reply, now)
                    && let Some(progress) = &mut self.progress
                {
                    progress.jitter = Some(jitter);
                    progress.ping(self.rtt);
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
        let transfer_timeout = self.options.duration() + HANDSHAKE;
        match (&mut self.stage, message) {
            (Stage::Opening, Message::Challenge(proof) | Message::ChallengeReversed(proof))
                if proof != 0
                    && (!matches!(message, Message::ChallengeReversed(_))
                        || self.proposed_plan) =>
            {
                self.reversed = matches!(message, Message::ChallengeReversed(_));
                self.check(link, now)?;
                let opened = if self.reversed {
                    self.opened
                } else {
                    self.legacy_opened.unwrap_or(self.opened)
                };
                self.rtt = now.saturating_duration_since(opened);
                if let Some(progress) = &self.progress {
                    progress.ping(self.rtt);
                }
                self.advance(
                    Stage::Confirming,
                    Some(Message::Confirm(proof)),
                    HANDSHAKE,
                    now,
                );
            }
            (Stage::Unconfirmed(proof), Message::Open(_) | Message::OpenReversed(_))
                if now >= self.opened + if self.reversed { PLAN_RETRY } else { RETRY } =>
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
                    if self.reversed {
                        Stage::WaitDownloadStart
                    } else {
                        Stage::ReceiveUpload(ReceiveTrain::new(self.options, now))
                    },
                    Some(Message::Ready),
                    transfer_timeout,
                    now,
                );
            }
            (Stage::Confirming, Message::Ready) => {
                self.check(link, now)?;
                self.advance(
                    if self.reversed {
                        Stage::Preparing(Prep::new(now))
                    } else {
                        Stage::SendUpload(SendTrain::new(now))
                    },
                    None,
                    transfer_timeout,
                    now,
                );
            }
            (Stage::ReceiveUpload(train), Message::Upload(sequence))
            | (Stage::ReceiveDownload(train), Message::Download(sequence)) => {
                train.receive(sequence);
            }
            (Stage::ReceiveUpload(train), Message::UploadDone(report))
            | (Stage::ReceiveDownload(train), Message::DownloadDone(report)) => {
                train.finish(report, self.options, now);
            }
            (Stage::WaitUploadReport(report), Message::UploadReport(received))
                if received <= report.sent =>
            {
                if report.sent == 0 {
                    return Err(PeerSpeedTestError::Timeout);
                }
                let upload = direction(*report, received);
                self.check(link, now)?;
                if let Some(download) = self.download {
                    if !self.send(link, Message::Complete)? {
                        return Err(PeerSpeedTestError::Timeout);
                    }
                    return Ok(Outcome::Completed(self.measurement(upload, download)));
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
            (Stage::WaitComplete | Stage::WaitReverseComplete, Message::Complete) => {
                return Ok(Outcome::RemoteCompleted);
            }
            _ => {}
        }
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

    fn tick(&mut self, link: &mut impl Link, now: Instant) -> Result<Outcome, PeerSpeedTestError> {
        if self.reply.as_ref().is_some_and(Reply::is_closed) {
            return Ok(Outcome::Dropped);
        }
        if now >= self.expiry {
            return Err(
                if matches!(self.stage, Stage::Opening | Stage::Confirming) {
                    PeerSpeedTestError::Unavailable
                } else {
                    PeerSpeedTestError::Timeout
                },
            );
        }
        if now >= self.authorization && !matches!(self.stage, Stage::Unconfirmed(_)) {
            self.check(link, now)?;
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
            if now >= prep.started + PREP_BUDGET
                || (prep.probes == PREP_COUNT && (prep.pending.is_none() || now >= prep.next))
            {
                self.advance(
                    Stage::ReceiveDownload(ReceiveTrain::new(self.options, now)),
                    Some(Message::StartDownload),
                    self.options.duration() + HANDSHAKE,
                    now,
                );
            } else if prep.probes < PREP_COUNT && now >= prep.next {
                let probe = nonce()?;
                prep.probes += 1;
                prep.next = now + PREP_INTERVAL;
                prep.pending = Some((probe, now));
                self.send(link, Message::PrepProbe(probe))?;
            }
            return Ok(Outcome::Active);
        }

        let peer = self.peer;
        let key = self.key;
        let route = self.route;
        let pattern = &self.pattern;
        let transition = match &mut self.stage {
            Stage::SendUpload(train) => train
                .send(self.options, now, |sequence| {
                    link.send(peer, route, &Message::Upload(sequence).encode(key, pattern))
                })?
                .map(|sent| (Stage::WaitUploadReport(sent), Message::UploadDone(sent))),
            Stage::SendDownload(train) => train
                .send(self.options, now, |sequence| {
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
                    if self.reversed {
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
                    if self.reversed {
                        self.download = Some(download);
                        Some((Stage::AwaitUploadReady, Message::StartUpload))
                    } else {
                        if !self.send(link, Message::Complete)? {
                            return Err(PeerSpeedTestError::Timeout);
                        }
                        return Ok(Outcome::Completed(
                            self.measurement(
                                self.upload
                                    .expect("legacy download follows acknowledged upload"),
                                download,
                            ),
                        ));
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
                Stage::ReceiveDownload(train) => {
                    progress.sample(Download, train.unique, self.rtt, now)
                }
                _ => {}
            }
        }
        // Emit optional probes only while data is flowing, and after the paced payload.
        if transition.is_none()
            && matches!(self.stage, Stage::SendUpload(_) | Stage::ReceiveDownload(_))
            && let Some(probe) = self.progress.as_mut().and_then(|p| p.prepare_probe(now))
            && !matches!(self.send(link, Message::LatencyProbe(probe)), Ok(true))
            && let Some(progress) = &mut self.progress
        {
            progress.pending_probe = None;
        }
        if let Some((stage, message)) = transition {
            self.check(link, now)?;
            self.advance(stage, Some(message), HANDSHAKE, now);
        }
        Ok(Outcome::Active)
    }
}
