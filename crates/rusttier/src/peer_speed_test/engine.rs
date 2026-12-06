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
    PeerSpeedTestResult, Reply, SupportReply,
};

use route::Route;
use train::{ReceiveTrain, SendTrain};

const HANDSHAKE: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_millis(200);
const COOLDOWN: Duration = Duration::from_secs(1);
const CHECK_AUTHORIZATION: Duration = Duration::from_millis(100);
const ADMISSION_INTERVAL: Duration = Duration::from_millis(40);
const TICK: Duration = Duration::from_millis(10);

pub(crate) trait Link {
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError>;
    fn send(&mut self, peer: u64, route: Route, payload: &[u8]) -> Result<bool, RuntimeError>;
}

impl<S: StateStore> Link for Node<S> {
    fn authorize(&mut self, peer: u64, network: u64) -> Result<bool, RuntimeError> {
        Ok(self
            .peer_network_ips(&[peer])?
            .get(&peer)
            .is_some_and(|claims| claims.iter().any(|claim| claim.network_id == network)))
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
        reply: PeerReply,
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
            Reply::Peer(reply),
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
        reply: super::MoonReply,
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
            Reply::Moon(reply),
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
        reply: Reply,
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
            session.send(link, Message::Open(options))?;
            Ok(session)
        })();
        match start {
            Ok(mut session) => {
                session.retry = Some((Message::Open(options), now + RETRY));
                session.reply = Some(reply);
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
        let Message::Open(options) = message else {
            return;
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
        if let Ok(session) =
            Session::new(peer, key, source, options, Stage::Unconfirmed(proof), now)
            && matches!(session.send(link, Message::Challenge(proof)), Ok(true))
        {
            self.session = Some(session);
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
        })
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
        let transfer_timeout = self.options.duration() + HANDSHAKE;
        match (&mut self.stage, message) {
            (Stage::Opening, Message::Challenge(proof)) if proof != 0 => {
                self.check(link, now)?;
                self.rtt = now.saturating_duration_since(self.opened);
                self.advance(
                    Stage::Confirming,
                    Some(Message::Confirm(proof)),
                    HANDSHAKE,
                    now,
                );
            }
            (Stage::Unconfirmed(proof), Message::Open(_)) if now >= self.opened + RETRY => {
                // A repeated Open can recover one lost Challenge. Each such response
                // is smaller than its request, and no response is sent from a timer.
                let proof = *proof;
                self.check(link, now)?;
                self.opened = now;
                self.send(link, Message::Challenge(proof))?;
            }
            (Stage::Unconfirmed(proof), Message::Confirm(answer)) if *proof == answer => {
                self.check(link, now)?;
                self.advance(
                    Stage::ReceiveUpload(ReceiveTrain::new(self.options, now)),
                    Some(Message::Ready),
                    transfer_timeout,
                    now,
                );
            }
            (Stage::Confirming, Message::Ready) => {
                self.check(link, now)?;
                self.advance(
                    Stage::SendUpload(SendTrain::new(now)),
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
                self.advance(
                    Stage::SendDownload(SendTrain::new(now)),
                    None,
                    transfer_timeout,
                    now,
                );
            }
            (Stage::WaitComplete, Message::Complete) => return Ok(Outcome::RemoteCompleted),
            _ => {}
        }
        Ok(Outcome::Active)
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
            self.send(link, message)?;
            self.retry = Some((message, now + RETRY));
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
                .map(|sent| (Stage::WaitComplete, Message::DownloadDone(sent))),
            Stage::ReceiveUpload(train) => train
                .result(now)
                .map(|(_, received)| (Stage::WaitDownloadStart, Message::UploadReport(received))),
            Stage::ReceiveDownload(train) => {
                if let Some((report, received)) = train.result(now) {
                    if report.sent == 0 {
                        return Err(PeerSpeedTestError::Timeout);
                    }
                    self.check(link, now)?;
                    if !self.send(link, Message::Complete)? {
                        return Err(PeerSpeedTestError::Timeout);
                    }
                    return Ok(Outcome::Completed(PeerSpeedTestResult {
                        peer_id: self.peer,
                        network_id: self.key.network,
                        rtt: self.rtt,
                        upload: self
                            .upload
                            .expect("download follows an acknowledged upload"),
                        download: direction(report, received),
                    }));
                }
                None
            }
            _ => None,
        };
        if let Some((stage, message)) = transition {
            self.check(link, now)?;
            self.advance(stage, Some(message), HANDSHAKE, now);
        }
        Ok(Outcome::Active)
    }
}
