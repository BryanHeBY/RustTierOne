//! Confirm an authorized peer can respond before starting a data train.

use std::time::{Duration, Instant};

use super::{Key, Link, Message, PAYLOAD_BYTES, PeerSpeedTestError, Route, RuntimeError, nonce};
use crate::peer_speed_test::{PeerSpeedTestSupport, SupportReply};

const TIMEOUT: Duration = Duration::from_millis(1_200);
const RETRY_AFTER: Duration = Duration::from_millis(350);
const RESPONSE_INTERVAL: Duration = Duration::from_millis(40);
const REQUEST_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PENDING: usize = 8;

#[derive(Default)]
pub(super) struct Checks {
    pending: Vec<Check>,
    next_response: Option<Instant>,
    request_window: Option<(Instant, usize)>,
}

struct Check {
    peer: u64,
    key: Key,
    expires: Instant,
    retry: Option<Instant>,
    reply: SupportReply,
}

impl Checks {
    pub(super) fn delay(&self, now: Instant) -> Option<Duration> {
        self.pending
            .iter()
            .map(|check| check.retry.unwrap_or(check.expires))
            .min()
            .map(|next| next.saturating_duration_since(now))
    }

    pub(super) fn start(
        &mut self,
        link: &mut impl Link,
        peer: u64,
        network: u64,
        reply: SupportReply,
        now: Instant,
    ) {
        if reply.is_closed() {
            return;
        }
        let key = (|| {
            if peer == 0 || peer >> 40 != 0 || network == 0 {
                return Err(PeerSpeedTestError::InvalidOptions);
            }
            self.pending.retain(|check| !check.reply.is_closed());
            if self.pending.len() >= MAX_PENDING || !self.admit(now) {
                return Err(PeerSpeedTestError::Busy);
            }
            if !link.authorize(peer, network)? {
                return Err(PeerSpeedTestError::Unauthorized);
            }
            let key = Key {
                session: nonce()?,
                network,
            };
            send(link, peer, key, Message::CapabilityQuery)?;
            Ok(key)
        })();
        match key {
            Ok(key) => self.pending.push(Check {
                peer,
                key,
                expires: now + TIMEOUT,
                retry: Some(now + RETRY_AFTER),
                reply,
            }),
            Err(error) => {
                let _ = reply.send(Err(error));
            }
        }
    }

    fn admit(&mut self, now: Instant) -> bool {
        let (expires, requests) = self
            .request_window
            .get_or_insert((now + REQUEST_INTERVAL, 0));
        if now >= *expires {
            *expires = now + REQUEST_INTERVAL;
            *requests = 0;
        }
        if *requests >= MAX_PENDING {
            return false;
        }
        *requests += 1;
        true
    }

    pub(super) fn respond(&mut self, link: &mut impl Link, peer: u64, key: Key, now: Instant) {
        if self.next_response.is_some_and(|next| now < next) {
            return;
        }
        self.next_response = Some(now + RESPONSE_INTERVAL);
        if link.authorize(peer, key.network).unwrap_or(false) {
            let _ = send(
                link,
                peer,
                key,
                Message::CapabilityReply {
                    moon_endpoint: cfg!(feature = "moon-endpoints"),
                },
            );
        }
    }

    pub(super) fn confirm(
        &mut self,
        link: &mut impl Link,
        peer: u64,
        key: Key,
        moon_endpoint: bool,
        now: Instant,
    ) {
        let Some(index) = self.pending.iter().position(|check| {
            check.peer == peer
                && check.key == key
                && now < check.expires
                && !check.reply.is_closed()
        }) else {
            return;
        };
        let check = self.pending.swap_remove(index);
        let result = match link.authorize(peer, key.network) {
            Ok(true) => Ok(PeerSpeedTestSupport::Confirmed { moon_endpoint }),
            Ok(false) => Err(PeerSpeedTestError::Unauthorized),
            Err(error) => Err(error.into()),
        };
        let _ = check.reply.send(result);
    }

    pub(super) fn tick(&mut self, link: &mut impl Link, now: Instant) {
        let mut index = 0;
        while let Some(check) = self.pending.get_mut(index) {
            if check.reply.is_closed() {
                self.pending.swap_remove(index);
                continue;
            }
            if now >= check.expires {
                let check = self.pending.swap_remove(index);
                let _ = check.reply.send(Ok(PeerSpeedTestSupport::Unconfirmed));
                continue;
            }
            if check.retry.is_some_and(|retry| now >= retry) {
                check.retry = None;
                if link
                    .authorize(check.peer, check.key.network)
                    .unwrap_or(false)
                {
                    let _ = send(link, check.peer, check.key, Message::CapabilityQuery);
                }
            }
            index += 1;
        }
    }
}

fn send(link: &mut impl Link, peer: u64, key: Key, message: Message) -> Result<(), RuntimeError> {
    let payload = message.encode(key, &[0; PAYLOAD_BYTES]);
    link.send(peer, Route::Peer, &payload).map(|_| ())
}
