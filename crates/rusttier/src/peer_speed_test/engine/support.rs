//! Confirm an authorized peer can respond before starting a data train.

use std::time::{Duration, Instant};

use super::{Key, Link, Message, PAYLOAD_BYTES, PeerSpeedTestError, Route, RuntimeError, nonce};
use crate::peer_speed_test::{PeerSpeedTestSupport, SupportReply};

const TIMEOUT: Duration = Duration::from_millis(1_200);
const RETRY_AFTER: Duration = Duration::from_millis(350);
const PROOF_TIMEOUT: Duration = Duration::from_secs(2);
const PROOF_POLL: Duration = Duration::from_millis(100);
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
    awaiting_proof: bool,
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
            let authorized = link.authorize(peer, network)?;
            let preparing = link.prepare_support(peer, network)?;
            if !authorized && !preparing {
                return Err(PeerSpeedTestError::Unauthorized);
            }
            let key = Key {
                session: nonce()?,
                network,
            };
            let (timeout, retry) = if authorized {
                send(link, peer, key, Message::CapabilityQuery)?;
                (TIMEOUT, RETRY_AFTER)
            } else {
                (PROOF_TIMEOUT, PROOF_POLL)
            };
            Ok((key, timeout, retry, !authorized))
        })();
        match key {
            Ok((key, timeout, retry, awaiting_proof)) => self.pending.push(Check {
                peer,
                key,
                expires: now + timeout,
                retry: Some(now + retry),
                awaiting_proof,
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
        if !link.authorize(peer, key.network).unwrap_or(false) {
            return;
        }
        self.next_response = Some(now + RESPONSE_INTERVAL);
        let _ = send(
            link,
            peer,
            key,
            Message::CapabilityReply {
                moon_endpoint: cfg!(feature = "moon-endpoints"),
            },
        );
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
                && !check.awaiting_proof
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
                let result = if check.awaiting_proof {
                    Err(PeerSpeedTestError::Unauthorized)
                } else {
                    Ok(PeerSpeedTestSupport::Unconfirmed)
                };
                let _ = check.reply.send(result);
                continue;
            }
            if check.retry.is_some_and(|retry| now >= retry) {
                check.retry = None;
                let authorized = link
                    .authorize(check.peer, check.key.network)
                    .unwrap_or(false);
                if check.awaiting_proof {
                    let _ = link.prepare_support(check.peer, check.key.network);
                    if authorized {
                        check.awaiting_proof = false;
                        check.expires = now + TIMEOUT;
                        check.retry = Some(now + RETRY_AFTER);
                    } else {
                        check.retry = Some(now + PROOF_POLL);
                    }
                }
                if authorized {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct TestLink {
        authorized: bool,
        sends: usize,
    }

    impl Link for TestLink {
        fn bulk_ready(&self) -> bool {
            true
        }

        fn authorize(&mut self, _peer: u64, _network: u64) -> Result<bool, RuntimeError> {
            Ok(self.authorized)
        }

        fn send(
            &mut self,
            _peer: u64,
            _route: Route,
            _payload: &[u8],
        ) -> Result<bool, RuntimeError> {
            self.sends += 1;
            Ok(true)
        }
    }

    #[test]
    fn capability_responder_budget_is_only_spent_on_authorized_queries() {
        let key = Key {
            session: 1,
            network: 2,
        };
        let now = Instant::now();
        let mut checks = Checks::default();
        let mut link = TestLink::default();

        checks.respond(&mut link, 3, key, now);
        assert_eq!(link.sends, 0);

        link.authorized = true;
        checks.respond(&mut link, 4, key, now);
        checks.respond(&mut link, 5, key, now);
        assert_eq!(link.sends, 1);
        checks.respond(&mut link, 5, key, now + RESPONSE_INTERVAL);
        assert_eq!(link.sends, 2);
    }
}
