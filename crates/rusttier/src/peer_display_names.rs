//! Cache peer names by authenticated identity and exchange them through user messages.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::{Duration, Instant};

use crate::{Error, Node, NodeId, PeerRole, StateStore};

pub(crate) const TYPE_ID: u64 = 0x5254_4e41_4d45_8ac7;
const QUERY: u8 = 0;
const RESPONSE: u8 = 1;
const VERSION: u8 = 1;
const HEADER: usize = 10;
const MAX_NAME_BYTES: usize = 128;
pub(crate) const MAX_MESSAGE: usize = HEADER + MAX_NAME_BYTES;
const RETRY: Duration = Duration::from_secs(30);
const UNANSWERED_RETRY_INITIAL: Duration = Duration::from_secs(3);
const UNANSWERED_RETRY_SECOND: Duration = Duration::from_secs(10);
const EXPIRE: Duration = Duration::from_secs(120);
const MAX_QUERIES: usize = 16;
const MAX_TRACKED: usize = 4096;

/// Settings for local aliases and optional publication of this node's display name.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerDisplayNameConfig {
    own: Option<String>,
    aliases: BTreeMap<u64, String>,
}

impl PeerDisplayNameConfig {
    /// Validate printable UTF-8 names. Different node IDs may share the same name.
    pub fn new(own: Option<String>, aliases: BTreeMap<u64, String>) -> io::Result<Self> {
        let mut config = Self::default();
        config.set_display_name(own)?;
        for (id, name) in aliases {
            config.set_alias(id, Some(name))?;
        }
        Ok(config)
    }

    /// Name reported to requesting authenticated RustTier peers, if enabled.
    pub fn display_name(&self) -> Option<&str> {
        self.own.as_deref()
    }

    /// Local labels keyed by 40-bit peer IDs.
    pub fn aliases(&self) -> &BTreeMap<u64, String> {
        &self.aliases
    }

    /// Change the reported node name or disable publication with `None`.
    pub fn set_display_name(&mut self, name: Option<String>) -> io::Result<()> {
        self.own = name.map(validate).transpose()?;
        Ok(())
    }

    /// Set or remove a local label for a node.
    pub fn set_alias(&mut self, peer: u64, name: Option<String>) -> io::Result<()> {
        if !(1..=0xff_ffff_ffff).contains(&peer) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid peer alias node ID",
            ));
        }
        if let Some(name) = name {
            self.aliases.insert(peer, validate(name)?);
        } else {
            self.aliases.remove(&peer);
        }
        Ok(())
    }
}

fn validate(name: String) -> io::Result<String> {
    if valid(&name) {
        Ok(name)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid peer display name",
        ))
    }
}

fn valid(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= MAX_NAME_BYTES
        && !name.chars().any(|character| {
            character.is_control()
                || matches!(character, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

/// How this node learned the displayed name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerNameSource {
    /// The local administrator configured an alias for this identity.
    LocalAlias,
    /// The peer reported a name over its authenticated ZeroTier connection.
    PeerReported,
}

/// A human-readable label for a peer, with its source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisplayedPeerName {
    /// The label to display next to the peer's node ID.
    pub name: String,
    /// Whether a local configuration or the peer supplied the label.
    pub source: PeerNameSource,
}

struct Query {
    requested: Instant,
    nonce: u64,
    answered: bool,
    unanswered_attempts: u8,
    reported: Option<(Instant, String)>,
}

fn retry_delay(state: &Query) -> Duration {
    if state.answered {
        return RETRY;
    }
    match state.unanswered_attempts {
        0 | 1 => UNANSWERED_RETRY_INITIAL,
        2 => UNANSWERED_RETRY_SECOND,
        _ => RETRY,
    }
}

#[derive(Default)]
pub(crate) struct PeerNames {
    config: PeerDisplayNameConfig,
    queries: BTreeMap<u64, Query>,
    last_nonce: u64,
}

impl PeerNames {
    pub(crate) fn config(&mut self) -> &mut PeerDisplayNameConfig {
        &mut self.config
    }

    pub(crate) fn configure(&mut self, config: PeerDisplayNameConfig) {
        self.config = config;
    }

    pub(crate) fn lookup(
        &mut self,
        node: &mut Node<impl StateStore>,
        peers: Vec<NodeId>,
    ) -> Result<BTreeMap<u64, DisplayedPeerName>, Error> {
        let now = Instant::now();
        self.queries.retain(|_, state| {
            now.duration_since(state.requested) < EXPIRE
                || state
                    .reported
                    .as_ref()
                    .is_some_and(|(seen, _)| now.duration_since(*seen) < EXPIRE)
        });
        let mut names = BTreeMap::new();
        let mut pending = BTreeSet::new();
        for id in peers {
            let id = id.as_u64();
            if let Some(alias) = self.config.aliases.get(&id) {
                names.insert(
                    id,
                    DisplayedPeerName {
                        name: alias.clone(),
                        source: PeerNameSource::LocalAlias,
                    },
                );
                continue;
            }
            let previous = self.queries.get(&id);
            if let Some((seen, name)) = previous.and_then(|state| state.reported.as_ref())
                && now.duration_since(*seen) < EXPIRE
            {
                names.insert(
                    id,
                    DisplayedPeerName {
                        name: name.clone(),
                        source: PeerNameSource::PeerReported,
                    },
                );
            }
            if let Some(priority) = self.query_priority(id, now) {
                pending.insert(priority);
            }
        }
        let mut remaining = MAX_QUERIES;
        for (_, id) in pending {
            if remaining == 0 {
                break;
            }
            if (self.queries.len() >= MAX_TRACKED && !self.queries.contains_key(&id))
                || id == node.id().as_u64()
                || node
                    .peer(id)?
                    .is_none_or(|peer| peer.role == PeerRole::Planet)
            {
                continue;
            }
            self.last_nonce = self.last_nonce.wrapping_add(1);
            node.send_user_message(id, TYPE_ID, &header(QUERY, self.last_nonce))?;
            let previous = self.queries.remove(&id);
            let reported = previous.as_ref().and_then(|state| state.reported.clone());
            let unanswered_attempts = match previous {
                Some(prev) if !prev.answered => prev.unanswered_attempts.saturating_add(1),
                _ => 1,
            };
            self.queries.insert(
                id,
                Query {
                    requested: now,
                    nonce: self.last_nonce,
                    answered: false,
                    unanswered_attempts,
                    reported,
                },
            );
            remaining -= 1;
        }
        Ok(names)
    }

    fn query_priority(&self, id: u64, now: Instant) -> Option<(Option<Instant>, u64)> {
        // Unqueried peers come first, followed by the least recently queried peers.
        let state = self.queries.get(&id);
        match state {
            None => Some((None, id)),
            Some(state) => (now.duration_since(state.requested) >= retry_delay(state))
                .then_some((Some(state.requested), id)),
        }
    }

    pub(crate) fn receive(
        &mut self,
        node: &mut Node<impl StateStore>,
        origin: NodeId,
        message: &[u8],
    ) -> Result<(), Error> {
        let Some((&[version, operation, ref nonce @ ..], body)) =
            message.split_first_chunk::<HEADER>()
        else {
            return Ok(());
        };
        if version != VERSION {
            return Ok(());
        }
        let nonce = u64::from_be_bytes(*nonce);
        let peer = origin.as_u64();
        match operation {
            QUERY if body.is_empty() => {
                // Publication is explicit. An empty response allows a previous name to be cleared.
                let mut reply = header(RESPONSE, nonce).to_vec();
                reply.extend_from_slice(self.config.own.as_deref().unwrap_or_default().as_bytes());
                node.send_user_message(peer, TYPE_ID, &reply)?;
            }
            RESPONSE
                if let Some(query) = self.queries.get_mut(&peer)
                    && query.nonce == nonce
                    && !query.answered
                    && let Ok(name) = std::str::from_utf8(body)
                    && (name.is_empty() || valid(name)) =>
            {
                query.answered = true;
                query.unanswered_attempts = 0;
                query.reported = (!name.is_empty()).then(|| (Instant::now(), name.to_owned()));
            }
            _ => {}
        }
        Ok(())
    }
}

fn header(operation: u8, nonce: u64) -> [u8; HEADER] {
    let mut header = [0; HEADER];
    header[0] = VERSION;
    header[1] = operation;
    header[2..].copy_from_slice(&nonce.to_be_bytes());
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_peers_take_priority_over_due_refreshes() {
        let start = Instant::now();
        let mut names = PeerNames::default();
        let mut queried = BTreeSet::new();
        for now in [start, start + RETRY, start + RETRY * 2] {
            let pending: BTreeSet<_> = (1..=34)
                .filter_map(|id| names.query_priority(id, now))
                .collect();
            for (_, id) in pending.into_iter().take(MAX_QUERIES) {
                queried.insert(id);
                names.queries.insert(
                    id,
                    Query {
                        requested: now,
                        nonce: id,
                        answered: false,
                        unanswered_attempts: 1,
                        reported: None,
                    },
                );
            }
        }
        assert_eq!(queried, (1..=34).collect());
        assert_eq!(names.queries[&34].requested, start + RETRY * 2);
    }

    #[test]
    fn unanswered_queries_back_off_before_steady_refresh_interval() {
        let start = Instant::now();
        let mut names = PeerNames::default();
        let id = 0x123456789a;

        names.queries.insert(
            id,
            Query {
                requested: start,
                nonce: 1,
                answered: false,
                unanswered_attempts: 1,
                reported: None,
            },
        );
        assert!(
            names
                .query_priority(id, start + Duration::from_secs(2))
                .is_none()
        );
        assert!(
            names
                .query_priority(id, start + UNANSWERED_RETRY_INITIAL)
                .is_some()
        );

        let second = start + UNANSWERED_RETRY_INITIAL;
        names.queries.get_mut(&id).unwrap().requested = second;
        names.queries.get_mut(&id).unwrap().unanswered_attempts = 2;
        assert!(
            names
                .query_priority(id, second + Duration::from_secs(9))
                .is_none()
        );
        assert!(
            names
                .query_priority(id, second + UNANSWERED_RETRY_SECOND)
                .is_some()
        );

        let third = second + UNANSWERED_RETRY_SECOND;
        names.queries.get_mut(&id).unwrap().requested = third;
        names.queries.get_mut(&id).unwrap().unanswered_attempts = 3;
        assert!(
            names
                .query_priority(id, third + Duration::from_secs(29))
                .is_none()
        );
        assert!(names.query_priority(id, third + RETRY).is_some());
    }

    #[test]
    fn answered_query_resets_attempts_and_waits_full_refresh_interval() {
        let start = Instant::now();
        let mut names = PeerNames::default();
        let id = 0x123456789a;

        names.queries.insert(
            id,
            Query {
                requested: start,
                nonce: 7,
                answered: true,
                unanswered_attempts: 0,
                reported: Some((start, "router".into())),
            },
        );
        assert!(
            names
                .query_priority(id, start + UNANSWERED_RETRY_INITIAL)
                .is_none()
        );
        assert!(
            names
                .query_priority(id, start + UNANSWERED_RETRY_SECOND)
                .is_none()
        );
        assert!(
            names
                .query_priority(id, start + Duration::from_secs(29))
                .is_none()
        );
        assert!(names.query_priority(id, start + RETRY).is_some());
        assert_eq!(retry_delay(&names.queries[&id]), RETRY);
    }
}
