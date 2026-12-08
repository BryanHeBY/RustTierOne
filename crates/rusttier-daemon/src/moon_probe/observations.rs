//! Bounded in-memory history from explicit probes only.

use std::{collections::VecDeque, time::Duration};

use rusttier::Moon;
use rusttier_management_client::moon_probe::{MoonPathObservation, MoonProbeResult};
use tokio::{sync::watch, time::Instant};

use crate::moon_endpoints::Config;

const TTL: Duration = Duration::from_secs(30);
const CAPACITY: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Epoch {
    config: u64,
    underlay: u64,
}

struct Entry {
    world: u64,
    timestamp: u64,
    signature: Vec<u8>,
    at: Instant,
    result: MoonProbeResult,
}

impl Entry {
    fn matches(&self, moon: &Moon) -> bool {
        self.world == moon.id
            && self.timestamp == moon.timestamp
            && self.signature == moon.signature
    }
}

pub(super) struct Observations {
    config: watch::Receiver<Config>,
    epoch: Epoch,
    entries: VecDeque<Entry>,
}

impl Observations {
    pub(super) fn new(mut config: watch::Receiver<Config>, underlay: u64) -> Self {
        config.borrow_and_update();
        Self {
            config,
            epoch: Epoch {
                config: 0,
                underlay,
            },
            entries: VecDeque::new(),
        }
    }

    /// Observe generation changes, not just equality of values; a transition
    /// away and back during an in-flight probe invalidates its evidence.
    pub(super) fn epoch(&mut self, underlay: u64) -> Epoch {
        if self.config.has_changed().unwrap_or(false) {
            self.config.borrow_and_update();
            self.epoch.config = self.epoch.config.wrapping_add(1);
            self.entries.clear();
        }
        if self.epoch.underlay != underlay {
            self.epoch.underlay = underlay;
            self.entries.clear();
        }
        self.epoch
    }

    pub(super) fn store(
        &mut self,
        moon: &Moon,
        results: impl IntoIterator<Item = (Instant, MoonProbeResult)>,
        now: Instant,
    ) {
        self.expire(moon, now);
        for (at, result) in results {
            if now.saturating_duration_since(at) >= TTL {
                continue;
            }
            let same_path = |entry: &Entry| {
                entry.world == moon.id
                    && entry.result.root == result.root
                    && entry.result.endpoint == result.endpoint
                    && entry.result.address == result.address
            };
            if let Some(index) = self.entries.iter().position(same_path) {
                if self.entries[index].at > at {
                    continue;
                }
                self.entries.remove(index);
            }
            if self.entries.len() >= CAPACITY {
                // Request completion order may differ from observation order.
                if let Some((index, _)) = self.entries.iter().enumerate().min_by_key(|(_, e)| e.at)
                {
                    self.entries.remove(index);
                }
            }
            self.entries.push_back(Entry {
                world: moon.id,
                timestamp: moon.timestamp,
                signature: moon.signature.clone(),
                at,
                result,
            });
        }
    }

    pub(super) fn read(&mut self, moon: &Moon, now: Instant) -> Vec<MoonPathObservation> {
        self.expire(moon, now);
        let mut result: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| entry.matches(moon))
            .map(|entry| MoonPathObservation {
                result: entry.result.clone(),
                age_ms: now.saturating_duration_since(entry.at).as_millis() as u64,
            })
            .collect();
        result.sort_by(|a, b| {
            (&a.result.root, &a.result.endpoint, a.result.address).cmp(&(
                &b.result.root,
                &b.result.endpoint,
                b.result.address,
            ))
        });
        result
    }

    fn expire(&mut self, moon: &Moon, now: Instant) {
        self.entries.retain(|entry| {
            now.saturating_duration_since(entry.at) < TTL
                && (entry.world != moon.id || entry.matches(moon))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusttier_management_client::moon_probe::MoonProbeOutcome;

    fn moon(world: u64) -> Moon {
        Moon {
            id: world,
            timestamp: 12,
            signature: vec![42],
            updates_must_be_signed_by: vec![],
            roots: vec![],
            extended_endpoints: Default::default(),
            has_endpoint_attachment: false,
        }
    }

    fn observation(port: u16) -> MoonProbeResult {
        MoonProbeResult {
            root: "0000000123".into(),
            endpoint: "udp://moon.example.net:9993".into(),
            address: Some(([192, 0, 2, 1], port).into()),
            tcp_connected: false,
            outcome: MoonProbeOutcome::Verified,
            elapsed_ms: Some(3),
            detail: None,
        }
    }

    #[test]
    fn keeps_observations_per_world_revision_and_concrete_address_until_monotonic_expiry() {
        let (_, config) = watch::channel(Config::default());
        let mut state = Observations::new(config, 0);
        let start = Instant::now();
        let first = moon(1);
        let second = moon(2);
        state.store(
            &first,
            [(start, observation(3)), (start, observation(4))],
            start,
        );
        state.store(&second, [(start, observation(3))], start);
        let entries = state.read(&first, start + Duration::from_secs(2));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].age_ms, 2_000);
        assert_eq!(entries[1].result.address.unwrap().port(), 4);
        assert_eq!(state.read(&second, start).len(), 1);
        let mut other_revision = first.clone();
        other_revision.signature = vec![99]; // Even with unchanged timestamp.
        assert!(state.read(&other_revision, start).is_empty());
        assert!(state.read(&first, start).is_empty());
        assert!(state.read(&second, start + TTL).is_empty());
    }

    #[test]
    fn generation_changes_purge_cache_even_if_config_reverts() {
        let (tx, config) = watch::channel(Config::default());
        let mut state = Observations::new(config, 0);
        let start = Instant::now();
        let moon = moon(1);
        let epoch = state.epoch(0);
        state.store(&moon, [(start, observation(3))], start);
        tx.send_replace(Config::default());
        tx.send_replace(Config::default());
        assert_ne!(state.epoch(0), epoch);
        assert!(state.read(&moon, start).is_empty());
        state.store(&moon, [(start, observation(3))], start);
        state.epoch(1);
        assert!(state.read(&moon, start).is_empty());
    }

    #[test]
    fn bounds_history_without_replacing_newer_evidence_with_a_slow_older_result() {
        let (_, config) = watch::channel(Config::default());
        let mut state = Observations::new(config, 0);
        let start = Instant::now();
        let now = start + Duration::from_secs(2);
        let moon = moon(1);
        state.store(
            &moon,
            (1..=CAPACITY as u16).map(|port| (start, observation(port))),
            now,
        );
        let mut latest = observation(1);
        latest.elapsed_ms = Some(10);
        state.store(
            &moon,
            [
                (now, latest.clone()),
                (start, observation(1)),
                (now, observation(4000)),
            ],
            now,
        );
        let read = state.read(&moon, now);
        assert_eq!(read.len(), CAPACITY);
        assert_eq!(read[0].result, latest);
        assert!(
            read.iter()
                .all(|item| item.result.address.unwrap().port() != 2)
        );
    }
}
