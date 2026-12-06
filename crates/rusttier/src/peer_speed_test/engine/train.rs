//! Bound each data train by receiver deduplication and sender pacing.

use std::time::{Duration, Instant};

use crate::RuntimeError;

use super::{PAYLOAD_BYTES, PeerSpeedTestOptions, TICK, TrainReport};

const SETTLE: Duration = Duration::from_millis(150);
const CLOCK_ROUNDING: Duration = Duration::from_micros(1);
pub(super) const SECOND: u128 = 1_000_000_000;

pub(super) struct SendTrain {
    started: Instant,
    credited: Instant,
    credit: u128,
    pub(super) sent: u32,
    elapsed_us: u32,
}

impl SendTrain {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            started: now,
            credited: now,
            credit: 0,
            sent: 0,
            elapsed_us: 0,
        }
    }

    pub(super) fn send(
        &mut self,
        options: PeerSpeedTestOptions,
        now: Instant,
        mut send: impl FnMut(u32) -> Result<bool, RuntimeError>,
    ) -> Result<Option<TrainReport>, RuntimeError> {
        let deadline = self.started + options.duration();
        if now >= deadline || self.sent >= options.packet_limit() {
            return Ok(Some(self.report()));
        }
        let packet_cost = PAYLOAD_BYTES as u128 * SECOND;
        let rate = u128::from(options.max_bytes_per_second);
        let elapsed = now.saturating_duration_since(self.credited).as_nanos();
        let burst = rate * TICK.as_nanos() + packet_cost;
        self.credited = now;
        self.credit = (self.credit + elapsed * rate).min(burst);
        while self.credit >= packet_cost && self.sent < options.packet_limit() {
            if !send(self.sent)? {
                // A full egress queue cannot count as accepted payload or accumulate a burst.
                self.credit %= packet_cost;
                break;
            }
            self.credit -= packet_cost;
            self.sent += 1;
            self.elapsed_us = (now - self.started).as_nanos().div_ceil(1_000) as u32;
        }
        Ok((self.sent == options.packet_limit()).then(|| self.report()))
    }

    fn report(&self) -> TrainReport {
        TrainReport {
            sent: self.sent,
            elapsed_us: self.elapsed_us,
        }
    }
}

pub(super) struct ReceiveTrain {
    received: Vec<bool>,
    pub(super) unique: u32,
    started: Instant,
    finished: Option<(TrainReport, Instant)>,
}

impl ReceiveTrain {
    pub(super) fn new(options: PeerSpeedTestOptions, now: Instant) -> Self {
        Self {
            received: vec![false; options.packet_limit() as usize],
            unique: 0,
            started: now,
            finished: None,
        }
    }

    pub(super) fn receive(&mut self, sequence: u32) {
        if let Some(packet) = self.received.get_mut(sequence as usize)
            && !*packet
        {
            *packet = true;
            self.unique += 1;
        }
    }

    pub(super) fn finish(
        &mut self,
        report: TrainReport,
        options: PeerSpeedTestOptions,
        now: Instant,
    ) {
        if self.finished.is_none()
            && report.valid(options)
            && report.duration() <= now.saturating_duration_since(self.started) + CLOCK_ROUNDING
        {
            self.finished = Some((report, now + SETTLE));
        }
    }

    pub(super) fn result(&self, now: Instant) -> Option<(TrainReport, u32)> {
        let (report, settled) = self.finished?;
        (now >= settled).then(|| {
            (
                report,
                self.received[..report.sent as usize]
                    .iter()
                    .filter(|received| **received)
                    .count() as u32,
            )
        })
    }
}
