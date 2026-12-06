//! Manage bounded receiver deduplication and cooperative sender backpressure.

use std::time::{Duration, Instant};

use crate::RuntimeError;

use super::{PAYLOAD_BYTES, PeerSpeedTestOptions, TICK, TrainReport};

const SETTLE: Duration = Duration::from_millis(150);
const CLOCK_ROUNDING: Duration = Duration::from_micros(1);
pub(super) const SECOND: u128 = 1_000_000_000;
const UNPACED_BATCH: usize = 128;
const REORDER_WINDOW: u32 = 1 << 16;

pub(super) struct SendTrain {
    started: Instant,
    credited: Instant,
    credit: u128,
    pub(super) sent: u32,
    elapsed_us: u32,
    blocked: bool,
}

impl SendTrain {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            started: now,
            credited: now,
            credit: 0,
            sent: 0,
            elapsed_us: 0,
            blocked: false,
        }
    }

    pub(super) fn send(
        &mut self,
        options: PeerSpeedTestOptions,
        now: Instant,
        mut send: impl FnMut(u32) -> Result<bool, RuntimeError>,
    ) -> Result<Option<TrainReport>, RuntimeError> {
        let deadline = self.started + options.duration();
        if options.is_unpaced() {
            if now >= deadline || self.sent == u32::MAX {
                return Ok(Some(self.report()));
            }
            self.blocked = false;
            for _ in 0..UNPACED_BATCH {
                if !send(self.sent)? {
                    self.blocked = true;
                    break;
                }
                self.sent += 1;
                self.elapsed_us = (now - self.started).as_nanos().div_ceil(1_000).max(1) as u32;
                if self.sent == u32::MAX {
                    return Ok(Some(self.report()));
                }
            }
            return Ok(None);
        }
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

    pub(super) fn retry_delay(&self) -> Duration {
        if self.blocked {
            Duration::from_millis(1)
        } else {
            Duration::ZERO
        }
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
    highest: Option<u32>,
    unpaced: bool,
    pub(super) unique: u32,
    started: Instant,
    finished: Option<(TrainReport, Instant)>,
}

impl ReceiveTrain {
    pub(super) fn new(options: PeerSpeedTestOptions, now: Instant) -> Self {
        Self {
            received: vec![
                false;
                if options.is_unpaced() {
                    REORDER_WINDOW
                } else {
                    options.packet_limit()
                } as usize
            ],
            highest: None,
            unpaced: options.is_unpaced(),
            unique: 0,
            started: now,
            finished: None,
        }
    }

    pub(super) fn receive(&mut self, sequence: u32) {
        if self.unpaced {
            if sequence == u32::MAX
                || self
                    .finished
                    .is_some_and(|(report, _)| sequence >= report.sent)
            {
                return;
            }
            if let Some(highest) = self.highest {
                if sequence <= highest.saturating_sub(REORDER_WINDOW) && highest >= REORDER_WINDOW {
                    return;
                }
                if sequence > highest {
                    let advance = sequence - highest;
                    if advance >= REORDER_WINDOW {
                        self.received.fill(false);
                    } else {
                        for value in highest + 1..=sequence {
                            self.received[(value % REORDER_WINDOW) as usize] = false;
                        }
                    }
                }
            }
            self.highest = Some(
                self.highest
                    .map_or(sequence, |highest| highest.max(sequence)),
            );
            let slot = &mut self.received[(sequence % REORDER_WINDOW) as usize];
            if !*slot {
                *slot = true;
                self.unique += 1;
            }
            return;
        }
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
            && (!self.unpaced || self.highest.is_none_or(|sequence| sequence < report.sent))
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
                if self.unpaced {
                    self.unique
                } else {
                    self.received[..report.sent as usize]
                        .iter()
                        .filter(|received| **received)
                        .count() as u32
                },
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_only_train_exceeds_old_rate_and_volume_limits_and_respects_backpressure() {
        let options = PeerSpeedTestOptions::unpaced(1_000);
        let start = Instant::now();
        let mut sender = SendTrain::new(start);
        let mut receiver = ReceiveTrain::new(options, start);
        let mut attempts = 0;
        sender
            .send(options, start + Duration::from_millis(1), |_| {
                attempts += 1;
                Ok(false)
            })
            .unwrap();
        assert_eq!(attempts, 1);
        assert_eq!(sender.sent, 0);
        assert!(!sender.retry_delay().is_zero());
        for i in 1..100 {
            let done = sender
                .send(options, start + TICK * i, |sequence| {
                    receiver.receive(sequence);
                    receiver.receive(sequence);
                    Ok(true)
                })
                .unwrap();
            assert!(done.is_none());
        }
        assert!(sender.retry_delay().is_zero());
        let end = start + Duration::from_secs(1);
        let report = sender
            .send(options, end, |_| panic!("must stop at the deadline"))
            .unwrap()
            .unwrap();
        assert!(usize::try_from(report.sent).unwrap() * PAYLOAD_BYTES > 8 * 1024 * 1024);
        assert!(report.valid(options));
        receiver.finish(report, options, end);
        assert_eq!(receiver.result(end + SETTLE), Some((report, report.sent)));
    }

    #[test]
    fn time_only_receive_counts_late_unique_packets_without_allocating_by_sequence() {
        let options = PeerSpeedTestOptions::unpaced(1_000);
        let start = Instant::now();
        let mut rx = ReceiveTrain::new(options, start);
        for sequence in [
            1,
            REORDER_WINDOW - 1,
            REORDER_WINDOW,
            1,
            0,
            2,
            REORDER_WINDOW,
            u32::MAX,
        ] {
            rx.receive(sequence);
        }
        assert_eq!(rx.unique, 4);
        assert_eq!(rx.received.len(), REORDER_WINDOW as usize);
        let report = TrainReport {
            sent: REORDER_WINDOW + 2,
            elapsed_us: 500_000,
        };
        let end = start + Duration::from_millis(500);
        rx.finish(report, options, end);
        rx.receive(report.sent);
        rx.receive(report.sent - 1);
        assert_eq!(rx.result(end + SETTLE), Some((report, 5)));
    }
}
