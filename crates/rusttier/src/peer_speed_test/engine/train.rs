//! Manage bounded receiver deduplication and cooperative sender backpressure.

use std::time::{Duration, Instant};

use crate::RuntimeError;

use super::{PAYLOAD_BYTES, PeerSpeedTestOptions, TICK, TrainReport};

const SETTLE: Duration = Duration::from_millis(150);
const CLOCK_ROUNDING: Duration = Duration::from_micros(1);
pub(super) const SECOND: u128 = 1_000_000_000;
pub(super) const UNPACED_BATCH: usize = 128;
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
        quantum: Option<usize>,
        mut send: impl FnMut(u32) -> Result<bool, RuntimeError>,
    ) -> Result<Option<TrainReport>, RuntimeError> {
        let deadline = self.started + options.duration();
        if !options.is_unpaced() && self.sent >= options.packet_limit() {
            // A volume-limited train ended at its last successful submission.
            return Ok(Some(self.report()));
        }
        if now >= deadline {
            // In either mode, a time-limited measurement includes the tail
            // spent waiting for egress. Using the last successful send here
            // inflates goodput under backpressure. Keep empty reports at zero.
            if self.sent != 0 {
                self.elapsed_us = options.duration_ms * 1_000;
            }
            return Ok(Some(self.report()));
        }
        if options.is_unpaced() {
            if self.sent == u32::MAX {
                return Ok(Some(self.report()));
            }
            self.blocked = false;
            for _ in 0..quantum.unwrap_or(UNPACED_BATCH) {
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
        let packet_cost = PAYLOAD_BYTES as u128 * SECOND;
        let rate = u128::from(options.max_bytes_per_second);
        let elapsed = now.saturating_duration_since(self.credited).as_nanos();
        let burst = rate * TICK.as_nanos() + packet_cost;
        self.credited = now;
        self.credit = (self.credit + elapsed * rate).min(burst);
        let mut remaining = quantum.unwrap_or(usize::MAX);
        while remaining > 0 && self.credit >= packet_cost && self.sent < options.packet_limit() {
            remaining -= 1;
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
    duration: Duration,
    finished: Option<(TrainReport, Instant)>,
    local_window_end: Option<Instant>,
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
            duration: options.duration(),
            finished: None,
            local_window_end: None,
        }
    }

    // Use the first accepted data packet as the clock origin, not the request RTT.
    pub(super) fn receive_in_window(
        &mut self,
        sequence: u32,
        now: Instant,
        duration: Duration,
        overall_deadline: Instant,
    ) {
        if self.local_window_end.is_none() && now + duration > overall_deadline {
            return;
        }
        self.receive_measured(sequence, now, duration);
    }

    // Done and its settlement grace authenticate and reconcile the sender
    // report. Neither extends the receiver's half-open sampling interval.
    // A reordered datagram still counts if it arrives before BOTH cutoffs.
    pub(super) fn past_window(&self, now: Instant) -> bool {
        self.local_window_end.is_some_and(|end| now >= end)
            || self.settle_deadline().is_some_and(|end| now >= end)
    }

    pub(super) fn receive_measured(&mut self, sequence: u32, now: Instant, duration: Duration) {
        if self.past_window(now) {
            return;
        }
        self.receive(sequence);
        if self.unique != 0 {
            self.local_window_end.get_or_insert(now + duration);
        }
    }

    pub(super) fn local_result(&self, now: Instant) -> Option<u32> {
        self.local_window_end
            .filter(|end| now >= *end)
            .map(|_| self.unique)
    }

    pub(super) fn receive(&mut self, sequence: u32) {
        if self
            .finished
            .is_some_and(|(report, _)| sequence >= report.sent)
        {
            return;
        }
        if self.unpaced {
            if sequence == u32::MAX {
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

    pub(super) fn settle_deadline(&self) -> Option<Instant> {
        self.finished.map(|(report, deadline)| {
            // Done can overtake UDP payload. For a full-duration report
            // with outstanding sequences, finish no earlier than the end
            // of the receiver's own window. The first payload anchors that
            // window once; neither late packets nor repeated Done extend it.
            if report.duration() == self.duration && self.unique < report.sent {
                self.local_window_end
                    .map_or(deadline, |end| deadline.max(end))
            } else {
                deadline
            }
        })
    }

    pub(super) fn result(&self, now: Instant) -> Option<(TrainReport, u32)> {
        let (report, _) = self.finished?;
        (now >= self.settle_deadline()?).then(|| {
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
    fn settlement_accepts_reordering_only_inside_the_receiver_window() {
        for options in [
            PeerSpeedTestOptions::unpaced(2000),
            PeerSpeedTestOptions::default(),
        ] {
            let mut receiver = ReceiveTrain::new(options, Instant::now());
            let duration = options.duration();
            let first = receiver.started + Duration::from_millis(100);
            let end = first + duration;
            receiver.receive_measured(1, first, duration);
            receiver.finish(
                TrainReport {
                    sent: 4,
                    elapsed_us: 2_000_000,
                },
                options,
                end - Duration::from_millis(50),
            );
            // The first missing sequence can arrive after Done. Its duplicate
            // and packets at or after the cutoff must not increase goodput.
            receiver.receive_measured(0, end - Duration::from_millis(1), duration);
            receiver.receive_measured(0, end - Duration::from_micros(1), duration);
            receiver.receive_measured(2, end, duration);
            receiver.receive_measured(3, end + Duration::from_millis(1), duration);
            assert_eq!(receiver.unique, 2);
            assert_eq!(receiver.result(end + SETTLE).unwrap().1, 2);
        }
    }

    #[test]
    fn early_done_keeps_the_full_first_payload_receive_window() {
        let options = PeerSpeedTestOptions::unpaced(1_000);
        let start = Instant::now();
        let mut receiver = ReceiveTrain::new(options, start);
        let first = start + Duration::from_millis(400);
        let done = start + Duration::from_millis(1_010);
        let report = TrainReport {
            sent: 3,
            elapsed_us: 1_000_000,
        };
        receiver.receive_measured(0, first, options.duration());
        receiver.finish(report, options, done);
        let early = done + SETTLE;
        assert!(receiver.result(early).is_none());
        receiver.finish(report, options, early);
        receiver.receive_measured(1, early + Duration::from_millis(10), options.duration());
        receiver.receive_measured(1, early + Duration::from_millis(20), options.duration());
        let end = first + options.duration();
        assert_eq!(receiver.settle_deadline(), Some(end));
        receiver.receive_measured(2, end, options.duration());
        assert_eq!(receiver.result(end), Some((report, 2)));
    }

    #[test]
    fn short_volume_and_fully_delivered_reports_keep_bounded_settlement() {
        for (elapsed_us, received) in [(500_000, 1), (1_000_000, 2)] {
            let options = PeerSpeedTestOptions::unpaced(1_000);
            let start = Instant::now();
            let mut receiver = ReceiveTrain::new(options, start);
            let first = start + Duration::from_millis(400);
            for sequence in 0..received {
                receiver.receive_measured(sequence, first, options.duration());
            }
            let done = start + Duration::from_millis(1_010);
            let report = TrainReport {
                sent: 2,
                elapsed_us,
            };
            receiver.finish(report, options, done);
            assert_eq!(receiver.settle_deadline(), Some(done + SETTLE));
            assert_eq!(receiver.result(done + SETTLE), Some((report, received)));
        }
    }

    #[test]
    fn time_only_train_exceeds_old_rate_and_volume_limits_and_respects_backpressure() {
        let options = PeerSpeedTestOptions::unpaced(1_000);
        let start = Instant::now();
        let mut sender = SendTrain::new(start);
        let mut receiver = ReceiveTrain::new(options, start);
        let mut attempts = 0;
        sender
            .send(options, start + Duration::from_millis(1), None, |_| {
                attempts += 1;
                Ok(false)
            })
            .unwrap();
        assert_eq!(attempts, 1);
        assert_eq!(sender.sent, 0);
        assert!(!sender.retry_delay().is_zero());
        for i in 1..100 {
            let done = sender
                .send(options, start + TICK * i, None, |sequence| {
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
            .send(options, end, None, |_| panic!("must stop at the deadline"))
            .unwrap()
            .unwrap();
        assert!(usize::try_from(report.sent).unwrap() * PAYLOAD_BYTES > 8 * 1024 * 1024);
        assert!(report.valid(options));
        receiver.finish(report, options, end);
        assert_eq!(receiver.result(end + SETTLE), Some((report, report.sent)));
    }

    #[test]
    fn burst_followed_by_backpressure_includes_the_zero_rate_tail() {
        let options = PeerSpeedTestOptions::unpaced(2_000);
        let start = Instant::now();
        let mut sender = SendTrain::new(start);
        let mut receiver = ReceiveTrain::new(options, start);
        // Approximately 48 Mbit/s sent in the first 125 ms, of which approximately
        // 3 Mbit are received. Then backpressure blocks the entire remaining window.
        const ACCEPTED: u32 = 732;
        const DELIVERED: u32 = 366;
        let mut attempts = 0;
        for i in 1..=16 {
            sender
                .send(options, start + Duration::from_millis(i * 7), None, |seq| {
                    attempts += 1;
                    if seq >= ACCEPTED {
                        return Ok(false);
                    }
                    if seq < DELIVERED {
                        receiver.receive(seq);
                        receiver.receive(seq); // duplicate packets do not count
                    }
                    Ok(true)
                })
                .unwrap();
        }
        assert!(attempts > ACCEPTED);
        assert_eq!(sender.sent, ACCEPTED);
        assert_eq!(receiver.unique, DELIVERED);
        assert!(sender.blocked);

        use super::super::{PeerSpeedTestPhase, ProgressTap};
        let (tx, mut samples) = tokio::sync::mpsc::channel(4);
        let mut progress = ProgressTap::new(tx);
        let rtt = Duration::from_millis(90);
        progress.sample(PeerSpeedTestPhase::Upload, 0, rtt, start);
        assert_eq!(samples.try_recv().unwrap().bits_per_second, None);
        progress.sample(
            PeerSpeedTestPhase::Upload,
            sender.sent,
            rtt,
            start + Duration::from_millis(125),
        );
        let peak = samples.try_recv().unwrap().bits_per_second.unwrap();
        assert!((47_900_000.0..48_000_000.0).contains(&peak));
        progress.sample(
            PeerSpeedTestPhase::Upload,
            sender.sent,
            rtt,
            start + Duration::from_millis(250),
        );
        assert_eq!(samples.try_recv().unwrap().bits_per_second, Some(0.0));

        let end = start + options.duration();
        let report = sender
            .send(options, end + TICK, None, |_| {
                panic!("must stop at the deadline")
            })
            .unwrap()
            .unwrap();
        assert_eq!(report.duration(), options.duration());
        receiver.finish(report, options, end + TICK);
        let (report, received) = receiver.result(end + TICK + SETTLE).unwrap();
        let result = crate::peer_speed_test::protocol::direction(report, received);
        assert_eq!(
            result.bytes_sent,
            u64::from(ACCEPTED) * PAYLOAD_BYTES as u64
        );
        assert_eq!(
            result.bytes_received,
            u64::from(DELIVERED) * PAYLOAD_BYTES as u64
        );
        assert_eq!(result.duration, Duration::from_secs(2));
        assert_eq!(result.bits_per_second(), 1_499_136.0);
    }

    #[test]
    fn completely_backpressured_train_keeps_zero_payload_report() {
        let options = PeerSpeedTestOptions::unpaced(2_000);
        let start = Instant::now();
        let mut sender = SendTrain::new(start);
        assert_eq!(
            sender.send(options, start, None, |_| Ok(false)).unwrap(),
            None
        );
        let report = sender
            .send(options, start + options.duration(), None, |_| {
                panic!("must stop at the deadline")
            })
            .unwrap()
            .unwrap();
        assert_eq!(report, TrainReport::default());
        assert!(report.valid(options));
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
