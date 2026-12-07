//! Manage bounded receiver deduplication and cooperative sender backpressure.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::RuntimeError;

use super::{PAYLOAD_BYTES, PeerSpeedTestOptions, TICK, TrainReport};

const SETTLE: Duration = Duration::from_millis(150);
const CLOCK_ROUNDING: Duration = Duration::from_micros(1);
pub(super) const SECOND: u128 = 1_000_000_000;
const UNPACED_BATCH: usize = 128;
// Wire payload is 1 KiB per frame (plus fixed transport headers). Grow from
// 32 KiB only while receipts show the path draining; cap synthetic in-flight
// traffic even if a consenting responder immediately acknowledges everything.
pub(super) const TCP_CREDIT_INITIAL: u32 = 32;
pub(super) const TCP_CREDIT_MAX: u32 = 2048;
pub(super) const TCP_CREDIT_BATCH: u32 = 8;
const FIRST_RECEIPT_GRACE: Duration = Duration::from_secs(1);
const MIN_DELAY_MARGIN: Duration = Duration::from_millis(20);
const MAX_DELAY_MARGIN: Duration = Duration::from_millis(55);
const REORDER_WINDOW: u32 = 1 << 16;

struct TcpFlight {
    received: u32,
    pending: VecDeque<Instant>,
    target: u32,
    min_rtt: Option<Duration>,
    round: Instant,
    round_received: u32,
    last_progress: Instant,
    probing: bool,
}

impl TcpFlight {
    fn new(now: Instant) -> Self {
        Self {
            received: 0,
            pending: VecDeque::new(),
            target: TCP_CREDIT_INITIAL,
            min_rtt: None,
            round: now,
            round_received: 0,
            last_progress: now,
            probing: true,
        }
    }

    fn limit(&mut self, now: Instant) -> u32 {
        self.recover_stall(now);
        self.received.saturating_add(self.target)
    }

    fn record(&mut self, now: Instant) {
        if self.pending.is_empty() {
            self.last_progress = now;
        }
        debug_assert!(self.pending.len() < TCP_CREDIT_MAX as usize);
        self.pending.push_back(now);
    }

    fn recover_stall(&mut self, now: Instant) {
        // After a whole receipt round and extra allowance without any
        // progress, stop replenishing the former window. Previously admitted
        // frames cannot be recalled from the TCP byte stream.
        let grace = self.min_rtt.map_or(FIRST_RECEIPT_GRACE, |rtt| {
            rtt.saturating_mul(2).max(Duration::from_millis(100))
        });
        if !self.pending.is_empty() && now.saturating_duration_since(self.last_progress) > grace {
            self.target = TCP_CREDIT_INITIAL;
            self.round = now;
            self.round_received = self.received;
            self.probing = false;
        }
    }

    fn acknowledge(&mut self, frames: u32, now: Instant) {
        let newly_received = frames.saturating_sub(self.received) as usize;
        let Some(index) = newly_received.checked_sub(1) else {
            return;
        };
        let Some(last) = self.pending.get(index).copied() else {
            return; // Wrong phase, out of range, or not yet sent.
        };
        self.recover_stall(now);
        // Use the newest acknowledged frame to avoid counting sender-side
        // batching as delay. Time spent queued after admission remains visible.
        let sample = now.saturating_duration_since(last).max(TICK);
        let base = self.min_rtt.map_or(sample, |rtt| rtt.min(sample));
        let first = self.min_rtt.is_none();
        self.min_rtt = Some(base);
        self.last_progress = now;
        self.pending.drain(..newly_received);
        self.received = frames;
        if first {
            // One delayed or compressed receipt cannot enlarge the first flight.
            self.round = now;
            self.round_received = frames;
            return;
        }
        let margin = (base / 4).clamp(MIN_DELAY_MARGIN, MAX_DELAY_MARGIN);
        if now.saturating_duration_since(self.round) < base {
            return;
        }
        let delivered = self.received - self.round_received;
        self.round = now;
        self.round_received = frames;
        if sample > base.saturating_add(margin) {
            self.target = (self.target / 2).max(TCP_CREDIT_INITIAL);
            self.probing = false;
        } else if delivered >= self.target / 2 {
            // Only demand for and delivery of a significant fraction of our
            // current flight can grow it. Back off startup growth at the first
            // delay signal so recovery cannot repeatedly double into a queue.
            let increase = if self.probing && self.target < 512 {
                self.target
            } else {
                (self.target / 4).max(TCP_CREDIT_BATCH)
            };
            self.target = (self.target + increase).min(TCP_CREDIT_MAX);
        }
    }
}

pub(super) struct SendTrain {
    started: Instant,
    credited: Instant,
    credit: u128,
    pub(super) sent: u32,
    elapsed_us: u32,
    tcp_flight: Option<TcpFlight>,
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
            tcp_flight: None,
            blocked: false,
        }
    }

    pub(super) fn outstanding(&self) -> usize {
        self.tcp_flight
            .as_ref()
            .map_or(0, |flight| flight.pending.len())
    }

    pub(super) fn acknowledge(&mut self, frames: u32, now: Instant) {
        if let Some(flight) = &mut self.tcp_flight {
            flight.acknowledge(frames, now);
        }
    }

    pub(super) fn send_with_credit(
        &mut self,
        options: PeerSpeedTestOptions,
        now: Instant,
        credit: bool,
        mut send: impl FnMut(u32) -> Result<bool, RuntimeError>,
    ) -> Result<Option<TrainReport>, RuntimeError> {
        if !credit {
            return self.send(options, now, send);
        }
        let mut flight = self
            .tcp_flight
            .take()
            .unwrap_or_else(|| TcpFlight::new(now));
        let limit = flight.limit(now);
        let outcome = self.send(options, now, |sequence| {
            if sequence >= limit || !send(sequence)? {
                return Ok(false);
            }
            flight.record(now);
            Ok(true)
        });
        self.tcp_flight = Some(flight);
        outcome
    }

    pub(super) fn send(
        &mut self,
        options: PeerSpeedTestOptions,
        now: Instant,
        mut send: impl FnMut(u32) -> Result<bool, RuntimeError>,
    ) -> Result<Option<TrainReport>, RuntimeError> {
        let deadline = self.started + options.duration();
        if options.is_unpaced() {
            if now >= deadline {
                // Include the whole time-limited window, even if backpressure stopped
                // accepting packets early. A zero-payload train keeps the zero report.
                if self.sent != 0 {
                    self.elapsed_us = options.duration_ms * 1_000;
                }
                return Ok(Some(self.report()));
            }
            if self.sent == u32::MAX {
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

    pub(super) fn window_report(
        &self,
        options: PeerSpeedTestOptions,
        now: Instant,
    ) -> Option<TrainReport> {
        (options.is_unpaced() && self.sent > 0 && now >= self.started + options.duration()).then(
            || TrainReport {
                sent: self.sent,
                elapsed_us: options.duration_ms * 1_000,
            },
        )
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
        if self.local_window_end.is_some_and(|end| now >= end)
            || (self.local_window_end.is_none() && now + duration > overall_deadline)
        {
            return;
        }
        self.receive(sequence);
        if self.unique != 0 {
            self.local_window_end.get_or_insert(now + duration);
        }
    }

    pub(super) fn window_end(&self) -> Option<Instant> {
        self.local_window_end
    }

    pub(super) fn local_result(&self, now: Instant) -> Option<u32> {
        self.local_window_end
            .filter(|end| now >= *end)
            .map(|_| self.unique)
    }

    pub(super) fn tcp_watermark(&self) -> u32 {
        self.highest.map_or(0, |sequence| sequence + 1)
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
            self.highest = Some(self.highest.map_or(sequence, |value| value.max(sequence)));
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
        self.finished.map(|(_, deadline)| deadline)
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

    fn fill_flight(flight: &mut TcpFlight, now: Instant) -> u32 {
        let limit = flight.limit(now);
        let new = limit.saturating_sub(flight.received + flight.pending.len() as u32);
        for _ in 0..new {
            flight.record(now);
        }
        assert!(flight.pending.len() <= TCP_CREDIT_MAX as usize);
        new
    }

    #[test]
    fn tcp_flight_ramps_with_real_high_rtt_delivery_but_has_a_hard_bound() {
        let mut now = Instant::now();
        let mut flight = TcpFlight::new(now);
        assert_eq!(fill_flight(&mut flight, now), TCP_CREDIT_INITIAL);
        let rtt = Duration::from_millis(150);
        // Actual receiver receipts round-trip at 150ms. Even ideal excess
        // delivery and arbitrary ACKs cannot enlarge the hard backlog bound.
        for _ in 0..20 {
            now += rtt;
            let received = flight.received + flight.pending.len() as u32;
            flight.acknowledge(received + 1, now);
            assert_ne!(flight.received, received + 1);
            flight.acknowledge(received, now);
            let budget = flight.target;
            flight.acknowledge(received, now);
            assert_eq!(flight.target, budget);
            fill_flight(&mut flight, now);
        }
        assert_eq!(flight.min_rtt, Some(rtt));
        assert_eq!(flight.target, TCP_CREDIT_MAX);
        assert_eq!(flight.pending.len() as u32, TCP_CREDIT_MAX);
    }

    #[test]
    fn tcp_flight_backs_off_for_delayed_receipts_and_freezes_when_reads_stop() {
        let mut now = Instant::now();
        let mut flight = TcpFlight::new(now);
        let fast = Duration::from_millis(90);
        for _ in 0..8 {
            fill_flight(&mut flight, now);
            now += fast;
            flight.acknowledge(flight.received + flight.pending.len() as u32, now);
        }
        let live = flight.target;
        assert!(live >= 512);
        fill_flight(&mut flight, now);
        now += fast + Duration::from_millis(40);
        let end = flight.received + flight.pending.len() as u32;
        flight.acknowledge(end, now);
        assert_eq!(flight.target, live / 2);
        let outstanding = fill_flight(&mut flight, now);
        // Retreat to the initial limit if there are no receipts. Dead TCP must
        // not admit replacement frames, including after partial late delivery.
        now += fast * 3;
        assert_eq!(fill_flight(&mut flight, now), 0);
        assert_eq!(flight.target, TCP_CREDIT_INITIAL);
        flight.acknowledge(end + TCP_CREDIT_BATCH, now);
        assert_eq!(fill_flight(&mut flight, now), 0);
        flight.acknowledge(end + outstanding, now);
        assert_eq!(fill_flight(&mut flight, now), TCP_CREDIT_INITIAL);
    }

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
                .send(options, start + Duration::from_millis(i * 7), |seq| {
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
            .send(options, end + TICK, |_| panic!("must stop at the deadline"))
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
        assert_eq!(sender.send(options, start, |_| Ok(false)).unwrap(), None);
        let report = sender
            .send(options, start + options.duration(), |_| {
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
