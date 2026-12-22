//! Local queue timings. No payloads, identities or external clocks are retained.
//! Only diagnostic builds take the per-stream mutex, never across an await.

use std::time::{Duration, Instant};

/// A cumulative snapshot for one live Moon TCP socket. A write means the
/// local stream accepted the frame. It is not a receipt from the remote node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MoonTcpQueueStats {
    /// Direct admissions rejected because the actual stream queue was full.
    pub direct_full: u64,
    /// Rejections of ordinary frames at the same queue.
    pub ordinary_full: u64,
    /// Number of direct pressure episodes with both release and resubmission observed.
    pub samples: u64,
    /// Time from first observed full to first observed dequeue, over completed samples.
    pub blocked: Duration,
    /// Time from that dequeue to next direct admission, over completed samples.
    pub retry: Duration,
    /// Complete framed writes, including ordinary traffic.
    pub written: u64,
    /// Datagram bytes written, excluding the two-byte length prefix.
    pub bytes: u64,
    /// Time spent writing complete frames, excluding queue residence.
    pub write_time: Duration,
}

#[derive(Default)]
pub(super) struct Observations {
    pub totals: MoonTcpQueueStats,
    full: Option<Instant>,
    released: Option<Instant>,
}

impl Observations {
    pub fn direct_full(&mut self, now: Instant) {
        self.totals.direct_full += 1;
        // Repeated timer polls must not shorten an existing stall.
        self.full.get_or_insert(now);
    }

    pub fn dequeued(&mut self, now: Instant) {
        if self.full.is_some() {
            self.released.get_or_insert(now);
        }
    }

    pub fn admitted(&mut self, now: Instant) {
        // A sender can race ahead of the writer's observation. Discard
        // incomplete triples instead of fabricating a zero-latency release.
        if let (Some(full), Some(released)) = (self.full.take(), self.released.take()) {
            self.totals.samples += 1;
            self.totals.blocked += released.saturating_duration_since(full);
            self.totals.retry += now.saturating_duration_since(released);
        }
    }

    pub fn written(&mut self, bytes: u16, elapsed: Duration) {
        self.totals.written += 1;
        self.totals.bytes += u64::from(bytes);
        self.totals.write_time += elapsed;
    }
}

#[test]
fn retry_and_writer_waits_are_separate_and_races_do_not_invent_samples() {
    let mut events = Observations::default();
    let t = Instant::now();
    let ms = Duration::from_millis;
    events.direct_full(t);
    events.direct_full(t + ms(1));
    events.dequeued(t + ms(3));
    events.dequeued(t + ms(4));
    events.admitted(t + ms(5));
    events.written(1024, ms(7));
    events.direct_full(t + ms(6));
    events.admitted(t + ms(7));
    events.dequeued(t + ms(8));
    assert_eq!(
        events.totals,
        MoonTcpQueueStats {
            direct_full: 3,
            samples: 1,
            blocked: ms(3),
            retry: ms(2),
            written: 1,
            bytes: 1024,
            write_time: ms(7),
            ..Default::default()
        }
    );
}
