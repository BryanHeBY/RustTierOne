//! Bounded, opt-in transport breadcrumbs. Never pass protocol keys, addresses, or payloads.
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const CAPACITY: usize = 256;
static ENABLED: AtomicBool = AtomicBool::new(false);
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "peer-speed-test")]
static IDS: AtomicU64 = AtomicU64::new(1);
static STDERR: OnceLock<bool> = OnceLock::new();
static LINES: Mutex<VecDeque<(u64, String)>> = Mutex::new(VecDeque::new());

/// Enable the process-local diagnostic buffer and return a cursor for this run.
pub fn enable_capture() -> u64 {
    let cursor = SEQUENCE.load(Relaxed);
    ENABLED.store(true, Relaxed);
    cursor
}

/// Return the retained, sanitized events after the supplied cursor.
pub fn lines_since(cursor: u64) -> Vec<String> {
    let lines = LINES.lock().unwrap_or_else(|error| error.into_inner());
    let mut result = Vec::with_capacity(lines.len() + 1);
    if let Some((first, _)) = lines.front()
        && *first > cursor.saturating_add(1)
    {
        result.push(format!(
            "event=trace-truncated dropped={}",
            first - cursor - 1
        ));
    }
    result.extend(
        lines
            .iter()
            .filter(|(seq, _)| *seq > cursor)
            .map(|(_, line)| line.clone()),
    );
    result
}

#[cfg(feature = "peer-speed-test")]
pub(crate) fn next_id() -> u64 {
    IDS.fetch_add(1, Relaxed)
}

#[cfg(feature = "moon-endpoints")]
pub(crate) fn egress_enabled() -> bool {
    stderr_enabled() || ENABLED.load(Relaxed)
}

fn stderr_enabled() -> bool {
    *STDERR.get_or_init(|| {
        std::env::var_os("RUSTTIER_SPEED_DIAGNOSTICS").is_some_and(|value| value == "1")
    })
}

#[cfg_attr(
    not(any(feature = "moon-endpoints", feature = "peer-speed-test")),
    allow(dead_code)
)]
pub(crate) fn record(args: fmt::Arguments<'_>) {
    let stderr = stderr_enabled();
    let capture = ENABLED.load(Relaxed);
    if !stderr && !capture {
        return;
    }
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    if stderr {
        eprintln!("rusttier-speed: time_ms={time} {args}");
    }
    if capture {
        let mut lines = LINES.lock().unwrap_or_else(|error| error.into_inner());
        let seq = SEQUENCE.fetch_add(1, Relaxed) + 1;
        if lines.len() == CAPACITY {
            lines.pop_front();
        }
        lines.push_back((seq, format!("time_ms={time} {args}")));
    }
}

#[cfg(all(test, any(feature = "moon-endpoints", feature = "peer-speed-test")))]
mod tests {
    #[test]
    fn bounded_trace_keeps_recent_events() {
        let cursor = super::enable_capture();
        for i in 0..super::CAPACITY + 1 {
            super::record(format_args!("event=retention-test n={i}"));
        }
        let lines = super::lines_since(cursor);
        assert!(lines[0].contains("trace-truncated"));
        assert!(lines.len() <= super::CAPACITY + 1);
        assert!(
            !lines
                .iter()
                .any(|line| line.ends_with("retention-test n=0"))
        );
    }
}
