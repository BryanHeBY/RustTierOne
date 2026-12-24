//! Temporary, opt-in sequence trace. No application payloads or auth secrets.
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
#[cfg(not(target_os = "android"))]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LIMIT: u64 = 2_000_000;
const WINDOW: Duration = Duration::from_secs(120);
#[cfg(not(target_os = "android"))]
static CAPTURE: OnceLock<Option<Capture>> = OnceLock::new();
#[cfg(target_os = "android")]
static ANDROID_CAPTURE: std::sync::Mutex<Option<Capture>> = std::sync::Mutex::new(None);

#[derive(Clone, Copy)]
struct Event {
    us: u64,
    id: u64,
    tag: u8,
    a: u32,
    b: u32,
    kind: &'static str,
    stage: &'static str,
    result: &'static str,
}
struct Capture {
    tx: SyncSender<Event>,
    started: Instant,
    dropped: std::sync::Arc<AtomicU64>,
}

#[cfg(target_os = "android")]
/// Owns one temporary, private Android trace file.
pub struct AndroidSequenceCapture(Option<std::thread::JoinHandle<bool>>);

#[cfg(target_os = "android")]
impl Drop for AndroidSequenceCapture {
    fn drop(&mut self) {
        if self.0.is_some() {
            let _ = ANDROID_CAPTURE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        }
    }
}

#[cfg(target_os = "android")]
impl AndroidSequenceCapture {
    /// Close input and wait for the buffered trace to finish writing.
    pub fn finish(mut self) -> bool {
        let _ = ANDROID_CAPTURE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.0
            .take()
            .is_some_and(|thread| thread.join().unwrap_or(false))
    }
}

#[cfg(target_os = "android")]
/// Begin one capture in an app-private cache file that does not already exist.
pub fn arm_android_sequence(path: PathBuf) -> Option<AndroidSequenceCapture> {
    let mut slot = ANDROID_CAPTURE.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_some() {
        return None;
    }
    let (capture, writer) = spawn_writer(path)?;
    *slot = Some(capture);
    Some(AndroidSequenceCapture(Some(writer)))
}

#[cfg(not(target_os = "android"))]
fn start() -> Option<Capture> {
    let path = PathBuf::from(std::env::var_os("RUSTTIER_SPEED_SEQUENCE_FILE")?);
    start_at(path)
}

#[cfg(any(not(target_os = "android"), test))]
fn start_at(path: PathBuf) -> Option<Capture> {
    spawn_writer(path).map(|(capture, _)| capture)
}

fn spawn_writer(path: PathBuf) -> Option<(Capture, std::thread::JoinHandle<bool>)> {
    if !path.is_absolute() {
        eprintln!("rusttier-speed-sequence: expected an absolute capture path");
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(error) => {
            eprintln!("rusttier-speed-sequence: could not open capture: {error}");
            return None;
        }
    };
    let (tx, rx) = mpsc::sync_channel::<Event>(131_072);
    let started = Instant::now();
    let unix_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros();
    let dropped = std::sync::Arc::new(AtomicU64::new(0));
    let writer_dropped = dropped.clone();
    let writer = std::thread::Builder::new()
        .name("rto-speed-sequence".into())
        .spawn(move || {
            let write = || -> std::io::Result<()> {
                let mut out = BufWriter::with_capacity(256 * 1024, file);
                writeln!(out, "# rto-speed-sequence-v2 unix_us={unix_us}")?;
                writeln!(out, "# seq\tmono_us\ttest\tkind\tstage\ttag\ta\tb\tresult")?;
                let mut count = 0;
                let mut last_flush = Instant::now();
                let end = loop {
                    if count == LIMIT {
                        break "record_limit";
                    }
                    match rx.recv_timeout(Duration::from_millis(250)) {
                        Ok(Event {
                            us,
                            id,
                            tag,
                            a,
                            b,
                            kind,
                            stage,
                            result,
                        }) => {
                            writeln!(
                                out,
                                "{}\t{us}\t{id:016x}\t{kind}\t{stage}\t{tag}\t{a}\t{b}\t{result}",
                                count + 1
                            )?;
                            count += 1;
                            if kind == "end" {
                                writeln!(
                                    out,
                                    "# terminal count={count} dropped={}",
                                    writer_dropped.load(Relaxed)
                                )?;
                                out.flush()?;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) if started.elapsed() <= WINDOW => {}
                        Err(RecvTimeoutError::Timeout) => break "window_end",
                        Err(RecvTimeoutError::Disconnected) => break "disconnected",
                    }
                    if last_flush.elapsed() >= Duration::from_millis(250) {
                        writeln!(
                            out,
                            "# checkpoint count={count} dropped={}",
                            writer_dropped.load(Relaxed)
                        )?;
                        out.flush()?;
                        last_flush = Instant::now();
                    }
                };
                writeln!(
                    out,
                    "# end reason={end} count={count} dropped={}",
                    writer_dropped.load(Relaxed)
                )?;
                out.flush()
            };
            match write() {
                Ok(()) => true,
                Err(error) => {
                    eprintln!("rusttier-speed-sequence: writer stopped: {error}");
                    false
                }
            }
        })
        .ok()?;
    Some((
        Capture {
            tx,
            started,
            dropped,
        },
        writer,
    ))
}

// Shared across the two endpoints; log neither the network identifier nor any
// challenge, nonce payload, peer address, or application data.
fn correlation(session: u64) -> u64 {
    session.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(23)
}

fn fields(bytes: &[u8]) -> (u8, u32, u32) {
    let tag = bytes.get(1).copied().unwrap_or(0);
    let word = |offset| {
        bytes
            .get(offset..offset + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
            .unwrap_or(0)
    };
    match tag {
        1 | 5 | 7 | 9 | 17 | 23 => (tag, word(18), 0),
        6 | 10 => (tag, word(18), word(22)),
        _ => (tag, 0, 0),
    }
}

pub(super) fn event(
    session: u64,
    kind: &'static str,
    stage: &'static str,
    bytes: &[u8],
    result: &'static str,
) {
    #[cfg(target_os = "android")]
    {
        let slot = ANDROID_CAPTURE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(capture) = slot.as_ref() {
            capture_event(capture, session, kind, stage, bytes, result);
        }
    }
    #[cfg(not(target_os = "android"))]
    if let Some(capture) = CAPTURE.get_or_init(start) {
        capture_event(capture, session, kind, stage, bytes, result);
    }
}

// Only classify the native size check. Other InvalidData failures can
// originate in unrelated transports. Never export arbitrary error text.
pub(super) fn runtime_failure(error: &crate::RuntimeError) -> &'static str {
    match error {
        #[cfg(feature = "moon-endpoints")]
        crate::RuntimeError::Io(cause)
            if cause
                .get_ref()
                .is_some_and(|source| source.is::<crate::node::MoonPathMtuExceeded>()) =>
        {
            "mtu-exceeded"
        }
        _ => "error",
    }
}

// This receives only locally encoded speed-protocol packets at the existing
// link admission boundary. No tail bytes leave the fixed fields allowlist.
pub(super) fn submitted(bytes: &[u8], result: &'static str) {
    if let Some(session) = bytes.get(2..10).and_then(|bytes| bytes.try_into().ok()) {
        event(
            u64::from_be_bytes(session),
            "tx",
            "admission",
            bytes,
            result,
        );
    }
}

fn capture_event(
    capture: &Capture,
    session: u64,
    kind: &'static str,
    stage: &'static str,
    bytes: &[u8],
    result: &'static str,
) {
    let elapsed = capture.started.elapsed();
    if elapsed > WINDOW {
        return;
    }
    let (tag, a, b) = fields(bytes);
    let event = Event {
        us: elapsed.as_micros() as u64,
        id: correlation(session),
        tag,
        a,
        b,
        kind,
        stage,
        result,
    };
    if capture.tx.try_send(event).is_err() {
        capture.dropped.fetch_add(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "moon-endpoints")]
    #[test]
    fn only_the_moon_mtu_marker_is_reported_as_an_oversized_packet() {
        use std::io::{Error, ErrorKind};
        let mtu = Error::new(ErrorKind::InvalidData, crate::node::MoonPathMtuExceeded);
        let other = Error::new(ErrorKind::InvalidData, "unrelated transport error");
        assert_eq!(super::runtime_failure(&mtu.into()), "mtu-exceeded");
        assert_eq!(super::runtime_failure(&other.into()), "error");
        assert_eq!(
            super::runtime_failure(&crate::RuntimeError::Closed),
            "error"
        );
    }

    #[test]
    fn writer_exports_both_sides_in_order_with_timestamp_and_terminal_marker() {
        use super::*;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("trace.tsv");
        let capture = start_at(path.clone()).unwrap();
        let id = correlation(42);
        for (us, kind, stage, tag, a, result) in [
            (10, "tx", "await-upload-ready", 19, 0, "admitted"),
            (25, "rx", "wait-complete", 19, 0, "matched"),
            (50, "tx", "receive-upload", 20, 0, "admitted"),
            (59, "rx", "await-upload-ready", 20, 0, "matched"),
            (60, "tx", "send-upload", 5, 27, "admitted"),
            (74, "rx", "receive-upload", 5, 27, "matched"),
            (90, "end", "send-upload", 0, 0, "complete"),
        ] {
            capture
                .tx
                .send(Event {
                    us,
                    id,
                    kind,
                    stage,
                    tag,
                    a,
                    b: 0,
                    result,
                })
                .unwrap();
        }
        drop(capture);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let rows = std::fs::read_to_string(&path).unwrap();
            if rows.contains("# end reason=disconnected") {
                assert!(rows.starts_with("# rto-speed-sequence-v2 unix_us="));
                assert!(rows.contains(&format!(
                    "5\t60\t{id:016x}\ttx\tsend-upload\t5\t27\t0\tadmitted"
                )));
                assert!(rows.contains(&format!(
                    "6\t74\t{id:016x}\trx\treceive-upload\t5\t27\t0\tmatched"
                )));
                assert!(rows.contains("count=7 dropped=0"));
                break;
            }
            assert!(Instant::now() < deadline, "writer did not flush");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            start_at(path).is_none(),
            "existing trace must not be overwritten"
        );
    }

    #[test]
    fn writer_reports_loss_without_hiding_a_finished_measurement() {
        use super::*;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("truncated.tsv");
        let (capture, writer) = spawn_writer(path.clone()).unwrap();
        capture.dropped.fetch_add(2, Relaxed);
        capture
            .tx
            .send(Event {
                us: 10,
                id: correlation(42),
                kind: "end",
                stage: "receive-upload",
                tag: 0,
                a: 0,
                b: 0,
                result: "complete",
            })
            .unwrap();
        drop(capture);
        // "Ready to export" means the write completed, not a claim of lossless capture.
        assert!(writer.join().unwrap());
        let rows = std::fs::read_to_string(path).unwrap();
        assert!(rows.contains("# terminal count=1 dropped=2"));
        assert!(rows.contains("# end reason=disconnected count=1 dropped=2"));
        assert!(
            rows.lines()
                .any(|line| line.starts_with("1\t10\t") && line.ends_with("\tcomplete"))
        );
    }

    #[test]
    fn sequence_and_report_fields_are_exported_but_auth_fields_are_not() {
        let mut bytes = vec![0; 26];
        bytes[18..22].copy_from_slice(&27_u32.to_be_bytes());
        bytes[22..26].copy_from_slice(&400_u32.to_be_bytes());
        for tag in [1, 5, 7, 9, 17, 23] {
            bytes[1] = tag;
            assert_eq!(super::fields(&bytes), (tag, 27, 0));
        }
        for tag in [6, 10] {
            bytes[1] = tag;
            assert_eq!(super::fields(&bytes), (tag, 27, 400));
        }
        for tag in [2, 3, 15, 18, 24, 25, 27, 29, 30] {
            bytes[1] = tag;
            assert_eq!(super::fields(&bytes), (tag, 0, 0));
        }
    }
}
