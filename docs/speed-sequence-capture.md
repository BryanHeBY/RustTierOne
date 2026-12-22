# Temporary two-ended Moon speed sequence capture

Sequence capture is a **compile-time opt-in**, excluded from normal packages
and SDKs. Native daemon: Cargo's `rusttier-daemon/speed-diagnostics`.
Android: set `RUSTTIER_BUILD_SPEED_DIAGNOSTICS=1` when staging JNI and build
with `-PrusttierCaptureSpeedDiagnostics=true`. Leave both off for normal builds.
Do not change application or package versions to activate tracing.

The diagnostic daemon only records if started with
`RUSTTIER_SPEED_SEQUENCE_FILE` set to a new absolute file in a private
directory. On Linux use a dedicated runtime-only service override and directory
mode 0700. On Windows, use a directory restricted to the service user and
administrators. Use the same accepted build on each side, one bounded test at a
time, and remove the override afterwards. Captures stay local and must not be
published; this is not a throughput benchmark.

For Android, an explicit Moon test in the diagnostic APK starts a new trace in
app-private cache. Once the test completes or fails and its writer finishes,
use **Export sequence log** to save the TSV. The file being exportable does
not mean the capture is complete.

## Interpreting a pair

Each file starts with a UTC Unix microsecond anchor. Each row starts with a
one-based, contiguous writer sequence and monotonic elapsed microseconds,
followed by a shared opaque session label, event kind, phase, wire tag,
two allowlisted counters, and decision. Align by session label plus tag and
counter, not by assuming two wall clocks are identical. An initiator can
open fresh keys for different directions; check each phase's session.
No raw node or network identifiers, socket addresses, authentication fields,
or payloads are exported.

The writer captures up to two million rows, with a 120-second admission window
and a bounded queue. It records writer checkpoints, terminal measurement rows,
and a final count and dropped count. A missing final footer or expected terminal
row, a nonzero dropped count, record-limit exit, or missing/unpaired expected
session means **incomplete trace**; it does not change whether measurement
succeeded. Allow the finishing writer to flush before collecting either file.

`tx admitted` is submission at the existing local speed-protocol link boundary,
not a socket write or peer delivery. `rx matched` is an authenticated decoded
message on the expected path; later state-machine validation can still reject
it. This is an engine sequence, not an OS-level packet capture. TCP socket
writes, kernel retransmissions and drops need separate transport evidence.

A `tx` row with decision `mtu-exceeded` means the sending node found that
the encoded Moon diagnostic packet exceeded the selected physical path MTU
before queue admission. A session ending on this error also records
`mtu-exceeded` in its local `end` row. The peer can receive a generic
cancellation or time out if that message is lost. For downloads, check
the responder's trace for the same session. A `blocked` decision alone
cannot establish an MTU problem. These decisions do not measure the path
MTU of ordinary forwarded traffic.

For matching upload and download data, `rx / tail` marks arrivals after the
local sampling or settlement cutoff. The terminal report excludes them.
With `speed-diagnostics` and `moon-endpoints`, sample
`MoonTcpStreams::queue_stats(socket)` before detaching the stream. Compare
deltas of `blocked` (full to observed dequeue), `retry` (dequeue to next direct
admission), and `write_time` (local framed writes). Only complete timing
samples contribute to the first two. Ordinary traffic also contributes to
writes. Compare with diagnostics disabled to measure instrumentation cost.
