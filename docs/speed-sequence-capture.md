# Temporary two-ended Moon speed sequence capture

Diagnostic build only. No wire, queue, timeout, configuration, or delivery semantics change. Capture is off unless the RustTierOne **daemon** has `RUSTTIER_SPEED_SEQUENCE_FILE` set to a new absolute filename. Set it on both the Omarchy daemon and the HK daemon, not on the desktop UI or CLI. Use different paths for each test and keep the capturing services' configuration identical to the baseline otherwise.

For a short supervised systemd run, add a dedicated **runtime** override to the existing service (do not replace other overrides):

```ini
[Service]
LogsDirectory=rusttier-speed-sequence
LogsDirectoryMode=0700
Environment=RUSTTIER_SPEED_SEQUENCE_FILE=/var/log/rusttier-speed-sequence/side-unique.tsv
```

Use a new unique name per restart. Restart only the diagnostic service and check online status. Run one full 2 s Moon UDP test from the desktop or CLI; do not run competing speed tests. Include one successful comparison on the same endpoint if possible. The capture starts at the first recognized speed-test event, records for 120 seconds or up to two million rows, and flushes periodically. Copy the two captures privately, then remove only the dedicated runtime override and restore the original package/service. Do not attach captures to public issues.

Each row contains monotonic time since start in microseconds, a shared pseudonymous session ID, event kind, engine stage, wire message tag, optional sequence/count fields, and a local decision. The header contains the UTC Unix microsecond anchor. Correlate by session ID plus kind/tag/sequence; do not treat the difference between host wall clocks as wire latency. Tag mapping (common): 5 upload payload, 6 upload done, 7 upload report, 8 start download, 9 download payload, 10 download done, 11 complete, 12 cancel, 19 start upload, 20 ready upload, 25/26 UDP suite open/challenge, 27/28 TCP suite open/challenge, 29/30 credit. Column a is the payload sequence for 5/9, a receive counter for 7/29/30, an admitted frame count for 6/10 (b is elapsed microseconds), or requested duration for open messages. Challenge answers, keys, network IDs, addresses, and payloads are not exported.

A TX admitted means the speed engine handed a message to the local runtime; it is not proof of a kernel send or peer delivery. RX matched means the engine received a decoded message on the expected authenticated path; subsequent stage logic can ignore it. A missing end marker or nonzero dropped count means the capture is incomplete. Per-packet tracing can affect throughput; use the evidence to localize handoff failures, not as a benchmark. On the Android diagnostic APK, an explicit Moon test automatically records its allowlisted metadata into app-private cache. After completion or timeout, tap Export sequence log in the speed dialog to save that run as TSV; export it before starting several later runs.
