# RustTierOne hybrid distribution: design and acceptance gates

Source baseline: `7b2b163a6a8245ad8dfcc7895f832675c1cb3de1` (remote main and local tracked HEAD).
Status: **fixture candidate, not a production deployable hybrid**. Network-critical; no live RT
migration, stop, key read, or state modification is part of this candidate.

## Ownership and distribution

Same source, two distributions:

| Component | Standalone KSU ZIP | Hybrid KSU thin ZIP + signed DU TAR |
|---|---|---|
| Native module | `rusttier-one`, skip_mount, existing sepolicy | Same ID, distinct versionCode, duManaged=1, skip_mount, same policy |
| Boot substrate | legacy state migration, state/config permissions, package UID and labelled socket parent | Strict validated existing substrate (no state migration), actual TUN open/close and current-boot attestation |
| Foreground process | legacy KSU service.sh supervisor | exact signed DU payload, `rusttier-one -U -D /data/local/rusttier-one`, never `-d` |
| Root CLI | existing multicall `rusttier-cli` wrapper | wrapper resolves authenticated active DU executable only outside transactions; process launch uses revision-local binary directly |
| State | `/data/local/rusttier-one` | exactly same directory, no copy/reset/key rotation on migration |
| App socket | `/dev/rusttier-one/rusttier.sock` (custom ksu.conf allowed) | same contract, peer UID compatibility, native SELinux/DAC publication, distinct root-only readiness provider |
| TAP/route table/forwarding | RT node session | RT node session; not KSU and not a detached workload |

There is no `.ko`, system overlay or new mount in the existing KSU ZIP. Keeping
its SELinux and boot-only substrate in KSU makes the DU package independently
replaceable. TAP FD and network routing belong to the running RT daemon, so
**a manager restart is a network restart**. No claim of uninterrupted tunnel,
TCP session or peer link is permissible. Use separately verified out-of-band
administrative connectivity, never the RT path being replaced.

The current KSU `service.sh` owns a background child, restarts it with backoff;
`action.sh` and `uninstall.sh` call stale-PID-oriented stop helpers and unlink
socket paths. The hybrid must not execute these branches. Hybrid action delegates the existing explicit user-triggered manager restart
to DU (warns of network interruption and refreshes app UID during new launch); it
must not independently launch, kill or remove sockets. Hybrid uninstall does
not kill active DU service or delete state. Native active/staged/removed status
is not proof of actual current-boot substrate.

## Required native process corrections

1. Existing `DirectoryStateStore` locks the state directory across internal
   sessions. The new DU-only foreground mode adds a root-private persistent generation marker with
   exclusive create, durable boot/PID record, clean-stop-only exact-inode unlink.
   Dirty startup/cleanup/timeout/forced kill retain marker and prevent restart.
   Never clear it simply because PID vanished; prove routes/rules/forwarding and
   prior owned process disposal independently. Do not rotate identity due to an
   upgrade/startup collision; fail closed and report separately in DU mode.
2. `session.rs` binds management UDS BEFORE initial NodeRuntime/configuration.
   A simple UDS connect can therefore falsely declare Ready. The gated mode adds
   distinct `/dev/rusttier-one/du-ready/ready.sock` (root:root 0600, parent 0700),
   publish only after runtime, initial configuration, actual management endpoint
   and discovery publication succeed. Withdraw immediately when stop begins;
   peer credentials/PID group validated by DU. Readiness means management node
   usable, not all overlay peers reachable. Report online/peer transfer separately.
3. `management/local.rs` restricts DAC but legacy service.sh `chcon` occurs
   after listen and ignores failure. For DU lane, native code checks trusted
   parent, reject any preexisting socket without unlink, publish root-only first,
   label and verify exact socket inode and SELinux readback, then grant group
   mode 0660. No weakened policy or broad domain permissions. Strict device
   verification under Enforcing and actual APK UID peer authentication required.
4. Existing session drains accepted writes, then uses internal 5-second
   asynchronous shutdown timeout. TAP workers shut down, routes disappear with
   TAPs, listeners and subnet forwarding cleaned, policy rules removed, node
   state flushed, discovery cleaned. Prior code logs but swallows failures of
   `routes::PolicyRules::remove` and `subnet_forward::remove`, causing false
   success. This candidate introduces checked cleanup: attempt all owned
   deletions, retry boundedly, report failure after residual rule/firewall
   state while completing unrelated teardown. Both endpoint pathnames must also
   be absent after shutdown; foreign replacements are never unlinked. The DU wrapper uses
   `require_graceful_stop=true` and a bounded stop grace (e.g. 60s), never
   compensate by starting a second RT if result is uncertain. Further audit
   TAP/route cleanup, shutdown task join outcomes and initial-error rollback.

## Native attestation and package contract

Before constructing marker, verify real active native module, exact module.prop
SHA, root-private current boot readiness marker, SELinux Enforcing, device
TUN character node and safe open/close (no TAP allocation), valid existing
private state/config, no old native manager or dirty generation, precise app-UID
socket parent and label. Preserve existing custom SOCKET_DIR/PATH/ROUTE_TABLE/
ROUTE_RULE_PRIORITY rather than silently resetting; reject unvalidated custom
paths, symlinks or unsafe ownership. DU verification must bind attested current
boot, native version and module.prop/time, not just `duManaged=1` metadata.

The signed DU manifest (v1, package `rusttier-one-du`, service `daemon`) includes `requires_ksu: [{id:"rusttier-one",min_version_code:<allocated>}]`,
`inherit_android_runtime:true`, `autostart:true` plus explicit package.enable
AFTER acceptance, restart on_failure, verified readiness socket and strict stop.
Do not reuse module versionCode without an explicit allocation above current
released native version. No private signing material in test fixtures or zip.
The wrapper must execute only revision-local verified payload; offline active
resolver is intentionally refused during pending install/upgrade (LXC precedent).
Standalone and DU payload share exact cross-built ARM64 Bionic ELF. Do not stage
native thin until host build + actual isolated validation pass.

## Fixture build and exact tests

Build the actual normal Bionic daemon using the existing native cross-build
(flags in `packaging/android-local-release.sh`, no APK keystore needed), then:

    bash packaging/android-kernelsu/build.sh 0.1.0 <BIONIC_ELF> <standalone-dir> arm64-v8a
    python3 packaging/android-kernelsu/du/build_split.py \
      --standalone <standalone-dir>/rusttier-one-v0.1.0-android-arm64-kernelsu.zip \
      --out <fresh-output-dir> --abi arm64-v8a --version-code 101 \
      --key-id fixture-rt --fixture-key

Fixture native versionCode101 is allocated above current native100 for this
candidate; verify installed actual version before any real migration. Formal
DU output is deterministic gzip `.du.tar.gz`, never raw TAR/zstd release. The
builder requires exact known standalone ZIP entries and source bytes, verifies
ELF ABI/16 KiB alignment, preserves original SELinux policy, removes only native
daemon and explicitly replaces lifecycle glue. The same Bionic binary is in
standalone and signed DU payload. A fixture key is generated, used locally,
discarded, and only raw public key remains; `--signing-key` requires explicit
operator-supplied authorized Ed25519 private file and never enrolls trust.
No real key is used by CI. CI verifies split of actual built Android binaries
for both ABIs, does not upload fixture package as release artifact.

`test_transition.py` requires optimized actual Linux RT and code6 DU host
binaries, the two fixture artifacts, a fresh private network+PID namespace,
private `/proc` and actual outer namespace ID. It checks real native RT
foreground startup, actual business Unix HTTP, synthetic identity integrity,
real IPv4/IPv6 policy rule install/removal, native shell boot attestation with
host platform label/property adapter, stale socket denial, in-pending DU
upgrade, manager-only network restart, clean stop and abrupt generation loss.
Example isolated invocation (with root-approved isolated test host):

    outer=$(readlink /proc/self/ns/net)
    outer_pid=$(readlink /proc/self/ns/pid)
    sudo env RT_OUTER_NETNS="$outer" RT_OUTER_PIDNS="$outer_pid" unshare --net --pid --fork --mount \
      --propagation private --mount-proc sh -c 'ip link set lo up && exec "$@"' \
      rt-du-test python3 packaging/android-kernelsu/du/test_transition.py \
      --fixture-tar <fixture.du.tar.gz> --fixture-native-zip <thin.zip> \
      --host-rt <optimized Linux RT> --du-bin-dir <Linux DU binaries>

No actual Android SELinux/KSU provider behavior or real phone connectivity is
proven by this local fixture. Not for live installation until device acceptance.

## Acceptance and rollback

- Host source regression injected cleanup EPERM/failed firewall backend must
  exhaust only its own retries and return failure; independent cleanup proceeds.
- Build actual ARM64 Bionic and x86_64 test artifact, 16 KiB ELF load alignments;
  inspect signatures using fixture keys + actual code6 DU parser.
- Host private network namespace with no physical interfaces or production RT:
  synthetic fresh identities, independent node peer, TAP traffic and IPv4/IPv6
  route/table/rule ownership, subnet forward and port forward, intentional
  cleanup failure → DU quarantine and no duplicate daemon. Verify no global
  network changes; skip if isolated net namespace/CAP_NET_ADMIN unavailable.
- API36+ isolated Android Enforcing root/KSU environment: native marker readiness,
  exact UDS label/DAC/UID, business status/auth versus readiness, restart with
  correct app UID and state, no application visibility regressions.
- Real phone migration only under explicit user authorization and working
  independently tested alternate path. Back up exact existing native ZIP and
  state securely without emitting keys; record only integrity digests and status.
  Confirm no active management mutation, native PID owner and original identity,
  route/rule/UDS/network state. Stage same native ID thin, verified reboot and
  substrate attestation, install DU package, start, verify actual node identity,
  addresses, peers, traffic and other modules (MZ/DAK/LXC), then enable boot.
  State and node credentials remain in original private path. Do not uninstall
  native old module first. Never hot-restart remotely using only RT ingress.
- Rollback: stop DU with strict clean result (do not delete persistent state),
  disable DU boot intent, stage exact old standalone ZIP, reboot using alternate
  path, confirm native service and overlay session. If cleanup or startup is
  uncertain, preserve recovery marker and avoid reboot/route clearing until
  operator has reconciled exact ownership. Never blind `ip rule flush`, global
  firewall deletion, or identity regeneration as rollback.
