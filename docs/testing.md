# Building and testing

Run these commands from the repository root on Linux. Building requires a Rust toolchain, a C++17 compiler, GNU make, and libclang for bindgen. Cargo builds the vendored core from this checkout.

## Development CI

The [CI workflow](../.github/workflows/ci.yml) runs on pull requests, pushes to `main` or `dev`, `v*` tag pushes, and manual dispatch. Linux x64 and ARM64 run natively, check the Rust workspace and docs, create TAPs in a private network namespace, and run the pinned upstream self-test against the vendored core. Android builds with NDK r28c and executes SDK tests with a pinned AOSP Bionic runtime on x86_64 and on ARM64 through QEMU. Windows exercises Wintun and TAP-Windows6 with a peer built from the pristine ZeroTier One 1.16.2 source archive. It also tests the real service and CLI, managed default routes and DNS, and MSI installation, upgrade, and removal.

[Apple CI](../.github/workflows/apple.yml) runs separately on pull requests, branch pushes to `main` or `dev`, and manual dispatch. macOS checks utun with the same upstream peer and exercises the SDK, daemon, desktop, and split DNS. iOS links the ARM64 device SDK and runs the SDK tests in the ARM64 Simulator. Apple CI is optional for the main workflow and tagged releases. Enable `verify_macos_packaging` on manual dispatch to exercise local installer upgrades and C SDK linking.

Linux CI distributes 13 feature configurations across three jobs. It builds the client binaries and private controller once for the interoperability jobs. Three workers in each of three shards run the full 91-case matrix from `tests/client-suite.py`. The separate protocol job covers the Vault fixture, a checksum-pinned OpenBao server, Moon, certified addresses, and bandwidth measurements. Each shard uploads `summary.tsv` with exit status and duration per case, plus the full log of every failed case. The kernel jobs also run the isolated resolver, namespace and socket tests. A signed Moon fixture on x64 verifies that disconnecting during a measurement does not produce a confirmed result.

The Android app, Hosted JNI and Bionic jobs run independently for each ABI. The SDK packaging job needs only the two Hosted libraries. Before publishing either ZIP it tests the archived AAR classes and builds both minified sample apps against that ZIP. Use `bash tests/android-sdk.sh SDK_ZIP` to reproduce the consumer checks, adding `--emulator` for x86_64 JNI.

Run `apps/android/gradlew -p apps/android :port-control-test:test` for controller switch, cancellation, ownership and timeout regressions. This JVM module uses the production controller and stores with simulated session and retirement callbacks. The x86_64 app job runs `tests/android-app.sh` on a fresh API 36 emulator with KVM. It replaces each debug APK in place, runs the standard and KSU instrumentation suites and tests the SDK relay with two VPN addresses. The relay switches A → B → A with real TCP and UDP sockets. It checks a TUN packet round trip, listener release and immediate TCP reuse after the target closes first. The native authorization receipts are synthetic. A signed downstream app upgrade and end-to-end traffic between authorized devices require separate host acceptance.

All jobs treat Clippy warnings as errors for their platform's Rust targets. Windows uses MSVC `/WX` at level 3 for the vendored SDK, with exemptions for the pinned core's existing `C4018`, `C4102`, and `C4244` diagnostics. The pristine 1.16.2 peer builds at MSVC level 1 with `/WX`.

## Downloads and source revisions

See the [release procedure](release.md) for the maintainer's tag, approval, and download checks.

Choose a [workflow run](https://github.com/BryanHeBY/RustTierOne/actions/workflows/ci.yml) by commit and open **Artifacts**. For a [tagged release](https://github.com/BryanHeBY/RustTierOne/releases), match the tag to the workspace version and verify downloaded archives against `SHA256SUMS`. The release job checks the tag's commit against the source commit used to assemble the bundle. Each C SDK ZIP records `source_commit` and `c_abi` in `manifest.json`.

| Target | Download from the workflow run | Included in a tagged release |
| --- | --- | --- |
| Linux x64 and ARM64 | `rusttier-one-linux-x64` or `rusttier-one-linux-arm64` | Service and desktop DEB, RPM, and Pacman packages, GNU service and CLI tarballs, static musl daemon tarballs, GNU C SDK ZIPs |
| OpenWrt x86_64, aarch64_generic and aarch64_cortex-a53 | `rusttier-one-openwrt-packages` | IPK and APK service packages |
| Windows x64 | `rusttier-one-windows-x64-msi` | English and Simplified Chinese MSI installers, MSVC C SDK ZIP |
| macOS ARM64 | Build from source. Optional packaging checks run in Apple CI | Rust SDK and utun adapter source crates |
| Android (`ARCH` = `arm64` or `x86_64`) | Development APKs, release-variant unsigned APKs, KernelSU modules, and Hosted JNI archives | Signed standard and KSU APKs and KernelSU modules for both ABIs, ARM64 C SDK ZIP |
| Android Hosted SDK | `rusttier-one-android-sdk-arm64-v8a`, `rusttier-one-android-sdk-x86_64` | One [Kotlin SDK ZIP](android-sdk/README.md) per ABI with a local Maven repository, JNI, sources and examples |
| iOS ARM64 | Build and simulator checks in Apple CI | Rust SDK source crates |
| Rust SDK | `rusttier-one-rust-sdk-crates` | `rusttier`, `rusttier-sys`, `rusttier-linux`, and `rusttier-macos` as `.crate` archives |

The `rusttier-release-assets` artifact contains the [verified candidate set](../packaging/release.py) and checksums for that run. Its Android apps are unsigned release-variant APKs. A version tag matching the workspace version must point to a commit on `main`. Once main CI checks pass on the tag, the Android signing job waits for approval in the GitHub `release` environment. The job signs all four APKs with the release key and verifies the application IDs, ABIs and certificate fingerprint.

The same `ci.yml` workflow checks the public crates.io index for each SDK version. If any versions are missing, the Cargo job waits for approval in the `crates-io` environment, exchanges its GitHub identity for a short-lived token, and publishes in dependency order. Register `BryanHeBY/RustTierOne`, `ci.yml`, and `crates-io` as the GitHub Trusted Publisher for each of the four crates. The workflow skips versions that already exist, including the manually published 0.1.0.

The GitHub Release job uses the signed APKs and the checksum-verified crate archives downloaded from crates.io. It checks that the published crate contents match the candidate set, allowing for Cargo's recorded commit and the archive checksums of workspace dependencies, then writes the final `SHA256SUMS`. [Speed sequence capture](speed-sequence-capture.md) requires an explicit diagnostic build. Production builds leave `speed-diagnostics` disabled.

The `release` environment allows version tags and requires an approving maintainer. Store `RELEASE_KEYSTORE_BASE64`, `RELEASE_KEYSTORE_PASSWORD`, and `RELEASE_KEY_PASSWORD` as environment secrets. Use `RELEASE_KEY_ALIAS` and `RELEASE_CERT_SHA256` as environment variables. Approve only the reviewed tag commit. The directory holding the decoded keystore is temporary. Keep the production signing key out of ordinary CI.

## Native formatting and static analysis

On Linux with GCC development headers and LLVM 23, run the same check as the native CI job.

```sh
python3 tests/check-native.py
```

Use `--format-only` or `--lint-only` to run one check, and `--fix-format` to apply formatting. The script prefers versioned LLVM 23 tools, then LLVM 20. Set `CLANG_FORMAT`, `CLANG_TIDY`, `CLANG`, or `CLANGXX` to use a different installation. CI also checks formatting with LLVM 20. Distribution packages keep their documented build toolchains and libc baselines.

Clang-format checks the project's C/C++ sources in `crates/`, `examples/`, `packaging/` and `tests/`. In the ZeroTier snapshot it checks added or changed lines against the original import and uses the upstream style. The formatting check needs a Git clone with the vendor import commit in its history. Third-party code under `crates/rusttier-sys/vendor/zerotier-one/ext/` retains its own formatting.

Clang-tidy analyzes the C and C++ translation units compiled by the Linux `core` target, the C header used by bindgen, and the native test fixtures. Compiler errors and new diagnostics from the enabled checks fail CI. Existing vendored diagnostics are printed and matched using the filename, check, and nearby source in [the native diagnostic baseline](../tests/native-lint-baseline.json).

For local Android runs, `sh tests/download-android-runtime.sh <x86_64|arm64> <new-directory>` fetches and verifies the same test runtime. See [Android embedding](cross-compilation.md#android-embedding) for the toolchain setup and Bionic runner command.

## Cargo and Rustdoc checks

```sh
cargo build --workspace --bins --locked
cargo fmt --all -- --check
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
```

The SDK reference starts at `target/doc/rusttier/index.html`. The Linux acceptance suite also runs this documentation check. `cargo test --workspace` runs any Rust documentation examples alongside the other tests.

## Native core self-test

Run the upstream self-test against the vendored core with the pinned source archive linked in [UPSTREAM.md](../crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md). The test script verifies the archive and extracts the test and its support headers into a temporary build directory. Its TCP and UDP cases use loopback port 60002.

```sh
sh tests/upstream-selftest.sh /path/to/zerotier-one-1.16.2.tar.gz
```

## SDK and Linux kernel checks

Run `cargo test -p rusttier -- --ignored` to exercise the caller-owned UDP transport over real loopback sockets.

Run `unshare -Urn cargo test -p rusttier-daemon kernel_ -- --ignored --test-threads=1` on a Linux system with `ip` and access to `/dev/net/tun` to verify TAP creation, address configuration, managed routing, underlay egress with a default route, and cleanup in a private network namespace.

After building the workspace, run `sh tests/linux-dns.sh` to test a DNS lookup, DNS policy recovery, and TAP cleanup with an isolated `systemd-resolved`. The test also needs `dbus-daemon`, `busctl`, `ip`, and `getsubids` with subordinate UID/GID mappings when run as an unprivileged user.

Run `python3 tests/linux-interop.py` with `--upstream /path/to/zerotier-one` and `--dns-controller /path/to/test-controller` to verify DNS over the overlay and signed split DNS configuration. The test queries the original peer's IPv4 and IPv6 DNS servers directly with `allowDNS=false`, then verifies the RustTier resolver's routing-only domain and clears it on signed withdrawal and leave. It also probes IPv6 UDP across a live MTU change and reports socket errors with local routing information. The acceptance suite runs this on both underlay families.

## Full Linux acceptance suite

Run the full Linux client suite with the SSO-enabled ZeroTier One 1.16.2 executable, its pinned source archive, and the upstream TCP proxy. Extract the archive and run `make -C /path/to/extracted-source/tcp-proxy` to build the proxy executable. [Pinned source archive](../crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md)

```sh
python3 tests/client-suite.py \
  --upstream /path/to/zerotier-one \
  --source-archive /path/to/zerotier-one-1.16.2.tar.gz \
  --tcp-proxy /path/to/tcp-proxy \
  --daemon-user nobody
```

The suite builds the Rust binaries, TUN example, and signed controller fixture. It runs the privileged Rust checks, veth test, and signed Moon measurement interruption in separate network namespaces. The regular TCP fallback and post-resume checks run in different CI shards. It checks the Rust API docs and runs the Rust and upstream tests, Vault and split DNS fixtures, and the interoperability scenarios below. It runs the signed membership, route update, bridging, SSO, and live TUN scenarios on both IPv4 and IPv6 underlays. Each invocation writes command output and a tab-separated result summary under `target/client-suite`. Use `--jobs` to set test concurrency, `--offline` to use a populated Cargo cache, and `--logs` to select a log directory.

The full suite needs the Rust and C++ build tools, Linux user, network, and mount namespaces, `/dev/net/tun`, Python 3, `ip`, `tc` with `netem`, `ping`, `nft`, `ss`, `sysctl`, `taskset`, `mount`, `umount`, `mountpoint`, OpenSSL, and the [split DNS tools](#sdk-and-linux-kernel-checks). Select an existing non-root account for `--daemon-user`. An unprivileged launcher needs subordinate UID and GID mappings for that account.

## Baseline interoperability

To run only the baseline scenario, build the Rust binaries and supply a ZeroTier One 1.16.2 executable. The baseline requires Python 3, `ip`, `ping`, `unshare`, `nsenter`, and `/dev/net/tun`.

```sh
cargo build --workspace
python3 tests/linux-interop.py --upstream /path/to/zerotier-one
python3 tests/linux-interop.py --upstream /path/to/zerotier-one --underlay-family 6
```

The test creates a signed Moon and two clients in private Linux network namespaces. It checks both peers' preferred underlay paths, sends IPv4 and IPv6 ICMP, TCP, and UDP multicast through their TAP interfaces, toggles a network policy with both CLIs, and checks that leaving the network removes both interfaces. It also compares Moon definitions through the Rust and upstream CLIs, removes and reloads the cached definition, and fetches the original signed bytes from the seed. The namespaces have no route to the host's external networks.

Run `sh tests/linux-legacy-tun.sh --upstream /path/to/zerotier-one` to repeat the baseline with only `/dev/tun` exposed in a private mount namespace.

Run `python3 tests/linux-interop.py --stock-moon-seed --upstream /path/to/zerotier-one` to check that an unmodified ZeroTier client accepts a newer signed Moon and caches the exact bytes over the numeric UDP path from a RustTier seed with its TCP listener enabled. This scenario does not join a network or create a TAP interface.

Run `python3 tests/idtool-interop.py --upstream /path/to/zerotier-one` to cross-validate identities, signatures, and Moon and Planet templates. Pass `--rusttier-idtool target/debug/rusttier-idtool` to the Linux interop test to generate its Moon identity and signed definition with RustTier.

## Network policy, relay, NAT, and embedded TUN

Pass `--exit-node` to also test IPv4 and IPv6 TCP forwarding through the upstream client. This case needs `sysctl`, restores a cached test network with managed default routes, and reaches a TCP server in a third private namespace. The IPv4 exit uses a separate managed on-link route to reach its gateway. The test verifies route cleanup after disabling `allowDefault` and after leaving the network.

Run with `--managed-route-updates /tmp/rusttier-test-controller` to exercise signed changes to routes, MTU, and assigned addresses on one Linux TAP. The test keeps IPv4 and IPv6 TCP sessions open while the MTU and next hops change, deletes routes from Linux to check recovery, and verifies that controller updates preserve manually installed addresses and fallback routes. Add `--underlay-family 6` to repeat it over IPv6 UDP. [Fixture build script](../tests/build-sso-controller.sh)

Run with `--managed-scope` to compare managed TAP addresses, gateway routes, and CIDR allowlists against the original daemon. This case checks the priority of a matching physical LAN route, accepts a legacy `allowManaged=off` file on both clients, and restarts RustTier with management disabled before re-enabling its saved restrictions. It also starts RustTier with a malformed policy alongside a valid one and verifies that the affected network can recover after repair.

Run a separate relay test with `--tcp-relay /path/to/tcp-proxy`, using the relay executable built from the pinned upstream source. This case uses `nft` and `ss` in the isolated client namespace. It verifies changing the relay endpoint, switching between forced relay and UDP while running, automatic fallback when the firewall blocks UDP, and the return to direct UDP when the firewall rule is removed.

Add `--relay-resume` to pause the daemon during the automatic fallback case. The test verifies that the daemon waits for a new UDP grace period after resuming and can then fall back to the original TCP relay.

Run the interop test with `--port-mapping nat-pmp`, `--port-mapping upnp`, or `--port-mapping upnp-permanent` to exercise isolated gateways. These cases use `nft` and `sysctl` in the private network namespace to forward the advertised port and verify direct traffic from the original client. They also release and rebuild the mapping through live configuration changes.

Run with `--nat-rendezvous` to place the clients behind separate IPv4 NAT gateways. The gateways count the Moon-triggered UDP probes at TTL 2 on the LAN and TTL 1 after source translation on the WAN. The test opens ordinary direct traffic after both probes and verifies IPv4 and IPv6 TCP between the clients after stopping the Moon.

Build the embedded host with `cargo build -p rusttier --example tun-client` and run the interop test with `--ip-port target/debug/examples/tun-client`. This exercises ARP and NDP with stock ZeroTier TAPs, including a Neighbor Solicitation that carries an IPv6 Destination Options header. It moves IPv4 and IPv6 addresses between two stock peers and verifies that the TUN relearns them before its old mappings expire. The test also checks IPv4 and IPv6 ICMP, TCP, and UDP multicast, directed and limited IPv4 broadcasts, and IPv6 link-local traffic. Add `--host-addresses` to test host-selected IPv4, IPv6, and IPv6 link-local addresses, or `--exit-node` to verify that local overlay destinations remain directly reachable while remote destinations use the stock gateway, including an IPv6 gateway with a link-local address.

Add `--ip-port-offload` to enable Linux TUN offload. The traffic test checks that the TUN split a real kernel TCP aggregate and that the original client received the complete byte stream.

Build the fixture with `sh tests/build-sso-controller.sh /tmp/rusttier-test-controller` and add `--ip-port-controller /tmp/rusttier-test-controller` to the `--ip-port` test. The fixture signs new configurations while the TUN is active. The test checks address replacement and large IPv4 and IPv6 packets after an MTU increase, then checks that the lower MTU rejects them. Add `--host-addresses` to verify host-selected addresses during the same updates and replace those addresses live. The stock client must resolve the replacement addresses and receive no ARP or NDP response for the removed ones. The test also revokes and restores authorization, checking that traffic stops during denial and that the same TUN resumes IPv4 and IPv6 unicast and multicast.

Run the interop test with `--path-policy` to verify the configured listen addresses, peer path exclusions, and native probes that resume after removing a manually assigned TAP prefix. It applies and clears a peer blacklist while an open TCP connection switches between a direct path and the Moon. It also checks that a physical blacklist sends outbound traffic through the Moon until the exclusion is cleared. Run it with both underlay families.

Run it with `--physical-paths` to verify legacy trusted paths and measure UDP packet sizes for per-prefix MTUs in both directions. Use `--underlay-family 6` to repeat the scenario over IPv6.

## Multipath bonding

Run it with `--bonding` to test an active-backup bond against the original client. It inspects and rotates the two links with both CLIs, checks emitted UDP datagram sizes after each MTU change, then disconnects the preferred interface and sends IPv4 and IPv6 traffic over the surviving link.

Run it with `--bonding-custom` to test a named default profile and a peer-specific override against two original clients. It captures 7-packet stripes on both default links and checks failover timing, link capacity and MTU, and traffic over the configured spare link.

Run it with `--bonding-reload` to blacklist a primary path, update a profile, replace a peer's policy, and disable and re-enable bonding while established IPv4 and IPv6 TCP connections carry traffic. It measures the new wire MTU and checks that an unchanged peer retains a manual MTU override. Add `--underlay-family 6` to either scenario to test the same behavior on IPv6 physical links.

Run it with `--bonding-policy broadcast`, `--bonding-policy balance-rr`, `--bonding-policy balance-xor`, or `--bonding-policy balance-aware` to check how each policy sends UDP traffic on two physical links. The test compares on-wire packet IDs for broadcast, counts round-robin bursts, verifies per-flow link selection for both balancing policies, and repeats the traffic after taking one interface down.

Add `--underlay-family 6` to `--bonding` or `--bonding-policy` to run the same checks on IPv6 physical links.

Run with `--bonding-ip-preference` to verify `ipvPref` on a dual-stack primary link. The test checks both preferred-family orders and both single-family settings, then verifies that `0` admits both paths. It removes and restores the preferred address in each direction and verifies the selected underlay with packet capture while keeping IPv4 and IPv6 overlay TCP sessions open.

Run it with `--bonding-quality` to test latency-based migration with both links up. This case needs `tc` and the Linux `netem` queue discipline. It adds delay to one link, checks established and new UDP flows on the other, then removes the delay and verifies that the recovered link carries new flows again.

Run it with `--bonding-loss` to drop alternate round-trip probes on one link using `nft`. The test counts both dropped and forwarded probes and captures data on both eligible links to check migration and recovery. The `packetLossRatio` field for a `balance-aware` path represents the fraction of recent round-trip probes that timed out. The policy uses it for the configured `linkQuality.plr_max` threshold.

Add `--underlay-family 6` to `--bonding-quality` or `--bonding-loss` to test the same migration and recovery over IPv6 physical links with IPv6 overlay flows.

## Daemon lifecycle, configuration, and observability

Run it with `--diagnostics` to check the original CLI's diagnostic export from the Rust daemon and the Rust CLI's export from the original daemon. It verifies configured and effective status, peer-observed UDP addresses, and the physical and virtual interfaces. Use `--underlay-family 6` for IPv6.

Pass `--multicore` to check two real TAP queues, worker affinity on the CPUs granted by `taskset`, and queue cleanup after leaving the network. This case needs at least three available CPUs.

Pass `--state-migration` to hand the original daemon's state to RustTier and then switch back. The test checks the identity, saved memberships, Moon definition, managed address policy, and changes to `devicemap` made while the daemons are running. It checks canonical TAP naming when the mapped name is occupied or the file is unavailable. RustTier loads linked state and saves a new IPv6 membership and the updated policy. It also leaves a network restored from uppercase filenames, checks that its membership stays removed after restart, and verifies that an explicit rejoin uses the default policy. The original daemon restores the new membership and updated policy and exchanges TCP traffic on the existing IPv4 network and the new IPv6 network.

Pass `--daemon-lifecycle` to check both daemons' `-q` and `-i` entry points and background launch. The test verifies readiness, automatic selection of a shared UDP and TCP port, fixed-port conflicts, PID and port discovery, exclusive state ownership, recovery after a forced exit, Unix signals, and cleanup of a stalled management request and a real TAP.

After building the workspace, run `python3 tests/vault-identity.py` to exercise identity migration and restart against a KV v1 fixture on private loopback. It also checks failed writes, conflicting identities, oversized local identity files, local fallback, and credential redaction.

Add `--openbao /path/to/bao` to the full suite to also verify migration, read-only credentials, and restart recovery against a real OpenBao server. Run `python3 tests/vault-identity.py --openbao /path/to/bao` for this case alone. It starts an in-memory server on private loopback and exercises KV v1, the default `cubbyhole/zerotier` path, and two simultaneous initializers sharing a KV v2 mount that requires compare-and-set. The KV v2 fixture checks that the identity is recorded at version 1. [OpenBao dev server](https://openbao.org/docs/concepts/dev-server/)

Pass `--daemon-user <account>` to verify explicit and automatic account selection, the `-U` override, retained network capabilities, TAP traffic with the original client, and state across daemon restarts. Use an existing non-root account. An unprivileged test launcher needs `getsubids` and subordinate UID/GID ranges that can map the account's IDs in the test namespace.

Run it with `--config-api` to verify health, authenticated configuration updates, and network connectivity after restarting both daemons. The test saves a settings update with 512 peer bonding assignments. The Rust daemon also retries a live port update after the conflicting socket closes.

Run it with `--local-reload` to apply file and API changes during a running session. It checks UDP socket changes, on-wire MTU changes and removal, metrics toggling, and rejection of invalid files while the virtual network remains joined.

Run it with `--underlay-reconnect` to remove and restore a physical address, recreate a link with the same Linux index, and reconnect after a period with no local UDP socket. It verifies that the original peer returns to a direct path and an open TCP session can still exchange data. Repeat with `--underlay-family 6`.

Run it with `--underlay-addresses --underlay-family 6` to compare automatic discovery on an interface with a kernel-generated IPv6 temporary address and a reserved IPv4 address. The test also starts both clients before their configured bind addresses exist and adds those addresses while they are running.

Run it with `--secondary-recovery` to pause and resume offline nodes in an isolated LAN. It compares automatic secondary UDP port replacement, checks that the old sockets are released, and verifies that RustTier keeps a manually configured port across a second pause.

Run it with `--management-api` to check both loopback listeners, remote source restrictions, and management and metrics token permissions. It verifies live listener changes, recovery from a bind conflict, and revocation on an existing HTTP connection. It also checks both CLIs' explicit connection switches and raw JSON and JSONP responses. Repeat with `--underlay-family 6` to exercise remote IPv6 connections.

Run it with `--web-app` to compare opt-in app hosting against the original daemon. It checks loopback IPv4 and IPv6, redirects and app fallback, asset types and byte ranges, and remote source restrictions.

Run it with `--metrics` to verify Prometheus metric families, byte counters under live traffic, and read-only metrics tokens against both daemons. The `--tcp-relay` test also verifies that TCP relay bytes are counted separately.

## Controller, SSO, CLI compatibility, and root updates

Build `sh tests/build-sso-controller.sh /tmp/rusttier-sso-controller` and pass the path via `--sso-controller` to test both clients against a fixture that sends legacy browser and version 1 OIDC challenges over the ZeroTier wire protocol.

Pass the fixture via `--private-controller` to test signed private memberships against the original client. A live flow rule blocks IPv4 datagrams in both directions while IPv6 continues on the same TAP, and a later revision restores IPv4. The scenario also checks that denial during outbound traffic removes the TAP and that reauthorization restores both address families, the local network policy, and the node identity.

Pass the same fixture via `--bridge-controller` to test a Linux bridge to a LAN host in a separate namespace. The original client resolves the host's MAC with ARP and NDP and exchanges IPv4 and IPv6 TCP. The fixture toggles signed bridge permission while both members stay joined.

Run with `--sso-template` and use the SSO-enabled original package as `--upstream` to compare custom callback error pages. The `--oidc-controller` case also checks both successful and failed callbacks with a template and the built-in fallback.

Use the same fixture with `--oidc-controller` to run the Rust daemon through HTTPS provider discovery, browser login with PKCE, controller authorization and token refresh. This scenario requires OpenSSL to issue a temporary test certificate and sign test tokens.

Run it with `--cli-compat` to compare status, peer, network, and membership text across both CLIs and daemons. Each CLI discovers the management port of its own daemon and uses an explicit `-p` for the other daemon. The test also compares unbonded peer JSON fields and types, checks address queries and copied home token discovery, compares authentication and connection errors, and confirms that both setting forms update real TAP addresses.

Run with `--adhoc` to exercise the controllerless IPv6 ad-hoc network on both clients. The test checks each client's 6plane address and ICMP traffic, opens TCP connections at both ends of the configured port range, and verifies that listeners on the adjacent ports are unreachable. Use `--underlay-family 6` to repeat the scenario over IPv6 UDP.

Run with `--planet-updates --rusttier-idtool target/debug/rusttier-idtool` to bootstrap both clients on a private Planet signed by the Rust tool. The isolated root offers a revision signed by an unannounced key, then the authorized rotation and a revision signed by the new key. The test observes the rejected update on the underlay, carries IPv4 and IPv6 TCP after rotation, and verifies that both clients restore the accepted revision while the root is stopped. Use `--underlay-family 6` to repeat it over IPv6 UDP.
