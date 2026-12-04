# RustTierOne

RustTier is a ZeroTier-compatible client with a Rust host and the upstream ZeroTier protocol core. The native source is pinned to [ZeroTier One 1.16.2](vendor/zerotier-one/UPSTREAM.md).

## Build and test

Building on Linux requires a Rust toolchain, a C++17 compiler, GNU make, and libclang. Run `cargo test --workspace` to build the core, generate its C bindings, and check the linked version.

Build and validate the Rust API reference with Rustdoc warnings treated as errors.

```sh
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps --locked
```

The SDK reference starts at `target/doc/rusttier/index.html`. The Linux acceptance suite also runs this documentation check. `cargo test --workspace` runs any Rust documentation examples alongside the other tests.

To cross-compile for ARM64 GNU Linux from an x86-64 Linux host, install the `aarch64-linux-gnu-` toolchain and its target C library headers. Adjust the sysroot path for your toolchain.

```sh
rustup target add aarch64-unknown-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_gnu='--sysroot=/usr/aarch64-linux-gnu -isystem /usr/aarch64-linux-gnu/include'
cargo build --workspace --locked --target aarch64-unknown-linux-gnu
```

Set `CROSS_COMPILE` to a different GNU toolchain prefix, including its trailing dash, or set per-target tools such as `CC_aarch64_unknown_linux_gnu` and `CXX_aarch64_unknown_linux_gnu`. To run the Rust tests through QEMU, set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER='qemu-aarch64 -cpu cortex-a53 -L /usr/aarch64-linux-gnu'` and substitute `cargo test` for `cargo build`.

For MeowZ's static ARM64 musl target, use Zig 0.13.0, cargo-zigbuild 0.23.2, and `llvm-ar`. Build the embedding example with the same toolchain as MeowZ.

```sh
rustup target add aarch64-unknown-linux-musl
export AR_aarch64_unknown_linux_musl=llvm-ar
export CXXSTDLIB_aarch64_unknown_linux_musl=c++
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl -p rusttier --example tun-client
```

Replace `-p rusttier --example tun-client` with `--workspace` to build the daemon and command-line tools. To test with QEMU, run `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER='qemu-aarch64 -cpu cortex-a53' cargo-zigbuild test --locked --workspace --target aarch64-unknown-linux-musl` after setting the same variables.

With a musl GCC toolchain, configure its toolchain prefix, linker, and headers as in the GNU Linux example, using the musl target and sysroot. Set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-Clink-arg=-lgcc'` to provide GCC's ARM64 atomic helpers at the final link.

For 32-bit ARMv7 hard-float GNU Linux, the Rust target is `armv7-unknown-linux-gnueabihf` and the default native tool prefix is `arm-linux-gnueabihf-`. Set `CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER` to the target GCC and `BINDGEN_EXTRA_CLANG_ARGS_armv7_unknown_linux_gnueabihf` to its sysroot and C include directory as in the ARM64 example. Use `qemu-arm -cpu cortex-a7 -L <sysroot>` as `CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_RUNNER` to run the tests.

For MeowZ's static ARMv7 musl target, the following commands use a musl GCC toolchain. `CROSS_COMPILE` points to the installed toolchain's prefix. [Bootlin ARMv7 toolchains](https://toolchains.bootlin.com/releases_armv7-eabihf.html)

```sh
rustup target add armv7-unknown-linux-musleabihf
export CROSS_COMPILE=/path/to/toolchain/bin/arm-buildroot-linux-musleabihf-
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER="${CROSS_COMPILE}gcc"
sysroot=$("${CROSS_COMPILE}gcc" -print-sysroot)
export BINDGEN_EXTRA_CLANG_ARGS_armv7_unknown_linux_musleabihf="--sysroot=$sysroot -isystem $sysroot/usr/include"
cargo build --release --locked --target armv7-unknown-linux-musleabihf -p rusttier --example tun-client
```

To test with QEMU, set `CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUNNER='qemu-arm -cpu cortex-a7'` and run `cargo test --locked --workspace --target armv7-unknown-linux-musleabihf`.

For MeowZ's RISC-V board target, use the same Zig and cargo-zigbuild versions with the RISC-V Rust target and native tools.

```sh
rustup target add riscv64gc-unknown-linux-musl
export AR_riscv64gc_unknown_linux_musl=llvm-ar
export CXXSTDLIB_riscv64gc_unknown_linux_musl=c++
cargo zigbuild --release --locked --target riscv64gc-unknown-linux-musl -p rusttier --example tun-client
```

Use `CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUNNER=qemu-riscv64` with `cargo-zigbuild test --locked --workspace --target riscv64gc-unknown-linux-musl` to test without a RISC-V board. The GNU target `riscv64gc-unknown-linux-gnu` uses `riscv64-linux-gnu-` tools by default. Set `CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc` and point `BINDGEN_EXTRA_CLANG_ARGS_riscv64gc_unknown_linux_gnu` at that toolchain's C headers and sysroot.

### Android embedding

Build `rusttier` on Linux with the Android NDK. The native core targets Android API 24, matching MeowZ. Set the Cargo linker for the final Android executable or shared library to the corresponding NDK Clang driver. For `arm64-v8a` with NDK r28c on an x86-64 host, use the following commands.

```sh
rustup target add aarch64-linux-android
export ANDROID_NDK_HOME=/path/to/android-ndk-r28c
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang"
cargo build --locked -p rusttier --lib --target aarch64-linux-android
```

| Android ABI | Rust target | NDK linker |
| --- | --- | --- |
| `arm64-v8a` | `aarch64-linux-android` | `aarch64-linux-android24-clang` |
| `armeabi-v7a` | `armv7-linux-androideabi` | `armv7a-linux-androideabi24-clang` |
| `x86` | `i686-linux-android` | `i686-linux-android24-clang` |
| `x86_64` | `x86_64-linux-android` | `x86_64-linux-android24-clang` |

The core defaults to the NDK's static libc++ and libc++abi, matching MeowZ's single native library. When embedding in an app that uses shared libc++, set the per-target `CXXSTDLIB` to `c++_shared` and package it with the app. Build the Android library with `-p rusttier --lib`. [NDK build configuration](https://developer.android.com/ndk/guides/other_build_systems) · [NDK C++ runtimes](https://developer.android.com/ndk/guides/cpp-support)

An Android host should protect its underlay UDP sockets with `VpnService.protect` before handing them to `UdpTransport` or its own `WireTransport`. Use `IpPort` with the app's existing TUN read and write paths.

On Linux, use `python3 tests/android-bionic.py /path/to/unpacked-runtime` to run the Android SDK tests with Bionic in a loopback-only network namespace. Set `ANDROID_NDK_HOME` and the Cargo linker for the selected Rust target. The argument points to the extracted AOSP Runtime APEX payload with the target's Bionic linker and libraries. The default target is `x86_64-linux-android`. For example, use the ARM64 payload with `--target aarch64-linux-android --runner qemu-aarch64` to test on an x86-64 host. Android app integration, including `VpnService.protect`, requires an Android environment. [AOSP Runtime APEX prebuilts](https://android.googlesource.com/platform/prebuilts/runtime/+/refs/heads/main/mainline/runtime/apex/)

## Rust host interfaces

The `rusttier` crate provides a single-owner native node and an async `NodeRuntime`. The caller supplies a `WireTransport` and a state store. A `FramePort` delivers Ethernet frames and network configuration updates for a joined network.

`UdpTransport` applies the core's IPv4 TTL and IPv6 hop limit to individual UDP datagrams. A host that selects among its own Tokio sockets can call `OutgoingPacket::send_udp` after selecting the socket.

For direct application messages, call `NodeHandle::send_user_message` with a destination node ID, a 64-bit application type, and a byte payload. Subscribe through `NodeHandle::events` for `RuntimeEvent::UserMessage`. Synchronous hosts receive the same data through `Host::on_user_message`. The core authenticates the origin, and applications decide which nodes and message types to accept. Messages are best effort and use ZeroTier node addresses independently of virtual network membership.

The `trace` Cargo feature enables local native diagnostics. Embedded hosts receive them through `Host::on_trace` or `RuntimeEvent::Trace`. Build `rusttier-one` with `cargo build -p rusttier-daemon --features trace` to log these diagnostics to stderr. Received remote traces are available in every build through `Host::on_remote_trace` and `RuntimeEvent::RemoteTrace`. The event carries the sender's node address and raw dictionary bytes. Treat the payload as untrusted input.

Hosts with an existing L3 TUN can open an `IpPort` with `NodeHandle::ip_port`. It resolves IPv4 neighbors with ARP and IPv6 neighbors with NDP. Clone its `IpSender` for the TUN read loop and call `enqueue` with each packet and its optional next hop. This keeps the read loop moving while the port resolves a neighbor. Use `IpPort::receive` to write packets back to the TUN. The caller still owns the device, routes, DNS, and physical UDP sockets. The [TUN host example](crates/rusttier/examples/tun-client.rs) uses a caller-supplied Tokio UDP socket and a Linux TUN.

The port recognizes IPv6 neighbor solicitations and advertisements after skippable extension options, and rejects identifiable neighbor discovery messages carrying a Fragment header. [IPv6 extension headers](https://www.rfc-editor.org/rfc/rfc8200.html), [Neighbor Discovery fragmentation rules](https://www.rfc-editor.org/rfc/rfc6980.html)

A broadcast ARP announcement or an IPv6 all-nodes Neighbor Advertisement with the Override flag can invalidate a cached mapping when the announced MAC changes. The next packet triggers normal address resolution to confirm the new MAC. [IPv4 address announcements](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.3), [IPv6 Neighbor Advertisements](https://www.rfc-editor.org/rfc/rfc4861.html#section-7.2.5)

`FramePort` and `IpPort` deliver traffic only while the network configuration reports `OK`. Losing authorization invalidates packets queued by either port, including those waiting for neighbor resolution. The same port can resume traffic when the controller authorizes the network again.

An explicit `NodeHandle::leave` closes the network's packet port. The receive loop reaches EOF and `IpPort::shutdown` completes normally. A host can keep its TUN open and attach a new port after joining the network again.

Dropping a host packet port immediately invalidates its guarded frames and packets. `IpPort::shutdown` also waits for the adapter to release its frame port before the host opens a replacement.

`IpPort` checks buffered IP packets against the current overlay MTU before handing them to the TUN host or the native core. If the MTU decreases, packets that still fit can continue through the queue. Use `IpPort::receive_guarded` when the host queues a packet or waits for a shared TUN writer. Keep the returned `ReceivedIpPacket` in the queue and check `is_deliverable` immediately before submitting the write. The example also waits on `invalidated` when the device is busy so a revocation or MTU reduction can end the wait.

For MeowZ, dispatch ZeroTier-bound packets from the existing TUN receive loop and send received overlay packets through the existing device writer. Provide complete IP packets and use the existing virtio-net normalization path when offload is enabled. Observe `IpPort::configuration` so MeowZ can apply overlay addresses and the MTU according to its routing policy. `IpPort::default_local_addresses` includes the controller assignments and the IPv6 link-local address that the port uses for neighbor discovery.

Run `tun-client` with `--offload` to exercise the same packet boundary on Linux. `tun-rs` splits outgoing GSO packets and completes transport checksums before each packet reaches `IpSender`. When writing packets from the overlay back to an offload TUN, the host prepends a zeroed virtio-net header.

When the shared TUN uses host-selected addresses, give a clone of `IpSender` to the task that applies address changes. Call `IpSender::set_local_addresses` with the addresses and prefixes the host wants the overlay to resolve. Include the link-local IPv6 address when the host uses one. The port updates ARP and IPv6 neighbor discovery while the device writer can continue calling `IpPort::receive`. Pass `None` to return to the controller's assigned addresses and the port's derived link-local address.

For multicast, call `IpSender::set_multicast_groups` with the current IPv4 and IPv6 group memberships for the overlay. The Linux example reads kernel socket memberships from `/proc/net/igmp` and `/proc/net/igmp6` for its TUN. An embedded host can also update memberships individually with `IpSender::multicast`. Applications can use `NodeHandle::multicast` for subscriptions that should survive port replacement. Closing a `FramePort` or `IpPort` releases the port's own groups and preserves application subscriptions to the same groups.

When started with explicit gateways, the TUN example uses them for unicast beyond the interface's configured prefixes. It sends on-link traffic, broadcast, and multicast directly through the IP port.

The example follows live controller updates to the MTU and to addresses it manages. With `--local-addresses`, it keeps the host-selected addresses and still applies MTU changes. Add `--follow-device-addresses` after `--local-addresses` to let the host take over address management after initial setup. The example reads the device's current addresses through `rusttier_linux::interface_addresses` and passes them to `IpSender`, allowing live replacement through the host's networking tools. The `rusttier-linux` address reconciler is also available to hosts that want to apply and track their own address prefixes.

Run `cargo test -p rusttier -- --ignored` to exercise the caller-owned UDP transport over real loopback sockets.

Run the upstream self-test against the vendored core with the pinned source archive linked in [UPSTREAM.md](vendor/zerotier-one/UPSTREAM.md). The test script verifies the archive and extracts the test and its support headers into a temporary build directory. Its TCP and UDP cases use loopback port 60002.

```sh
sh tests/upstream-selftest.sh /path/to/zerotier-one-1.16.2.tar.gz
```

## Linux daemon

The Linux executables are `rusttier-one`, `rusttier-cli`, and `rusttier-idtool`. The build also provides `rusttierd` and `rusttierctl` as compatibility aliases for existing scripts.

`cargo run --bin rusttier-one -- --state-dir ./node-state` starts a node with IPv4 and IPv6 UDP transport on port 9993 and a local HTTP API on `127.0.0.1:9993` and `[::1]:9993` when IPv6 is available. It discovers underlay addresses and binds each UDP socket to its interface. Use `--bind <address>` to select a single local address or `--port 0` to pick the port automatically. The daemon stores the port in `zerotier-one.port` and the private authentication token in `authtoken.secret` in the state directory.

The daemon trims surrounding spaces, tabs, line endings and NUL padding from existing management and metrics token files. It reads the original tokens in place, so clients can keep using the same credentials when switching from ZeroTier One. It tightens an imported private identity or token file to mode 0600 if the file grants access to its group or other users. [ZeroTier One 1.16.2 credential permissions](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2295)

For scripts that invoke the daemon binary directly, `rusttier-one -q <args>` runs the management CLI and `rusttier-one -i <args>` runs the identity tool. Both accept the same arguments and return the same status as `rusttier-cli` and `rusttier-idtool`.

Automatic port selection retries when a candidate conflicts with a UDP socket, a management TCP listener, or a configured auxiliary port. The daemon keeps the selected sockets open before publishing the port.

Run `rusttier-one -d <state-directory>` to start a detached process. The launcher returns success after the management listener is ready and the daemon has published `zerotier-one.pid` and `zerotier-one.port`. Background output goes to `rusttierd.log` in the state directory. The foreground mode also publishes the PID. Both modes close inherited descriptors above standard error during startup. Each RustTier process holds the state directory lock through shutdown and removes its PID and port files on a graceful exit. A restart replaces stale discovery files from a crashed process. [ZeroTier One 1.16.2 startup](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2330)

`SIGINT`, `SIGTERM`, and `SIGQUIT` request shutdown. The daemon stops accepting management connections and waits for accepted network and Moon mutations to finish before stopping the core. It then gives remaining HTTP connections two seconds to finish and allows five seconds for the other asynchronous shutdown work. `SIGHUP`, `SIGIO`, `SIGUSR1`, and `SIGUSR2` leave the daemon running. [ZeroTier One 1.16.2 signal handling](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2104)

When the core reports a fatal identity collision, `rusttier-one` saves the old key as `identity.secret.saved_after_collision`, starts with a new identity, and rejoins saved networks. Private networks may require a controller to authorize the new address. Embedded hosts can wait for the runtime to stop with `NodeHandle::wait_for_stop` and read the error from `NodeRuntime::shutdown`. [ZeroTier One 1.16.2 identity recovery](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2057)

For Vault-backed identity storage, set `settings.vault.vaultURL` and `settings.vault.vaultToken` in `local.conf`, or supply `VAULT_ADDR` and `VAULT_TOKEN` together. A file token can accompany an environment address only when the configured file address has the same origin. `VAULT_PATH` overrides the file path. Give each node a dedicated KV v1 or cubbyhole record. The default path is `cubbyhole/zerotier`, and `settings.vault.vaultPath` selects a different path. Vault settings take effect at daemon startup. [Vault KV v1 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v1)

The daemon reads the identity before starting the native node. It writes the public and private fields together, verifies the remote record, and saves the public identity in `identity.vault.public` before retiring local key files. When Vault is temporarily unavailable, a valid matching local key can keep the node running. A Vault-only node stops at startup if its remote key is missing or differs from the pinned identity. Before replacing a cubbyhole token, move the same identity to a record available with the replacement credential. To use conditional writes with KV v2, set `settings.vault.vaultKvVersion` to `2` and use a data path such as `secret/data/rusttier/node1`. Management responses and `rusttier-cli dump` omit the configured Vault token. [Vault KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2)

To upgrade a Vault-only node without a public pin, stop the old daemon and place its trusted public identity in `identity.vault.public` in the state directory before starting this version. Use a previously exported public identity or verify it against the original Vault record and the controller's registered node ID. A directory the daemon has never opened can initialize an empty Vault record with preprovisioned management and metrics credentials. If the directory was previously opened and has neither a recognized local identity nor a Vault pin, use `--initialize-identity` only when registering a new node. Importing an existing Vault record without a local private key requires the trusted public pin.

Before changing the Vault record after a collision, the daemon saves its recovery metadata in `identity.vault.rotation` and the replacement private key in a mode-0600 staging file. Startup can replay the same write or finish updating the pin after a confirmed commit. An older KV v1 or cubbyhole journal without a staged key requires confirming that any earlier write has stopped before removing the journal when the old record is still active.

First-time enrollment stores its candidate in the private `identity.vault.registration` journal. A restart reuses the candidate and requires Vault to confirm it before starting the node. To return to local identity storage, restore the matching private key and remove the Vault configuration. Startup records the change to local storage and retires the Vault pin.

Older releases could leave a private key and `identity.initializing` after either an interrupted local startup or an unfinished Vault enrollment. If the directory has neither `identity.local` nor a Vault pin, restore the configured Vault record to finish enrollment with the original key. For a known local node, restore a copy of its independently verified original public identity to `identity.vault.public` and start with Vault disabled. The daemon checks that the saved private key matches this pin, records local ownership, and retires the pin. Verify the public identity against a trusted backup or the known node ID and public key during migration.

The daemon creates a Linux TAP interface for each authorized network using `CAP_NET_ADMIN`. It opens `/dev/net/tun` first and tries `/dev/tun` if the first open fails. It reconciles assigned addresses, routes, and multicast subscriptions. `allowManaged` controls address and route installation, and `allowGlobal` opts into globally scoped prefixes. With `allowDefault` enabled, a controller-provided default route is installed as two `/1` routes while the node is online. Device-bound UDP can still use the physical default route, and more-specific LAN routes retain priority. Settings are stored in `networks.d/<network-id>.local.conf`. Use `--headless` for control-only operation without host interfaces. [Upstream Linux TAP device discovery](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/LinuxEthernetTap.cpp#L140)

RustTier caps the advertised virtual MTU at 9,869 bytes so the largest frame header still fits within seven fragments on the default UDP path. On paths with a smaller physical MTU, the core drops packets that would exceed the path's fragment limit before sending any fragment.

For Ethernet bridging, the controller designates the RustTier member as an active bridge. The `bridge` field in `rusttier-cli listnetworks --json` reports this permission. Attach the TAP and the LAN interface to a Linux bridge. For manually managed addresses, set `allowManaged=false` on the network and assign the addresses to the bridge device. [ZeroTier Layer 2 bridge setup](https://docs.zerotier.com/bridging/)

A root launcher can pass `--user <account>` to run `rusttier-one` under an existing non-root Linux account. Use a state directory and files owned by that account. The daemon switches to its UID and primary GID before starting worker threads and retains only `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `CAP_NET_BIND_SERVICE` available to the launcher. This also works with `-d`. [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html)

A root launch automatically uses `rusttier-one` or `zerotier-one` when the account owns the existing state directory. This preserves the service account when taking over a ZeroTier installation. To enable automatic selection for a new installation, provision the directory under the dedicated account before startup. RustTier keeps the launcher's credentials for other directories, and `-U` (`--keep-user`) explicitly preserves them in both launch modes. `-U` and `--user` are mutually exclusive. [ZeroTier One 1.16.2 service account selection](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L1762)

RustTier marks its managed routes with Linux route protocol number 252 so it can distinguish them from administrator routes after an unconfirmed netlink write. Reserve that number for RustTier in its network namespace. If another local tool uses it, set `settings.managedRouteProtocol` to an unused number between 200 and 252 in `local.conf` and restart the daemon.

The daemon uses ZeroTier's address scopes for `allowGlobal`. A comma-separated list of CIDRs in the per-network `allowManaged` file setting limits managed addresses and routes to prefixes contained in that list. Managed gateway routes use Linux metric 5000 so lower-metric physical routes with the same destination prefix retain priority. [ZeroTier One 1.16.2 managed network policy](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L2997)

Turning `allowManaged` off through the CLI keeps the CIDR list in `allowManagedWhitelist` while the policy is disabled. Turning it back on restores the same restrictions, including after a daemon restart, and writes the list using the original `allowManaged=<cidrs>` syntax.

RustTier accepts legacy saved values such as `allowManaged=off`. An unreadable or malformed per-network policy disables managed addresses, routes, and DNS on that network and preserves the file. After repairing the file, a settings update reloads that policy while the daemon is running.

The daemon installs directly reachable IPv4 prefixes with link scope before adding gateway routes. This lets a managed route reach a gateway through a separate on-link prefix, even when the TAP only has an IPv4 `/32`. Managed IPv6 routes can coexist with routes for the same destination that match a specific source prefix.

An installed managed default route stays active when the node temporarily loses contact with its roots. The node must be online to install missing default routes. Disabling `allowDefault` or leaving the network still removes its managed defaults. [ZeroTier One 1.16.2 managed route synchronization](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L3190)

When withdrawing a managed route, the daemon releases ownership once Linux reports that its route is gone. An administrator can take over that route by replacing it with a different routing protocol before the withdrawal.

RustTier periodically restores missing assigned addresses on its TAP. It removes managed addresses by address and prefix, and enables IPv4 secondary address promotion on the TAP when the kernel allows it. [Linux `promote_secondaries`](https://docs.kernel.org/networking/ip-sysctl.html)

To migrate a local ZeroTier One state directory, stop the original daemon and start `rusttier-one --state-dir <directory>`. RustTier checks whether the directory's PID identifies a running ZeroTier One process using that directory. The daemon uses the existing node identity, peer cache, network memberships, and local network settings. Saved network and Moon IDs can use either letter case. RustTier reads the lowercase filename first and removes all variants when leaving the network or deorbiting the Moon. Updates to a network's local policy use the lowercase filename for compatibility with ZeroTier One. On Linux, the daemon reads `devicemap` each time it creates a TAP and uses the original client's stable `zt…` names if the mapping is unavailable or the requested name is occupied. [ZeroTier network state files](https://docs.zerotier.com/config/#configuration-files)

At startup and once per hour, `rusttier-one` removes regular peer cache files in `peers.d` that have gone more than 30 days without modification. It recognizes the `<node-id>.peer` name and the older RustTier name without an extension. [ZeroTier One 1.16.2 peer cache maintenance](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1434)

RustTier reads saved network, peer, Moon, and Planet data only up to the native buffer size, matching the original daemon's cache reads. The native parsers still validate the data. An oversized private identity file stops startup and stays on disk for recovery.

On startup, RustTier rebuilds a missing, truncated, or stale `identity.public` from the validated local private identity. An unreadable public copy is treated as a cache miss. The daemon logs an error if the public copy cannot be written and starts with the validated key. A malformed `identity.secret`, a file containing only a public key, or a mismatched key pair causes a startup error that names the identity file.

The daemon logs unreadable caches and falls back to the core's normal recovery. It can request fresh network configuration even if the service account cannot read the old cache file. Failed peer or Planet cache writes are logged while the daemon continues to run with its in-memory state. State reads require regular files and can follow links to regular files.

Set `settings.multicoreEnabled` to `true` in `local.conf` to run TAP I/O on a separate Rust thread pool. `settings.concurrency` sets the worker and per-interface queue count. It defaults to two when at least four CPUs are available, and one otherwise. With `settings.cpuPinningEnabled` set to `true`, the workers pin to distinct CPUs from the process's allowed CPU mask. The native node retains its dedicated owner thread. [Linux multiqueue TUN/TAP](https://docs.kernel.org/networking/tuntap.html#multiqueue-tuntap-interface)

If public UDP traffic is unavailable for 60 seconds, the daemon can send IPv4 underlay packets through a TCP relay while continuing to try UDP. It switches back when public UDP traffic returns. Set `settings.allowTcpFallbackRelay` to `false` in the state directory's `local.conf` to disable fallback. Use `settings.tcpFallbackRelay` with an `IP/port` endpoint to select a relay, or set `settings.forceTcpRelay` to `true` to use TCP only. The relay uses ZeroTier's framed transport, and the protocol core still authenticates and encrypts overlay traffic. [ZeroTier TCP relay configuration](https://docs.zerotier.com/relay/)

By default the daemon opens an auxiliary UDP port for additional direct paths and a separate UDP port for router mappings. It tries NAT-PMP on the physical IPv4 gateway, then UPnP IGD. It advertises the assigned endpoint to peers, renews it, and requests removal at shutdown or when the mapping is disabled. In `local.conf`, set `settings.allowSecondaryPort` or `settings.portMappingEnabled` to `false` to disable the corresponding port. Set `settings.secondaryPort` or `settings.tertiaryPort` to choose its number. These settings reload while the daemon is running. If a requested port is busy, the daemon keeps sockets allowed by the current interface policy and retries. `--port` overrides `settings.primaryPort` at startup. In `rusttier-cli info --json`, `config.settings.listeningOn` lists bound endpoints and `portMappedAddress` shows the current mapping. [ZeroTier local configuration](https://docs.zerotier.com/config/)

Management writes merge into the current global or per-network settings file and return HTTP 409 if a file edit is detected before publishing the update. To guarantee ordering, coordinate direct file edits with management writes. The global settings API returns HTTP 413 if its serialized output would exceed the 4 MiB read limit.

The per-network settings API also returns HTTP 413 if its serialized output would exceed the 256 KiB read limit. Before handing a state directory back to ZeroTier One 1.16.2, check long per-network policies. Its reader can truncate values beyond 1,023 bytes and skip fields at the end of large files. Verify each policy on the stock daemon as part of the handover. Keep the daemon state directory on a local filesystem. Discovery of legacy filename aliases relies on local directory notifications.

For UPnP gateways that only support permanent leases, RustTier tries another external port when the first is occupied. The daemon rechecks ownership when renewing a permanent mapping. If shutdown interrupts a request, the daemon keeps its recovery record in `upnp-mappings.json` and checks ownership when it rediscovers the same gateway. If that file is full, new gateway records go in separate files under `upnp-mappings.d`. Preserve both locations when migrating state. Each gateway has a spare registration slot above the previous history limit, so a full history can be checked independently of the current lease. Delayed mappings are checked while either UPnP or NAT-PMP serves the active endpoint.

The daemon tries a new automatically assigned secondary UDP port after two minutes offline. A pause that overruns the interface poll makes a previously offline node retry immediately. A node that was online before the pause keeps its secondary port for another two minutes of offline recovery so existing peers can keep using that endpoint. The daemon opens the replacement before retiring the old sockets and keeps the mapping port and manually configured ports. [ZeroTier One 1.16.2 auxiliary port recovery](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1346)

After a detected pause or suspend, automatic TCP fallback gives UDP another 60 seconds to recover. Forced relay can carry traffic as soon as the daemon resumes. [ZeroTier One 1.16.2 fallback timing](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L3989)

Use `settings.bind` in `local.conf` to select local underlay addresses and `settings.interfacePrefixBlacklist` to exclude interface names by prefix. Both bare IP addresses and ZeroTier's `IP/port` form select an address for the configured daemon ports. A concrete `--bind` overrides the address list. A `physical` entry with `"blacklist": true` excludes a CIDR from binding and underlay traffic. Under `virtual`, use a peer's ten-digit node ID and set `blacklist` to exclude direct paths for that peer or `try` to supply numeric `IP/port` hints for a known peer that has no active direct path. When embedding the node, implement the nonblocking `WireTransport::allow_path` and `path_hint` hooks to supply your own policy. [ZeroTier local configuration](https://docs.zerotier.com/config/#local-configuration-options)

Linux link and address notifications trigger UDP rebinding when a physical interface or address is removed. The daemon retires the affected socket IDs even when Linux reuses the same interface name, address, and index. Once sockets of the affected address family are available again, the core probes the previously known direct endpoints. Periodic discovery also runs as a fallback. [ZeroTier One 1.16.2 interface recreation report](https://github.com/zerotier/ZeroTierOne/issues/2622)

When a live blacklist edit excludes an established direct path, the daemon retires that path from peer and bond selection. Clearing the exclusion lets the node probe the endpoint again without replacing the local UDP socket. Embedded hosts can call `NodeHandle::update_wire_endpoints` after changing their `allow_path` policy.

Physical peer path checks exclude endpoints inside the daemon's TAP prefixes, including manually assigned addresses. The daemon refreshes the prefixes while the TAP is running. [ZeroTier One 1.16.2 path checks](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L4073)

Automatic underlay discovery uses the upstream address scopes and skips temporary IPv6 addresses when Linux exposes the address flags. An explicit `settings.bind` entry or `--bind` can opt into a specific temporary address. The management API stays available while a configured address is missing or waiting for duplicate address detection, and the daemon binds the address once it becomes usable. [ZeroTier One 1.16.2 interface discovery](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/Binder.hpp#L223)

A `physical` entry may also set `mtu` to bound ZeroTier's UDP payload size for its CIDR. Zero uses the native default. For legacy trusted networks, a nonzero `trustedPathId` disables ZeroTier encryption and authentication on the matched path. Both peers need the same ID on that physical network. The legacy `trustedpaths` state file uses hexadecimal IDs followed by an IP prefix. `local.conf` accepts decimal IDs and overrides entries for the same prefix when it supplies a nonzero ID. The daemon reloads both files while running. Embedded hosts can set or remove individual entries through `NodeHandle::set_physical_path` or replace the table with `NodeHandle::configure_local`. [ZeroTier trusted paths](https://docs.zerotier.com/config/#trustedpathid)

Set `settings.defaultBondingPolicy` in `local.conf` to `active-backup`, `broadcast`, `balance-rr`, `balance-xor`, or `balance-aware` to enable the native multipath engine for direct peers. The default is `none`. Enabling bonding disables TCP fallback. Use `rusttier-cli peer <node-id>` to inspect the policy and link state. Embedded hosts can implement `WireTransport::socket_info` and call `NodeHandle::set_bonding_policy` to change the policy. [ZeroTier multipath](https://docs.zerotier.com/multipath/)

Direct HELLOs keep their handshake in one UDP packet and rotate optional Moon announcements independently for each path when space is limited. Direct path announcements and QoS measurements are split into batches sized for the path. Broadcast bonds use the same fragment boundaries on every eligible link that can carry the packet within the protocol's fragment limit. This lets the receiver combine fragments from different links. A ZeroTier One 1.16.2 receiver can deliver a second complete UDP datagram when both full sets of fragments arrive separately.

Define named profiles under `settings.policies`. Select one with `defaultBondingPolicy` or override it for a ten-digit node ID under `peerSpecificBonds`. Use `none` to opt a peer out of bonding. With only peer opt-outs configured, TCP fallback remains available. A profile can set `failoverInterval`, `upDelay`, `downDelay`, `linkSelectMethod`, `packetsPerLink`, and `linkQuality`. Use `links` to specify the participating interfaces and their primary or spare mode, failover order, capacity, IP family preference, and MTU. Embedded hosts use `NodeHandle::configure_bonding` for the same settings.

```json
{
  "settings": {
    "defaultBondingPolicy": "active-backup",
    "policies": {
      "fast-failover": {
        "basePolicy": "active-backup",
        "failoverInterval": 1500,
        "links": {
          "eth0": { "mode": "primary", "failoverTo": "wlan0" },
          "wlan0": { "mode": "spare" }
        }
      }
    },
    "peerSpecificBonds": { "123456789a": "fast-failover" }
  }
}
```

Use `rusttier-cli bond list` and `rusttier-cli bond show <node-id>` to inspect established bonds and their link metrics. Use `rusttier-cli bond rotate <node-id>` to advance an active-backup bond to the next available link. Use `rusttier-cli bond setmtu <mtu> <interface> <remote-ip>` to update the underlay MTU of current bonded paths matching that local interface and remote IP. The daemon also serves the pinned upstream CLI's bond API.

In peer JSON, `isBonded` is a boolean. Established bonds include link counts and path metrics, with `bonded` and `eligible` represented as the integers 0 and 1.

Bond commands use the ZeroTier text tables and acknowledgements. A rejected bond API request returns exit status `1`. An MTU diagnostic includes the server's reason, such as a missing path or a value outside the supported range. Pass `--json` for a structured successful response.

Linux split DNS is a RustTier extension. The per-network `allowDNS` setting defaults to `false`. Run `rusttier-cli set <network-id> allowDNS=true` to apply the controller's DNS servers and routing-only domain through `systemd-resolved`. The daemon periodically verifies and restores these per-link settings. The resolver must be in the same network namespace, and the daemon needs permission to inspect its `/proc/<pid>/ns/net` and configure the link. [systemd-resolved D-Bus API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html)

Stock ZeroTier One 1.16.2 on Linux accepts the same `allowDNS` setting and exposes the controller configuration through its API. Its Linux TAP logs a warning when asked to configure DNS, leaving the host responsible for resolver settings. Applications on either client can reach peers by their overlay IPs and query a DNS server directly over the overlay, including with `allowDNS=false`. [ZeroTier One 1.16.2 Linux TAP](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/LinuxEthernetTap.hpp#L55-L58)

In another terminal, use the Rust CLI with the same state directory.

```sh
cargo run --bin rusttier-cli -- -D ./node-state info
cargo run --bin rusttier-cli -- -D ./node-state listnetworks --json
```

Use `rusttier-cli --help` for peer queries and membership commands. `listpeers` prints the ZeroTier text columns and appends send and receive ages to the preferred endpoint. `peers` shows the ages in separate columns with the direct or relay state. Ages are in milliseconds, and `-1` means the timestamp is unavailable. `listnetworks` includes the virtual MAC and assigned addresses. Use `-j` for the ZeroTier One JSON mode. RustTier also accepts `--json` for typed network properties, Moon state and diagnostic reports. Both `rusttier-cli` and the ZeroTier One 1.16.2 CLI can run these commands with `-D./node-state`. The HTTP API uses the `X-ZT1-Auth` header.

`rusttier-cli -v` and `rusttier-one -v` print the pinned ZeroTier One version without connecting to a daemon or opening a state directory. `--version` and `-V` report the RustTier package version.

`GET /network` and `GET /network/<id>` include the current `multicastSubscriptions` array. Each entry reports a `mac` and numeric `adi`. For IPv4 ARP groups, the ADI distinguishes subscriptions that share the broadcast MAC. Embedded hosts can read the same snapshot through `NetworkConfig::multicast_subscriptions`.

`POST /network/<id>` and `PUT /network/<id>` accept an edited network snapshot up to 2 MiB. The request joins the network and applies any Boolean values supplied for `allowManaged`, `allowGlobal`, `allowDefault`, and `allowDNS`. Other fields are ignored.

Use `-H <ip>` to select an IPv4 or IPv6 management address, `-p <port>` to override the port, and `-T <token>` to override `authtoken.secret`. The switches also accept attached values such as `-H::1` and `-p9993`. A path such as `/config` or `/metrics` in place of a named command issues a GET and writes the response body directly to stdout. [ZeroTier CLI reference](https://docs.zerotier.com/cli/)

If the daemon rejects `join`, `leave`, `set`, `orbit`, or `deorbit`, the CLI writes the HTTP status, command, and response body to stdout and exits with status `1`.

For raw API paths, HTTP 200 writes the body and exits successfully. HTTP errors write `<status> <path> <body>` to stdout and return exit code 1. A transport failure uses status `0` and a diagnostic in place of the body. Missing or unreadable port and token settings return exit code 2 with a message on stderr.

For delegated CLI access on Linux, store the copied management token in `~/.zeroTierOneAuthToken` with mode 0600. `rusttier-cli` uses it when the state directory's `authtoken.secret` is empty, missing, or inaccessible. The selected daemon's port file must still be readable unless `-p` supplies its port. [ZeroTier One 1.16.2 CLI manual](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/doc/zerotier-cli.1.md)

Use `rusttier-cli get <network-id> ip`, `ip4`, `ip6`, `ip6plane`, or `ip6prefix` to select assigned addresses. Text output uses one result per line and JSON output returns an array. Use either `set <network-id> allowManaged=false` or `set <network-id> allowManaged false` to change a network setting. The Rust CLI also accepts `listbonds`, `bond <node-id> show`, and `bond <node-id> rotate`.

Network property queries print booleans as `0` or `1` in text mode. Pass `--json` to get the typed value, including structured properties such as `assignedAddresses` and `routes`.

Run `rusttier-cli -D ./node-state dump` to write `zerotier_dump.txt` in the current directory. Add `--output <path>` to select a file, or `--json` to print JSON to stdout. JSON can also be saved with `--output`. The report includes status, networks and peers from the selected daemon, configuration from the selected state directory, and interface addresses, MACs and MTUs from the machine running the CLI. Report files created by the Rust CLI use mode 0600.

The authenticated `GET /config` endpoint returns the accepted `local.conf` configuration. Send a JSON object up to 2 MiB to `POST /config/settings` or `PUT /config/settings` to replace the specified keys under `settings`. The daemon checks for changes once per second and reloads UDP bind addresses, auxiliary ports, port mapping, TCP relay, interface filters, physical and per-peer path policies, bonding profiles and assignments, management CIDRs, `encryptedHelloEnabled`, `lowBandwidthMode`, and `enableMetrics`. Peers with an unchanged bonding policy keep their current bond. An invalid edit leaves the previous configuration active. Restart to apply changes to the primary UDP and management TCP port, TAP worker settings, and `enableWebServer`. `GET /status` includes the effective transport settings, peer-observed UDP endpoints, and the signed planet's ID and timestamp. `GET /health` reports whether the node is online and its version without requiring an API token.

An absent or zero-byte `local.conf` uses defaults at startup and preserves the last accepted configuration while the daemon is running. Write `{}` to reset the live settings to their defaults. Client switches read by the original daemon as booleans also accept legacy JSON numbers and strings such as `0`, `1`, `"False"`, and `"True"`. The configuration API preserves the original JSON values. [Upstream config reader](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1554) · [Upstream boolean parser](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/OSUtils.cpp#L525)

Port settings, physical path MTUs, TAP concurrency, and numeric bonding settings accept decimal strings as well as JSON numbers. For example, `"secondaryPort": "10993"` selects UDP port 10993. Bonding quality limits and weights also accept quoted decimals. Normal range and profile validation applies, and the configuration API keeps the original representation. [Upstream numeric parser](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/OSUtils.cpp#L469)

Set `settings.enableWebServer` to `true` and restart to serve files from the state directory's `app/` directory at `/app/`. RustTier creates the directory if needed. A single-page app placed at `app/<name>/index.html` handles extensionless routes under `/app/<name>/`. Only regular files reached without symbolic links are served. The HTTP listener's source restrictions apply to app requests. App files are readable without a token, and management endpoints retain their token requirements. [ZeroTier One 1.16.2 web server](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1778)

Management clients can pass `?jsonp=dashboard.ready` to receive JSON API responses as JavaScript callback invocations. Callback names use dot-separated ASCII identifiers with letters, digits, underscores, or dollar signs. An identifier starts with a letter, underscore, or dollar sign. The usual authentication applies, and successful Prometheus scrapes retain their text format. [ZeroTier One 1.16.2 response formatter](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1759)

Set `settings.allowManagementFrom` to an array of IPv4 or IPv6 CIDRs to allow management from those source networks. A bare IP authorizes that single address. The daemon reconfigures each address family's listener while running and checks the current source rules on every request, including requests on existing HTTP connections. Management and metrics endpoints still require their respective tokens. Set `allowManagementFrom` to `null` or `[]` to return to loopback listeners. If a new listener cannot bind, the daemon attempts to restore the previous listener and retries while enforcing the new source rules. If the IPv6 loopback port is busy at startup, the daemon keeps IPv4 management available while retrying the IPv6 listener. [ZeroTier client configuration](https://docs.zerotier.com/config/#local-configuration-options)

Set `settings.enableMetrics` to `true` in `local.conf` to export Prometheus client metrics. `GET /metrics` serves the snapshot from `metrics.prom`, which the daemon updates every five seconds in its state directory with mode 0600. Use `Authorization: Bearer <token>` with the value in `metricstoken.secret` to scrape the endpoint. The metrics token is scoped to `/metrics`. Metrics cover packet types and errors, network and peer activity, and bytes sent and received over UDP and TCP. [ZeroTier metrics tutorial](https://docs.zerotier.com/metrics-monitoring/)

If `rusttier-cli listnetworks` shows `AUTHENTICATION_REQUIRED`, open the displayed login URL in a browser on the machine running the daemon. The authenticated network API also reports `ssoEnabled`, `authenticationURL`, and `authenticationExpiryTime`. For OIDC, the daemon starts a browser login through a one-time callback at `http://localhost:9993/sso` and renews authorization when the provider supplies a refresh token. If the daemon uses a custom HTTP port, register the corresponding callback URL with the provider. The node requests fresh network configuration once the authorization service accepts the verified ID token. [ZeroTier SSO documentation](https://docs.zerotier.com/sso/)

Place `sso-auth.template.html` in the state directory to customize the browser's `/sso` result page. The template receives the hexadecimal `networkId`, the boolean `isError`, and the human-readable `messageText`. Use `exists("networkId")` to check whether the callback matched a login or `default(networkId, "")` to supply a fallback value. Templates support HTML-escaped variable interpolation and Jinja conditionals, including Inja's `else if` and `##` line statements. The daemon reads the template for each callback and uses the built-in page if the file is unavailable or cannot be rendered. [ZeroTier One 1.16.2 callback handler](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L2496)

Embedded hosts can use the `rusttier-oidc` crate with the version 1 challenge from `NetworkConfig::sso`. The host supplies its browser callback and can request updated network configuration through `NodeHandle::request_network_configuration` after a login or refresh.

Use `rusttier-cli listmoons` to inspect loaded Moon definitions, `rusttier-cli orbit <world-id> <seed-id>` to request a definition from a seed, or `rusttier-cli deorbit <world-id>` to remove it. With a signed `.moon` file already under `moons.d`, `rusttier-cli orbit <world-id>` loads it directly. The upstream CLI can use the same local Moon API.

`moon`, `orbit`, and `deorbit` accept the zero-padded IDs printed by `listmoons` when managing an original ZeroTier daemon. After a seeded `orbit`, use `--json` to see whether the signed definition is still pending.

Embedded hosts can read the ID of a binary `.moon` with `rusttier::moon_id` and save an approved trust anchor through `NodeHandle::install_moon`. Then call `NodeHandle::orbit` with that ID and no seed to activate it. Reimporting an anchor keeps the existing definition and any updates authenticated by the core. Call `NodeHandle::deorbit` before replacing an approved anchor. It also removes definitions saved before orbiting.

Use `rusttier-idtool generate <secret-file> [public-file]` to create a ZeroTier identity. With both paths supplied, an optional third argument selects a hexadecimal node-address prefix. The tool creates private files and keeps any existing files at the requested paths intact. `validate` checks the key and address, `getpublic` exports the public identity, and `sign` and `verify` use ZeroTier-compatible signatures. `verify` accepts a hexadecimal signature directly or a path to a file containing it. Embedded hosts can use the same operations through `rusttier::Identity`. [ZeroTier identity format](https://docs.zerotier.com/protocol/#addressing)

Use `rusttier-idtool initmoon identity.public` to print a Moon template containing its signing secret. Set `umask 077` before redirecting it to a file. Edit the root's `stableEndpoints` with numeric `IP/port` entries, then run `rusttier-idtool genmoon moon.json`. Install the resulting `<world-id>.moon` in `moons.d`. The command also signs definitions with `worldType` set to `planet`. The same operations are available to embedded hosts through `WorldSigningKey` and `sign_world`.

To bootstrap a private Planet, set `worldType` to `planet` and install the signed output as `planet` in the state directory of the root and each client before startup. A subsequent revision keeps the same world ID and uses a newer timestamp. Sign it with the key named by the previous revision's `updatesMustBeSignedBy`. To rotate that key, put the next public key in the new revision while signing it with the currently trusted key.

Run `unshare -Urn cargo test -p rusttier-daemon kernel_ -- --ignored --test-threads=1` on a Linux system with `ip` and access to `/dev/net/tun` to verify TAP creation, address configuration, managed routing, underlay egress with a default route, and cleanup in a private network namespace.

After building the workspace, run `sh tests/linux-dns.sh` to test a DNS lookup, DNS policy recovery, and TAP cleanup with an isolated `systemd-resolved`. The test also needs `dbus-daemon`, `busctl`, `ip`, and `getsubids` with subordinate UID/GID mappings when run as an unprivileged user.

Run `tests/linux-interop.py` with `--dns-controller /path/to/test-controller` to verify DNS over the overlay and signed split DNS configuration. The test queries the original peer's IPv4 and IPv6 DNS servers directly with `allowDNS=false`, then verifies the RustTier resolver's routing-only domain and clears it on signed withdrawal and leave. It also probes IPv6 UDP across a live MTU change and reports socket errors with local routing information. The acceptance suite runs this on both underlay families.

### Interoperability test

Run the full Linux client suite with the SSO-enabled ZeroTier One 1.16.2 executable, its pinned source archive, and the upstream TCP proxy. Extract the archive and run `make -C /path/to/extracted-source/tcp-proxy` to build the proxy executable. [Pinned source archive](vendor/zerotier-one/UPSTREAM.md)

```sh
python3 tests/client-suite.py \
  --upstream /path/to/zerotier-one \
  --source-archive /path/to/zerotier-one-1.16.2.tar.gz \
  --tcp-proxy /path/to/tcp-proxy \
  --daemon-user nobody
```

The suite builds the Rust binaries, TUN example, and signed controller fixture. It checks the Rust API docs and runs the Rust and upstream tests, Vault and split DNS fixtures, and the interoperability scenarios below. It runs the signed membership, route update, bridging, SSO, and live TUN scenarios on both IPv4 and IPv6 underlays. Each invocation writes command output and a tab-separated result summary under `target/client-suite`. Use `--jobs` to set test concurrency, `--offline` to use a populated Cargo cache, and `--logs` to select a log directory.

The full suite needs the Rust and C++ build tools, Linux user, network, and mount namespaces, `/dev/net/tun`, Python 3, `ip`, `tc` with `netem`, `ping`, `nft`, `ss`, `sysctl`, `taskset`, `mount`, `umount`, `mountpoint`, OpenSSL, and the split DNS tools above. Select an existing non-root account for `--daemon-user`. An unprivileged launcher needs subordinate UID and GID mappings for that account.

To run only the baseline scenario, build the Rust binaries and supply a ZeroTier One 1.16.2 executable. The baseline requires Python 3, `ip`, `ping`, `unshare`, `nsenter`, and `/dev/net/tun`.

```sh
cargo build --workspace
python3 tests/linux-interop.py --upstream /path/to/zerotier-one
python3 tests/linux-interop.py --upstream /path/to/zerotier-one --underlay-family 6
```

The test creates a signed Moon and two clients in private Linux network namespaces. It checks both peers' preferred underlay paths, sends IPv4 and IPv6 ICMP, TCP, and UDP multicast through their TAP interfaces, toggles a network policy with both CLIs, and checks that leaving the network removes both interfaces. It also compares Moon definitions through the Rust and upstream CLIs, removes and reloads the cached definition, and fetches the original signed bytes from the seed. The namespaces have no route to the host's external networks.

Run `sh tests/linux-legacy-tun.sh --upstream /path/to/zerotier-one` to repeat the baseline with only `/dev/tun` exposed in a private mount namespace.

Run `python3 tests/idtool-interop.py --upstream /path/to/zerotier-one` to cross-validate identities, signatures, and Moon and Planet templates. Pass `--rusttier-idtool target/debug/rusttier-idtool` to the Linux interop test to generate its Moon identity and signed definition with RustTier.

Pass `--exit-node` to also test IPv4 and IPv6 TCP forwarding through the upstream client. This case needs `sysctl`, restores a cached test network with managed default routes, and reaches a TCP server in a third private namespace. The IPv4 exit uses a separate managed on-link route to reach its gateway. The test verifies route cleanup after disabling `allowDefault` and after leaving the network.

Run with `--managed-route-updates /tmp/rusttier-test-controller` to exercise signed changes to routes, MTU, and assigned addresses on one Linux TAP. The test keeps IPv4 and IPv6 TCP sessions open while the MTU and next hops change, deletes routes from Linux to check recovery, and verifies that controller updates preserve manually installed addresses and fallback routes. Add `--underlay-family 6` to repeat it over IPv6 UDP. [Fixture build script](tests/build-sso-controller.sh)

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

Run it with `--bonding` to test an active-backup bond against the original client. It inspects and rotates the two links with both CLIs, checks emitted UDP datagram sizes after each MTU change, then disconnects the preferred interface and sends IPv4 and IPv6 traffic over the surviving link.

Run it with `--bonding-custom` to test a named default profile and a peer-specific override against two original clients. It captures 7-packet stripes on both default links and checks failover timing, link capacity and MTU, and traffic over the configured spare link.

Run it with `--bonding-reload` to blacklist a primary path, update a profile, replace a peer's policy, and disable and re-enable bonding while established IPv4 and IPv6 TCP connections carry traffic. It measures the new wire MTU and checks that an unchanged peer retains a manual MTU override. Add `--underlay-family 6` to either scenario to test the same behavior on IPv6 physical links.

Run it with `--bonding-policy broadcast`, `--bonding-policy balance-rr`, `--bonding-policy balance-xor`, or `--bonding-policy balance-aware` to check how each policy sends UDP traffic on two physical links. The test compares on-wire packet IDs for broadcast, counts round-robin bursts, verifies per-flow link selection for both balancing policies, and repeats the traffic after taking one interface down.

Add `--underlay-family 6` to `--bonding` or `--bonding-policy` to run the same checks on IPv6 physical links.

Run with `--bonding-ip-preference` to verify `ipvPref` on a dual-stack primary link. The test checks both preferred-family orders and both single-family settings, then verifies that `0` admits both paths. It removes and restores the preferred address in each direction and verifies the selected underlay with packet capture while keeping IPv4 and IPv6 overlay TCP sessions open.

Run it with `--bonding-quality` to test latency-based migration with both links up. This case needs `tc` and the Linux `netem` queue discipline. It adds delay to one link, checks established and new UDP flows on the other, then removes the delay and verifies that the recovered link carries new flows again.

Run it with `--bonding-loss` to drop alternate round-trip probes on one link using `nft`. The test counts both dropped and forwarded probes and captures data on both eligible links to check migration and recovery. The `packetLossRatio` field for a `balance-aware` path represents the fraction of recent round-trip probes that timed out. The policy uses it for the configured `linkQuality.plr_max` threshold.

Add `--underlay-family 6` to `--bonding-quality` or `--bonding-loss` to test the same migration and recovery over IPv6 physical links with IPv6 overlay flows.

Run it with `--diagnostics` to check the original CLI's diagnostic export from the Rust daemon and the Rust CLI's export from the original daemon. It verifies configured and effective status, peer-observed UDP addresses, and the physical and virtual interfaces. Use `--underlay-family 6` for IPv6.

Pass `--multicore` to check two real TAP queues, worker affinity on the CPUs granted by `taskset`, and queue cleanup after leaving the network. This case needs at least three available CPUs.

Pass `--state-migration` to hand the original daemon's state to RustTier and then switch back. The test checks the identity, saved memberships, Moon definition, managed address policy, and changes to `devicemap` made while the daemons are running. It checks canonical TAP naming when the mapped name is occupied or the file is unavailable. RustTier loads linked state and saves a new IPv6 membership and the updated policy. It also leaves a network restored from uppercase filenames, checks that its membership stays removed after restart, and verifies that an explicit rejoin uses the default policy. The original daemon restores the new membership and updated policy and exchanges TCP traffic on the existing IPv4 network and the new IPv6 network.

Pass `--daemon-lifecycle` to check both daemons' `-q` and `-i` entry points and background launch. The test verifies readiness, automatic selection of a shared UDP and TCP port, fixed-port conflicts, PID and port discovery, exclusive state ownership, recovery after a forced exit, Unix signals, and cleanup of a stalled management request and a real TAP.

After building the workspace, run `python3 tests/vault-identity.py` to exercise identity migration and restart against a KV v1 fixture on private loopback. It also checks failed writes, conflicting identities, oversized local identity files, local fallback, and credential redaction.

Add `--openbao /path/to/bao` to the full suite to also verify migration, read-only credentials, and restart recovery against a real OpenBao server. Run `python3 tests/vault-identity.py --openbao /path/to/bao` for this case alone. It starts an in-memory server on private loopback and exercises KV v1 and the default `cubbyhole/zerotier` path. [OpenBao dev server](https://openbao.org/docs/concepts/dev-server/)

Pass `--daemon-user <account>` to verify explicit and automatic account selection, the `-U` override, retained network capabilities, TAP traffic with the original client, and state across daemon restarts. Use an existing non-root account. An unprivileged test launcher needs `getsubids` and subordinate UID/GID ranges that can map the account's IDs in the test namespace.

Run it with `--config-api` to verify health, authenticated configuration updates, and network connectivity after restarting both daemons. The test saves a settings update with 512 peer bonding assignments. The Rust daemon also retries a live port update after the conflicting socket closes.

Run it with `--local-reload` to apply file and API changes during a running session. It checks UDP socket changes, on-wire MTU changes and removal, metrics toggling, and rejection of invalid files while the virtual network remains joined.

Run it with `--underlay-reconnect` to remove and restore a physical address, recreate a link with the same Linux index, and reconnect after a period with no local UDP socket. It verifies that the original peer returns to a direct path and an open TCP session can still exchange data. Repeat with `--underlay-family 6`.

Run it with `--underlay-addresses --underlay-family 6` to compare automatic discovery on an interface with a kernel-generated IPv6 temporary address and a reserved IPv4 address. The test also starts both clients before their configured bind addresses exist and adds those addresses while they are running.

Run it with `--secondary-recovery` to pause and resume offline nodes in an isolated LAN. It compares automatic secondary UDP port replacement, checks that the old sockets are released, and verifies that RustTier keeps a manually configured port across a second pause.

Run it with `--management-api` to check both loopback listeners, remote source restrictions, and management and metrics token permissions. It verifies live listener changes, recovery from a bind conflict, and revocation on an existing HTTP connection. It also checks both CLIs' explicit connection switches and raw JSON and JSONP responses. Repeat with `--underlay-family 6` to exercise remote IPv6 connections.

Run it with `--web-app` to compare opt-in app hosting against the original daemon. It checks loopback IPv4 and IPv6, redirects and app fallback, asset types and byte ranges, and remote source restrictions.

Run it with `--metrics` to verify Prometheus metric families, byte counters under live traffic, and read-only metrics tokens against both daemons. The `--tcp-relay` test also verifies that TCP relay bytes are counted separately.

Build `sh tests/build-sso-controller.sh /tmp/rusttier-sso-controller` and pass the path via `--sso-controller` to test both clients against a fixture that sends legacy browser and version 1 OIDC challenges over the ZeroTier wire protocol.

Pass the fixture via `--private-controller` to test signed private memberships against the original client. A live flow rule blocks IPv4 datagrams in both directions while IPv6 continues on the same TAP, and a later revision restores IPv4. The scenario also checks that denial during outbound traffic removes the TAP and that reauthorization restores both address families, the local network policy, and the node identity.

Pass the same fixture via `--bridge-controller` to test a Linux bridge to a LAN host in a separate namespace. The original client resolves the host's MAC with ARP and NDP and exchanges IPv4 and IPv6 TCP. The fixture toggles signed bridge permission while both members stay joined.

Run with `--sso-template` and use the SSO-enabled original package as `--upstream` to compare custom callback error pages. The `--oidc-controller` case also checks both successful and failed callbacks with a template and the built-in fallback.

Use the same fixture with `--oidc-controller` to run the Rust daemon through HTTPS provider discovery, browser login with PKCE, controller authorization and token refresh. This scenario requires OpenSSL to issue a temporary test certificate and sign test tokens.

Run it with `--cli-compat` to compare status, peer, network, and membership text across both CLIs and daemons. It also compares unbonded peer JSON fields and types, checks address queries and copied home token discovery, compares authentication and connection errors, and confirms that both setting forms update real TAP addresses.

Run with `--adhoc` to exercise the controllerless IPv6 ad-hoc network on both clients. The test checks each client's 6plane address and ICMP traffic, opens TCP connections at both ends of the configured port range, and verifies that listeners on the adjacent ports are unreachable. Use `--underlay-family 6` to repeat the scenario over IPv6 UDP.

Run with `--planet-updates --rusttier-idtool target/debug/rusttier-idtool` to bootstrap both clients on a private Planet signed by the Rust tool. The isolated root offers a revision signed by an unannounced key, then the authorized rotation and a revision signed by the new key. The test observes the rejected update on the underlay, carries IPv4 and IPv6 TCP after rotation, and verifies that both clients restore the accepted revision while the root is stopped. Use `--underlay-family 6` to repeat it over IPv6 UDP.

## License

Original RustTier code is [Apache-2.0](LICENSE). The [vendored ZeroTier One snapshot](vendor/zerotier-one/UPSTREAM.md) retains the upstream MPL-2.0 terms and the original notices for its third-party code.
