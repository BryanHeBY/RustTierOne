# ZeroTier One source snapshot

This directory contains selected files from ZeroTier One **1.16.2**, commit [`fc5c3ec22090b5b2a0f274e863651fe9ca489bf4`](https://github.com/zerotier/ZeroTierOne/commit/fc5c3ec22090b5b2a0f274e863651fe9ca489bf4).

The [GitHub source archive for that commit](https://codeload.github.com/zerotier/ZeroTierOne/tar.gz/fc5c3ec22090b5b2a0f274e863651fe9ca489bf4) had SHA-256 `5f48e6a9492cc2a31f28f9f15e7fad5e1b4a82e95fe451464ff2b32d6bed9fa4` when imported. This snapshot contains the protocol engine, its C API, and the sources and build files needed for the Linux `core` target.

The formatter uses the layout from that archive with the C++17 mode used to compile the core. Native CI applies it to RustTier's changes and analyzes the compiled core and C API with clang-tidy. [Native checks](../../../../docs/testing.md#native-formatting-and-static-analysis)

[`tests/upstream-selftest.sh`](../../../../tests/upstream-selftest.sh) takes that archive, verifies its hash, and builds the upstream self-test against this snapshot by extracting the test source and two support headers. The test links the protocol objects directly.

The Linux `core` target uses the selected compiler flags, archiver, and `ranlib` to build a position-independent archive for Cargo's target. It enables C++ exceptions and unwind tables for the core even when the Rust host's workspace disables them for its other C++ dependencies.

For Cargo's ARMv7 target, the cross-toolchain selects the ABI and instruction baseline. The core uses its portable crypto implementation and retains peer metrics.

For Android embedding, the core honors the NDK's instruction baseline and builds position-independent objects for the application's shared library.

The Apple build uses Xcode's macOS, iPhoneOS, or iPhoneSimulator SDK to compile the same core object list and generate the C bindings for that ABI. It links with the system libc++ and uses the vendored core's CommonCrypto support. The Apple compile excludes unused-parameter diagnostics from the pinned core's callback implementations.

The Windows x64 MSVC build uses the same core object list. `ZT_RUSTTIER_STATIC` leaves the C ABI declarations undecorated so Cargo links the native archive directly. The background timer computes its minimum by value to avoid an invalid reference emitted by the MSVC optimizer for the nested upstream expression.

The core initializes complete C ABI network and peer snapshots so Rust can safely convert fixed-size strings and arrays. Network snapshots respect the multicast array's capacity and return null on allocation failure.

Inbound trusted paths require a matching nonzero trust ID. An MTU-only physical prefix continues to require the normal node authentication.

A controller denial, authentication challenge, or network-not-found response replaces the last authorized configuration with a remembered-membership marker. On restart the core restores the blocked status and requests a fresh configuration or challenge. Other cached network configurations continue to support offline startup.

Locally originated network frames retain their authorization epoch through multicast and transmit queues. Revocation, configuration replacement, and leave invalidate the old epoch without dropping queued node control packets. Network port callbacks run after releasing the network and membership table locks. Membership operations for separate network IDs also release the table lock before invoking host storage callbacks. Port callbacks for each membership are dispatched in order, and state is retired before a concurrent join can publish a replacement. A network configuration is serialized before replacing the active configuration. Rejected updates can be retried without acknowledging the failed update. A temporary host port error can retry the same configuration without rewriting it.

Node startup requires a private key in `identity.secret` and returns `ZT_RUSTTIER_RESULT_FATAL_ERROR_INVALID_IDENTITY` for an invalid saved identity. The native constructor reports invalid state without C++ exception unwinding, and the C entry point destroys any partially initialized node before returning the error. Validation derives both public key components from the private key when present. The core repairs a missing or mismatched public identity record from the validated private identity, comparing the complete record length and contents.

If a runtime component fails during startup, the core destroys the components already constructed in reverse order and frees the original allocation.

User message submission validates the node address and packet capacity before appending the payload. An empty message requires no payload pointer.

The core initializes the network SSO version and updates the authentication URL before notifying host callbacks. A fresh authentication challenge clears the previous expiration time and, for version 1, clears any earlier legacy URL.

`ZT_RustTier_queryMoons` visits borrowed snapshots of the core's loaded Moon definitions. The existing world parser, signature verification, orbit, and deorbit logic supply the data.

`ZT_RustTier_moonId` checks a complete binary Moon definition and its public root identities. An embedded host approves the initial trust anchor. Later revisions still pass the native signature checks. Deorbit deletes the saved definition even if the node has yet to load it.

The state-object comments mark paths as code so Rustdoc preserves the angle-bracket placeholders in the generated bindings.

`ZT_RustTier_addressScope` exposes the core's address-scope classification for Rust managed network policies. `ZT_RustTier_isGlobalAddress` uses the same classification for the relay policy.

`ZT_RustTier_queryTopology` provides the signed planet ID, timestamp, and the local UDP endpoints observed by peers. Rust copies the snapshot while the native callback is active.

`ZT_RustTier_requestNetworkConfiguration` asks the native node to refresh a joined network after the host completes SSO or renews its session.

`ZT_RustTier_configureLocal` updates the encrypted HELLO and low-bandwidth flags and replaces the host physical path table in one call on the node owner thread.

`ZT_RustTier_retireLocalSockets` removes paths whose underlay sockets the host has closed and probes those peers through the sockets currently available. `ZT_RustTier_refreshWirePaths` also accepts the host's available address families. It rechecks cached direct and bonded paths against the host callback and keeps retired endpoints until the host allows them and their address family is available.

`ZT_RustTier_replaceLocalInterfaceAddresses` publishes an endpoint list atomically. A strict update rejects any unsupported endpoint and keeps the previous list. Hosts can also pass all bound sockets and advertise just the supported endpoints.

The `ZT_RustTier_*Identity` functions expose owned identity handles, native formatting, validation, and signatures to the Rust tooling.

`ZT_RustTier_generateWorldKeyPair` and `ZT_RustTier_signWorld` expose the core's world signing and serialization to the Rust tooling for Moon and Planet definitions.

Local Ethernet loopback and synthesized IPv6 neighbor replies are delivered on the node owner thread after switch processing, before the caller releases its frame buffer or callback context.

`ZT_RustTier_exportMetrics` serializes the existing process-wide client metric registry in the Prometheus text format and uses byte counts supplied by the host that owns the underlay sockets.

Peer path expiry uses the same freshness rule as direct path selection. The exported last receive time tracks packets independently of path redirects and reprobes. Path count metrics identify the local node as well as its remote peer.

The protocol core leaves metrics file output to the host. It omits the native `SaveToFile` instance, which would otherwise start a thread during static initialization before the Rust daemon switches to its service credentials.

Direct HELLO and ECHO probes consult the existing host path-check callback. Endpoint hints also pass the core's normal path checks before probing.

`ZT_RustTier_setBondingPolicy` configures the standard native multipath policies and supplies a callback for mapping host socket IDs to interface names and ports. Each node owns its bond registry, configuration, and link state.

`ZT_RustTier_bondDetails`, `ZT_RustTier_rotateBond`, and `ZT_RustTier_setBondMtu` expose the native engine's bond settings, active-backup link rotation, and per-path MTU controls to the Rust management layer. Path MTU matching compares IP addresses independently of their text representation.

`ZT_RustTier_configureBonding` installs or replaces named profiles, interface definitions, and peer selections for one node. It retains authenticated paths while rebuilding affected bonds and keeps the link and flow state of unchanged bonds. The engine copies packet striping parameters into each bond, applies interface admission rules on broadcast and fallback paths, and can select a configured spare when a primary is unavailable.

Round-robin counts the first packet after a link rotation and excludes peer status queries from the stripe counter. Adaptive balancing treats default link capacities equally and retains a usable candidate before quality observations arrive. Balancing policies rebuild their path tables when a local socket is removed, and existing flows move to a surviving link. A peer without bonding enabled can keep a link eligible through ordinary traffic and keepalives.

Adaptive balancing keeps a degraded path out of flow selection while it exceeds its quality limits. It uses direct authenticated ECHO replies to refresh latency on idle paths, so a path can return to service once it recovers.

Direct path advertisements and bond QoS measurements fit the active path MTU. The sender paces pages across the existing receive windows. Path announcements rotate through the local endpoint list, and pending QoS samples remain eligible until sent or expired. The gap between full QoS bursts accounts for legacy peers with different failover settings, using the 16-bit measurement horizon as the compatibility floor.

Adaptive paths sample ECHO round trips on both active and idle links. Successful replies and timeouts populate a bounded loss window for `packetLossRatio` and `plr_max`. The sample buffer uses its recorded entries for the mean and sample variance, including partial and wrapped windows.

`per_max` uses decoding failures on authenticated packets. MAC failures still count in peer diagnostics. Background ping, update, and configuration-refresh timers read the same `lowBandwidthMode` option exposed through the C ABI.

RustTier's peer credential queries check the active network and known peer before requesting a refresh. The refresh uses the core's existing, rate-limited membership request; it does not grant authorization or replace the credential verifier. The Rust host uses current verified membership when selecting a speed-test network and uses signed address ownership for public networks.

RustTier selects the longest matching positive physical MTU in `Topology::getOutboundPathInfo`. The first matching rule still selects trust, even with a zero trust ID. Bond link limits still constrain the resulting budget. The internal `ZT_RustTier_sendMoonSpeedMessageStatus` reports an authenticated oversize direct message separately from a blocked send. The previous boolean entry point still returns success only for an admitted message. No native packet format changes are required.

`ZT_RustTier_setOwnedIpIngress`, the `ZT_RustTier_*OwnedIp*` permit helpers, and `ZT_RustTier_sendServiceReply` expose authenticated IPv4 owned-IP ingress and reverse-mapped reply submission for hosted single-TUN runtimes. Permits are scoped to a node lifetime flag, the network's frame/flow epochs, and a nonblocking shared-mutex gate invalidated on network configuration replacement, failure, revocation, membership eviction, or teardown.

See [LICENSE.txt](LICENSE.txt) for the upstream license boundary and [LICENSE-MPL.txt](LICENSE-MPL.txt) for the core. Files under `ext/` retain their original terms and notices.
