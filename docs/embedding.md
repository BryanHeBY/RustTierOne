# Embedding RustTier

Use the `rusttier` crate to host a ZeroTier node in your own process. See [architecture](architecture.md) for the responsibilities of the Rust host and the native core.

For the upstream core API and libzt, see [porting a ZeroTier host to RustTier](zerotier-compatibility.md).

## Node, transport, and state

The `rusttier` crate provides a single-owner native node and an async `NodeRuntime`. The caller supplies a `WireTransport` and a state store. A `FramePort` delivers Ethernet frames and network configuration updates for a joined network.

`UdpTransport` applies the core's IPv4 TTL and IPv6 hop limit to individual UDP datagrams. A host that selects among its own Tokio sockets can call `OutgoingPacket::send_udp` after selecting the socket.

Use `NodeRuntime` with an async application that owns its sockets and storage. The synchronous `Node` and `Host` interfaces let an application drive the core directly when it owns the event loop. The [SDK crate docs](../crates/rusttier/src/lib.rs) show how to start and shut down a node.

## Rust SDK archives

Tagged GitHub releases include the Cargo source archives for `rusttier`,
`rusttier-sys`, `rusttier-linux`, and `rusttier-macos`. CI packages them
with Cargo and checks the source revision before they enter the release
checksum list. The `rusttier-sys` archive bundles the pinned native core
and its notices. Build it with the platform's C++ toolchain and libclang.

Use `rusttier` for the node runtime on macOS and iOS. macOS hosts can
add `rusttier-macos` for utun support. See the [Apple host guide](apple.md)
for target and Xcode setup.

Registry publication is a separate step. Publish `rusttier-sys` and
`rusttier-linux` first, then `rusttier`, then `rusttier-macos`. Use the
same source tag and wait for each dependency version to appear in the
registry before publishing its dependents.

## C SDK

`rusttier-ffi` exposes the synchronous node interface through [RustTierOne.h](../crates/rusttier-ffi/include/RustTierOne.h). The shared library exports `RT_Node_*` and reports its ABI version through `RT_abiVersion()`. The upper 16 bits identify the ABI major version. Check it before using a library found at runtime. `RT_coreVersion()` reports the linked ZeroTier core separately.

ABI 1.1 adds `RT_Node_setNetworkEnabled` and `RT_Node_getNetworkEnabled`. Existing structures and function signatures are unchanged. An existing membership may be paused or reenabled, while the regular join and leave operations create and remove memberships. Use the `RT_STATE_PAUSED_NETWORKS` storage callback kind to keep paused memberships across node restarts. In asynchronous Rust use `NodeHandle::set_network_enabled` and `NodeHandle::network_memberships`. Pausing closes the active frame and IP ports. Reopening the membership requests fresh controller authorization.

ABI 1.2 adds `RT_Node_probeMoonEndpoint` and `RT_Node_moonProbeResult`. Provide a trusted Moon World ID, its root ID, and one resolved physical address. Use socket `-1` for UDP. For TCP, the host opens and frames the connection and supplies a stream socket ID at or above `RT_FIRST_MOON_STREAM_SOCKET`. Keep driving the node and poll the returned ticket until the RTT is available or the host's diagnostic deadline expires. Async Rust hosts can use `NodeHandle::start_moon_diagnostic` and `NodeHandle::wait_for_moon_diagnostic`.

### Android ARM64 C runtime

ABI 1.3 adds the IP runtime on Android and Linux. It uses the same `RustTierOne.h` and `librusttierone.so` as the synchronous node. An Android host can link its own JNI library against the SDK ZIP. Use the matching header and library, check `RT_abiVersion()`, and ship both JNI libraries under `jniLibs/arm64-v8a/`. The [independent JNI example](../examples/android-sdk-host/README.md) links at Android API 24 and checks 16 KiB ELF alignment and dynamic dependencies.

1. Call `RT_Runtime_new` with an absolute application-private state directory such as a directory under Android's `noBackupFilesDir`. Reuse it across starts. The SDK locks it while the node is running and restores identity, memberships, pauses and Moon orbits. Keep the state directory private, and keep its layout under SDK control during updates.
2. Protect a UDP socket with `VpnService.protect`, bind it to the selected physical network and hand the bound descriptor to `RT_Runtime_updateUdp`. The SDK owns a duplicate. Use an increasing generation for each replacement, including address and route changes on the same Android network. A stale update is rejected. Use an offline generation when the host loses its underlay.
3. Join or resume a network and open one IP port for it. Read `RT_IpPort_configuration` for locally sequenced snapshots and the controller revision. Apply accepted addresses, routes, DNS and MTU through the host and pass the accepted neighbor addresses to the IP port. The host still chooses the network and gateway for each outgoing packet.
4. Submit a complete IP packet through `RT_IpPort_enqueue`. Treat queue saturation as backpressure and keep reading the TUN. When a control worker needs the local send result, use the bounded `RT_IpPort_send`. For receive, drain `RT_IpPort_tryReceive`, retain the returned handle while waiting for the writer and recheck `RT_IpPacket_isDeliverable` before each nonblocking TUN write. Free the packet after sending or dropping it.
5. Request port closure and wait with `RT_IpPort_waitClosed` before reopening a port for the same network. A wait can time out without consuming its terminal result. Pause keeps the membership, while leave removes it. Finish node shutdown through `RT_Runtime_requestStop` and `RT_Runtime_waitStopped` before opening the same state directory again.

Use `RT_Runtime_diagnostics` for safe diagnostic output. The runtime's network snapshot is an interactive view and may contain controller login fields. Use `RT_inspectMoon` to read a file's ID before the host confirms trust, then `RT_Runtime_configureMoon` to import it or orbit a seed. `RT_Runtime_moons` returns a versioned JSON list, including pending orbits and root endpoints. For endpoint diagnostics, resolve hostnames on the selected physical network and pass a resolved address to `RT_Runtime_probeMoonEndpoint`. For TCP, the host passes an already connected protected socket. The SDK handles framing and confirms the expected root's authenticated reply.

ABI 1.4 adds `RT_Runtime_setDisplayName`, `RT_Runtime_setPeerAlias`, `RT_Runtime_peerNameSettings` and `RT_Runtime_peerDisplayNames` on Android and Linux. Names are optional and limited to 128 UTF-8 bytes. Peer aliases stay local and override the reported name. The host saves naming preferences and reapplies them when creating a runtime. Rust hosts can use the matching `NodeHandle` operations with the `peer-display-names` feature.

ABI 1.5 adds `RT_Node_peerNetworkIps` and `RT_Runtime_peerNetworkIps`. Pass the node IDs to query and free the returned snapshot with `RT_PeerNetworkIpList_free`. Each entry identifies the peer and network and contains one controller-certified IP address with port zero. An empty list means the node has no applicable address claims for the requested peers.

ABI 1.6 exposes Moon path candidates through `RT_Node_replaceMoonEndpoints` and `RT_Runtime_replaceMoonEndpoints`. Pass a complete list of resolved addresses for approved roots. Mark the preferred candidate and retain its alternatives. Use socket `-1` for UDP. A C runtime host attaches a protected, connected TCP descriptor with `RT_Runtime_attachMoonStream` and uses the returned socket ID in the candidate list. The SDK owns a duplicate. Change of the UDP generation closes those streams and requires the host to attach new ones. Use `RT_Runtime_closeMoonStream` when retiring an individual stream. A disconnect also retires its paths and candidates automatically. Repeated closes are safe.

Refresh candidate paths periodically with `RT_Node_refreshMoonEndpoint` or `RT_Runtime_refreshMoonEndpoint`. A preferred path takes priority while it has fresh authenticated direct replies, then automatic routing resumes. The candidate list is live state. The host stores its own preference and rebuilds the list when the active network, Moon definition or DNS answers change. When probing separately, use `RT_Runtime_probeMoonEndpointAtGeneration` with the generation the host used for DNS and connection setup. Rust hosts use `ResolvedMoonEndpoint::with_preference`, `NodeHandle::replace_moon_endpoints` and `NodeHandle::probe_moon_endpoint`.

ABI 1.6 adds `RT_Runtime_startPeerSpeedTest` and `RT_Runtime_startMoonSpeedTest` on Android and Linux. Poll, cancel and free the returned handle. A peer test measures the current overlay route, which can include a relay. A Moon test binds both transfer directions to an exact physical endpoint and generation. Both sides verify the other node's signed membership certificate on a private network or signed address ownership on a public network. Throughput counts unique payload bytes received at the destination. When a nonempty transfer runs to its time limit, the reported duration includes the full window, even if the outgoing queue blocked further sends. If the transfer reaches its volume limit early, the duration ends at the last accepted submission. Older paced senders can report that shorter duration even when the timer expired.

The legacy ABI 1.6 tests use at most 2 MiB/s and 8 MiB per direction. Their defaults are 512 KiB/s and 1 MiB per direction over two seconds. Freeing a test requests cancellation. Hosts can use `RT_Runtime_setPeerSpeedTestResponder` to disable inbound tests in their runtime. Async Rust hosts use `NodeHandle::peer_speed_test` under `peer-speed-test` and additionally enable `moon-endpoints` for `NodeHandle::moon_speed_test`.

ABI 1.7 adds `RT_Runtime_peerSpeedTestSupport` for a bounded capability check before starting a test. The check exchanges only small authenticated messages. An unanswered query reports unconfirmed, and a confirmed Moon flag indicates protocol support independently of the reachability of any individual endpoint. Rust hosts use `NodeHandle::peer_speed_test_support`.

ABI 1.8 adds `RT_Node_requestPeerNetworkCredentials` and `RT_Runtime_requestPeerNetworkCredentials`. Request a known peer's signed credentials on an active local network and read the results through the existing peer IP snapshot. The Node variant requires the host to continue driving packet I/O. `RT_Runtime_selectPeerSpeedTestNetwork` uses the same automatic network choice as the daemon. Rust exposes these operations through `NodeHandle::request_peer_network_credentials` and `NodeHandle::select_peer_speed_test_network`.

ABI 1.9 adds `RT_Runtime_startPeerMeasurement` and `RT_Runtime_startMoonMeasurement`. Use mode `PING`, `DOWNLOAD`, `UPLOAD`, or `BOTH`. The initiating SDK runs `BOTH` in the order latency/jitter, download, upload. `PING` measures the authenticated peer path and requires all transfer fields to be zero. The Moon path is pinned through all requested operations. Unsupported peers return `RT_ERROR_MEASUREMENT_UNCONFIRMED` without a second request using the older protocol.

**Traffic on metered links.** Passing `NULL` options to either ABI 1.9 function selects `BOTH`, with two seconds per direction and no application rate or byte cap. A zero rate and zero byte limit also request time-only measurements. Setting just one limit gives the other its ABI 1.6 default. To match the legacy traffic budget, pass both limits explicitly.

```c
RT_PeerMeasurementOptions options = {
    .struct_size = sizeof(RT_PeerMeasurementOptions),
    .mode = RT_PEER_MEASUREMENT_BOTH,
    .duration_ms = 2000,
    .max_bytes_per_second = 512 * 1024,
    .max_bytes_per_direction = 1024 * 1024,
};
```

`RT_PeerMeasurement_poll` returns `RT_ERROR_WOULD_BLOCK` while active and clears the output. The C API reports terminal results only. On `RT_OK`, check the result's `available` bits before reading jitter or transfer counters. Keep the handle until completion or cancel it, then free it. Rust hosts that need live samples can use `NodeHandle::peer_measurement_with_progress` or `NodeHandle::moon_measurement_with_progress`.

Receivers count unique payloads from the first accepted data packet up to, and excluding, the end of the requested interval. A sender report can arrive later. The 150 ms settlement grace allows reordering inside this interval and never extends the sample. A transfer ending early at its volume limit retains the sender-reported duration. Interoperating with an older receiver can still produce its legacy count.

An uncapped independent Moon TCP download uses the local receive window starting at the first accepted payload. The sender count is unavailable in this mode and its field contains zero. Use the received count and the reported duration to calculate delivered throughput.

| Target | Shared library | Release SDK architecture |
| --- | --- | --- |
| Linux | `librusttierone.so` | x64 and ARM64 |
| Android | `librusttierone.so` | ARM64 |
| macOS | `librusttierone.dylib` | Build from source on ARM64 |
| Windows MSVC | `rusttierone.dll` with `rusttierone.lib` | x64 |

Build and stage the SDK on Linux with the following commands. For macOS or Windows, use `macos` or `windows` as the staging platform. For Android, set up the [NDK and linker](cross-compilation.md#android-embedding), pass the configured Rust target to Cargo, and stage from `target/<target>/release` using `android`.

```sh
cargo build --locked --release -p rusttier-ffi
python3 packaging/sdk/stage.py linux target/release target/c-sdk
sh tests/c-abi.sh target/c-sdk
```

Tagged releases include the tested C SDK ZIPs for `linux-x86_64-gnu`, `linux-aarch64-gnu`, `windows-x64-msvc`, and `android-arm64-v8a`. Each archive named `rusttier-one-c-sdk-v<version>-<target>.zip` includes `include/RustTierOne.h`, the matching library, licenses, and a `manifest.json` with the source commit, C ABI and core versions, and file hashes. Release assets are listed in `SHA256SUMS`. On macOS, use the source build above. The local `macos-arm64` ZIP target is checked in the optional Apple packaging job.

Link C or C++ clients with the header in `include/` and the library in `lib/` on Linux and macOS. On Windows, make the SDK's `bin/rusttierone.dll` available to the application and link `lib/rusttierone.lib`. On Android, use the library in `jniLibs/arm64-v8a/`. The [C example exercised by CI](../tests/c-abi.c) covers configuring the callback table, joining a network, querying its state, and cleaning up owned snapshots.

Call `RT_Node_new` and drive `RT_Node_processBackgroundTasks` on the same thread. Use its returned deadline to schedule the next timer. Feed physical UDP datagrams to `RT_Node_processWirePacket` and local Ethernet frames to `RT_Node_processVirtualNetworkFrame`. The host manages its own state, UDP sockets, and virtual interfaces through the documented callbacks. Copy callback data before passing it to another thread. Query snapshots are owned and remain valid until their corresponding free call, even if the node is deleted.

The Android App bundles `libRustTierOneJNI.so` for its Kotlin VPN service. The public Android C SDK ZIP provides `librusttierone.so` for native applications.

## Ethernet and existing TUN devices

Hosts with an existing L3 TUN can open an `IpPort` with `NodeHandle::ip_port`. It resolves IPv4 neighbors with ARP and IPv6 neighbors with NDP. Clone its `IpSender` for the TUN read loop and call `enqueue` with each packet and its optional next hop. This keeps the read loop moving while the port resolves a neighbor. Use `IpPort::receive` to write packets back to the TUN. The caller still owns the device, routes, DNS, and physical UDP sockets. The [TUN host example](../crates/rusttier/examples/tun-client.rs) uses a caller-supplied Tokio UDP socket and a Linux TUN.

The port recognizes IPv6 neighbor solicitations and advertisements after skippable extension options, and rejects identifiable neighbor discovery messages carrying a Fragment header. [IPv6 extension headers](https://www.rfc-editor.org/rfc/rfc8200.html), [Neighbor Discovery fragmentation rules](https://www.rfc-editor.org/rfc/rfc6980.html)

A broadcast ARP announcement or an IPv6 all-nodes Neighbor Advertisement with the Override flag can invalidate a cached mapping when the announced MAC changes. The next packet triggers normal address resolution to confirm the new MAC. [IPv4 address announcements](https://www.rfc-editor.org/rfc/rfc5227.html#section-2.3), [IPv6 Neighbor Advertisements](https://www.rfc-editor.org/rfc/rfc4861.html#section-7.2.5)

## Port lifecycle, authorization, and MTU

`FramePort` and `IpPort` deliver traffic only while the network configuration reports `OK`. Losing authorization invalidates packets queued by either port, including those waiting for neighbor resolution. The same port can resume traffic when the controller authorizes the network again.

An explicit `NodeHandle::leave` closes the network's packet port. The receive loop reaches EOF and `IpPort::shutdown` completes normally. A host can keep its TUN open and attach a new port after joining the network again.

Dropping a host packet port immediately invalidates its guarded frames and packets. `IpPort::shutdown` also waits for the adapter to release its frame port before the host opens a replacement.

`IpPort` checks buffered IP packets against the current overlay MTU before handing them to the TUN host or the native core. If the MTU decreases, packets that still fit can continue through the queue. Use `IpPort::receive_guarded` when the host queues a packet or waits for a shared TUN writer. Keep the returned `ReceivedIpPacket` in the queue and check `is_deliverable` immediately before submitting the write. The example also waits on `invalidated` when the device is busy so a revocation or MTU reduction can end the wait.

For Ethernet, recheck `ReceivedFrame::is_deliverable` after waiting for a writable device. This includes the lowest MTU since admission. `is_authorized` checks only the authorization generation. Compare two snapshots of the counters returned by `NodeHandle::queue_stats` around a transfer. Local frame processing can succeed even when a later callback is refused.

## Sharing a TUN with MeowZ

For MeowZ, dispatch ZeroTier-bound packets from the existing TUN receive loop and send received overlay packets through the existing device writer. Provide complete IP packets and use the existing virtio-net normalization path when offload is enabled. Observe `IpPort::configuration` so MeowZ can apply overlay addresses and the MTU according to its routing policy. `IpPort::default_local_addresses` includes the controller assignments and the IPv6 link-local address that the port uses for neighbor discovery.

Run `tun-client` with `--offload` to exercise the same packet boundary on Linux. `tun-rs` splits outgoing GSO packets and completes transport checksums before each packet reaches `IpSender`. When writing packets from the overlay back to an offload TUN, the host prepends a zeroed virtio-net header.

When the shared TUN uses host-selected addresses, give a clone of `IpSender` to the task that applies address changes. Call `IpSender::set_local_addresses` with the addresses and prefixes the host wants the overlay to resolve. Include the link-local IPv6 address when the host uses one. The port updates ARP and IPv6 neighbor discovery while the device writer can continue calling `IpPort::receive`. Pass `None` to return to the controller's assigned addresses and the port's derived link-local address.

For multicast, call `IpSender::set_multicast_groups` with the current IPv4 and IPv6 group memberships for the overlay. The Linux example reads kernel socket memberships from `/proc/net/igmp` and `/proc/net/igmp6` for its TUN. An embedded host can also update memberships individually with `IpSender::multicast`. Applications can use `NodeHandle::multicast` for subscriptions that should survive port replacement. Closing a `FramePort` or `IpPort` releases the port's own groups and preserves application subscriptions to the same groups.

When started with explicit gateways, the TUN example uses them for unicast beyond the interface's configured prefixes. It sends on-link traffic, broadcast, and multicast directly through the IP port.

The example follows live controller updates to the MTU and to addresses it manages. With `--local-addresses`, it keeps the host-selected addresses and still applies MTU changes. Add `--follow-device-addresses` after `--local-addresses` to let the host take over address management after initial setup. The example reads the device's current addresses through `rusttier_linux::interface_addresses` and passes them to `IpSender`, allowing live replacement through the host's networking tools. The `rusttier-linux` address reconciler is also available to hosts that want to apply and track their own address prefixes.

## User messages and diagnostics

For direct application messages, call `NodeHandle::send_user_message` with a destination node ID, a 64-bit application type, and a byte payload. Subscribe through `NodeHandle::events` for `RuntimeEvent::UserMessage`. Synchronous hosts receive the same data through `Host::on_user_message`. The core authenticates the origin, and applications decide which nodes and message types to accept. Messages are best effort and use ZeroTier node addresses independently of virtual network membership.

The `trace` Cargo feature enables local native diagnostics. Embedded hosts receive them through `Host::on_trace` or `RuntimeEvent::Trace`. Build `rusttier-one` with `cargo build -p rusttier-daemon --features trace` to log these diagnostics to stderr. Received remote traces are available in every build through `Host::on_remote_trace` and `RuntimeEvent::RemoteTrace`. The event carries the sender's node address and raw dictionary bytes. Treat the payload as untrusted input.

## Controller SSO and Moon trust anchors

Embedded hosts can use the `rusttier-oidc` crate with the version 1 challenge from `NetworkConfig::sso`. The host supplies its browser callback and can request updated network configuration through `NodeHandle::request_network_configuration` after a login or refresh.

Embedded hosts can read the ID of a binary `.moon` with `rusttier::moon_id` and save an approved trust anchor through `NodeHandle::install_moon`. Then call `NodeHandle::orbit` with that ID and no seed to activate it. Reimporting an anchor keeps the existing definition and any updates authenticated by the core. Call `NodeHandle::deorbit` before replacing an approved anchor. It also removes definitions saved before orbiting.

See [cross-compilation](cross-compilation.md) for Android and embedded Linux builds and [testing](testing.md) for socket and TUN scenarios.
