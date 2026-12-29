<p align="center">
  <img src="docs/assets/rusttierone.svg" width="104" height="104" alt="RustTierOne icon">
</p>
<h1 align="center">RustTierOne</h1>
<p align="center">A ZeroTier-compatible client with an embeddable Rust SDK.</p>
<p align="center"><a href="README.zh-CN.md">简体中文</a></p>

RustTierOne joins existing ZeroTier networks and interoperates with stock ZeroTier One clients. It combines a Tokio-based Rust host with the protocol core from [ZeroTier One 1.16.2](crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md), with TCP and DNS-based Moon endpoints, peer display names and local aliases, and speed tests for supported RustTierOne peers and Moon endpoints.

<table align="center">
  <tr>
    <th>Desktop</th>
    <th>Android</th>
  </tr>
  <tr>
    <td valign="top"><a href="docs/assets/desktop-light.png"><img src="docs/assets/desktop-light.png" width="540" alt="Desktop Peers tab with two verified Moon endpoints and named peers"></a></td>
    <td valign="top"><a href="docs/assets/android-light.png"><img src="docs/assets/android-light.png" width="190" alt="Android app showing controls for saved networks"></a></td>
  </tr>
</table>
<p align="center"><sub>Shown with example network data.</sub></p>

## Download and install

Choose an installer or SDK in [GitHub Releases](https://github.com/BryanHeBY/RustTierOne/releases). Verify downloads against the release's `SHA256SUMS`.

| Platform | Download |
| --- | --- |
| Windows x64 | [English or Simplified Chinese MSI](docs/windows.md#install-from-a-release) |
| Linux x64 and ARM64 | [DEB, RPM, or Pacman service and desktop packages](docs/desktop.md#install-and-authorize), or [GNU and static musl service archives](docs/daemon.md#starting-and-stopping-the-daemon) |
| Android ARM64 and x86_64 | [Standard APK, or KernelSU APK and matching module ZIP](docs/android.md#install) |
| OpenWrt x64 and ARM64 | [IPK for OpenWrt 24.10 or APK for OpenWrt 25.12](docs/openwrt.md#choose-a-package) |
| SDKs and Apple source builds | [Rust on crates.io](https://crates.io/crates/rusttier), [C SDK](docs/embedding.md#c-sdk), [Android Kotlin SDK](docs/android-sdk/README.md), and [macOS and iOS build guide](docs/apple.md) |

| Command | Purpose |
| --- | --- |
| `rusttier-one` | Runs the node, configures virtual network interfaces, and serves the local management API. |
| `rusttier-cli` | Joins networks and manages a running node. It supports the familiar `info`, `listpeers`, and `listnetworks` commands. |
| `rusttier-idtool` | Works with ZeroTier identities, signatures, and signed Moon and Planet definitions. |
| `rusttier-desktop-ui` | Shared native window and tray, network policy, peers, sign-in, and diagnostics on Windows, Linux, and macOS. |

## Quick start on Linux

On Linux, install a Rust toolchain, a C++17 compiler, GNU make, and libclang. Creating TAP interfaces also requires access to `/dev/net/tun` (or the legacy `/dev/tun`) and `CAP_NET_ADMIN`.

From the repository root, build the binaries and start a node in the foreground.

```sh
cargo build --release --workspace --bins --locked
RUSTTIER_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/rusttier-quickstart"
install -d -m 700 "$RUSTTIER_STATE_DIR"
sudo ./target/release/rusttier-one --state-dir "$RUSTTIER_STATE_DIR"
```

The daemon defaults to UDP port `9993` and serves the local management API on loopback. Add `--port 0` if another process already uses the port. Add `--headless` to run without creating TAP interfaces.

Open another terminal in the same checkout. Replace `your-16-hex-network-id` with the ID of an existing ZeroTier network.

```sh
RUSTTIER_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/rusttier-quickstart"
NETWORK_ID='your-16-hex-network-id'
sudo ./target/release/rusttier-cli -D "$RUSTTIER_STATE_DIR" info
sudo ./target/release/rusttier-cli -D "$RUSTTIER_STATE_DIR" join "$NETWORK_ID"
sudo ./target/release/rusttier-cli -D "$RUSTTIER_STATE_DIR" listnetworks
```

For a private network, authorize the node address printed by `info` in the network's controller. If `listnetworks` shows `AUTHENTICATION_REQUIRED`, follow the displayed sign-in URL. Once the network reports `OK`, `listnetworks` shows the TAP device and any assigned addresses. Press **Ctrl+C** in the daemon terminal to stop it.

## Compatibility and scope

- **Client.** The Linux daemon supports IPv4 and IPv6 overlay traffic, TAP, managed routes, Moon and Planet definitions, multipath bonding, TCP fallback, router port mapping, and controller-driven SSO. It can reuse an existing ZeroTier One state directory. [Linux daemon and migration](docs/daemon.md#state-directory-and-migration)
- **Windows x64.** The MSI installs the Windows service, CLI, Wintun, and optional native tray. A signed TAP-Windows6 driver can provide Ethernet interfaces. [Windows installation and SDK](docs/windows.md)
- **Apple platforms.** Build the macOS development installer or the iOS SDK from source. The macOS client uses utun. [Apple build guide](docs/apple.md)
- **Android ARM64 and x86_64.** The standard APK runs several enabled networks through a shared Android VPN. The KernelSU variant connects to a separately installed daemon. [Android app](docs/android.md)
- **Controller.** The client uses an external ZeroTier-compatible controller for managed network membership and configuration. This build is client-only. [Architecture](docs/architecture.md#control-plane)
- **Linux split DNS.** With `allowDNS=true`, the daemon applies per-link DNS settings through `systemd-resolved`. [Split DNS](docs/daemon.md#split-dns)
- **Embedded use.** The Rust SDK offers asynchronous `NodeRuntime` and synchronous `Node` interfaces. Use `FramePort` for Ethernet or `IpPort` to attach to an existing TUN, including a host-owned device such as MeowZ's. C and C++ applications can use the [C SDK](docs/embedding.md#c-sdk). [Embedding guide](docs/embedding.md)

## Documentation

| Guide | Covers |
| --- | --- |
| [Linux daemon and CLI](docs/daemon.md) | Configuration, CLI and HTTP API, routing, DNS, identity storage, and migration. |
| [OpenWrt service](docs/openwrt.md) | Native IPK and APK packages, procd, and retained node state. |
| [Windows client and SDK](docs/windows.md) | MSI, service, desktop tray, CLI, Wintun, and TAP. |
| [Desktop app](docs/desktop.md) · [简体中文](docs/desktop.zh-CN.md) | Windows x64, Linux x64 and ARM64, and macOS ARM64. |
| [Apple SDK and utun client](docs/apple.md) | macOS ARM64 foreground client and iOS device and Simulator SDK builds. |
| [Android app](docs/android.md) · [简体中文](docs/android.zh-CN.md) | APK and KernelSU module installation, network profiles, and VPN service integration. |
| [Android Kotlin SDK](docs/android-sdk/README.md) | ABI-specific AAR and JNI bundles, local Maven integration, and host lifecycle. |
| [Architecture](docs/architecture.md) | Data plane, control plane, and the Rust/native split. |
| [Embedding](docs/embedding.md) | Host-owned UDP and storage, frame and IP ports, and shared TUN integration. |
| [Cross-compilation](docs/cross-compilation.md) | Linux cross targets, Android SDK builds, and QEMU/Bionic notes. |
| [Building and testing](docs/testing.md) | Cargo, Rustdoc, native self-tests, and the upstream interoperability suite. |
| [Release procedure](docs/release.md) | Release assets, approvals, crates.io publication, and verification. |

## License

Original RustTier code is [Apache-2.0](LICENSE). The [vendored ZeroTier One core](crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md) retains its [MPL-2.0 license](crates/rusttier-sys/vendor/zerotier-one/LICENSE-MPL.txt). Vendored third-party files retain their original terms and notices. RustTierOne is an independent project.
