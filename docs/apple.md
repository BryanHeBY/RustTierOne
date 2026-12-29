# Apple SDK and macOS utun client

Apple builds are available from source, with published Cargo crates for the SDK. Build the macOS development installer locally on Apple Silicon. [Release downloads](testing.md#downloads-and-source-revisions)

Build on a Mac with Xcode and a Rust toolchain. Use `xcode-select` to select Xcode. If bindgen cannot locate libclang, set `LIBCLANG_PATH` to the `usr/lib` directory in Xcode's default toolchain.

```sh
export LIBCLANG_PATH="$(xcode-select -p)/Toolchains/XcodeDefault.xctoolchain/usr/lib"
```

## macOS on Apple Silicon

The development package installs the launchd service, management CLI, identity tool, and desktop app. The service creates one utun per joined, authorized network and applies split DNS through session-owned SystemConfiguration entries when the network allows DNS. [macOS development package](daemon.md#macos-development-package)

Build the foreground client and run it with permission to create a utun interface and install routes. Replace the network ID with your own.

```sh
cargo build --release --locked --target aarch64-apple-darwin -p rusttier-macos --example utun-client
sudo ./target/aarch64-apple-darwin/release/examples/utun-client \
  --state-dir "$HOME/.rusttier/utun" your-16-hex-network-id
```

For a private network, authorize the printed node address. The client creates a layer-three utun when it receives an authorized configuration. It updates assigned addresses, the MTU and managed non-default routes on the same authorized interface. Neighbor discovery uses the addresses installed on utun. The system routes managed prefixes to utun, and RustTier selects overlay gateways before forwarding. When the controller withdraws an owned global route, the client replaces utun so Darwin can remove its routes by interface. That replacement can interrupt active flows. Pass `--allow-global` to accept globally scoped addresses and routes. Set `--bind` to choose the physical UDP endpoint, which defaults to `0.0.0.0:9993`. A wildcard bind advertises addresses from active underlay interfaces and refreshes them as the interfaces change. Press **Ctrl+C** to release the interface and its routes.

The foreground client serves one network. An application that already owns an interface can use `rusttier::IpPort` with its existing packet writer and routing policy. [Embedding guide](embedding.md)

## iOS device and Simulator SDK

Build for the device and Simulator separately. Both use ARM64, and their SDKs and Mach-O platforms differ.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
export IPHONEOS_DEPLOYMENT_TARGET=15.0
cargo build --locked -p rusttier --lib --target aarch64-apple-ios
cargo build --locked -p rusttier --lib --target aarch64-apple-ios-sim
```

The iOS host owns networking policy and the packet tunnel. A Network Extension host supplies an underlay transport and a state location it can access, and connects `IpPort` to its `NEPacketTunnelFlow`. Network Extension lifecycle, signing and VPN configuration belong to the embedding application. [Apple packet tunnel provider](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider)

Apple CI links an executable for the device target and runs the SDK suites through `xcrun simctl` on an Apple Silicon runner. The device build and Simulator cover the Rust and native SDK. Testing an installed VPN extension requires a signed host on a physical iOS device. [Development CI](testing.md#development-ci)
