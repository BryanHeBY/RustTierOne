# RustTierOne

RustTier is a ZeroTier-compatible client with a Rust host and the upstream ZeroTier protocol core. The native source is pinned to [ZeroTier One 1.16.2](vendor/zerotier-one/UPSTREAM.md).

## Build and test

The initial native build supports Linux with a Rust toolchain, a C++17 compiler, GNU make, and libclang. Run `cargo test --workspace` to build the core, generate its C bindings, and check the linked version.

The `rusttier` crate provides a single-owner native node and an async `NodeRuntime`. The caller supplies a `WireTransport` and a state store. A `FramePort` delivers Ethernet frames and network configuration updates for a joined network.

Run `cargo test -p rusttier -- --ignored` to exercise the caller-owned UDP transport over real loopback sockets.

The upstream self-test can be built in a temporary copy of the vendored tree. Its TCP and UDP cases use loopback port 60002.

```sh
build_dir=$(mktemp -d)
cp -R vendor/zerotier-one/. "$build_dir"
make -C "$build_dir" ZT_NONFREE=0 ZT_SSO_SUPPORTED=0 selftest
"$build_dir/zerotier-selftest"
```

## Headless node

`cargo run --bin rusttierd -- --state-dir ./node-state` starts a node with IPv4 UDP transport on port 9993 and a local HTTP API on `127.0.0.1:9993`. Use `--port 0` to pick the port automatically. The daemon stores the port in `zerotier-one.port` and the private authentication token in `authtoken.secret` in the state directory.

In another terminal, use the Rust CLI with the same state directory.

```sh
cargo run --bin rusttierctl -- -D ./node-state info
cargo run --bin rusttierctl -- -D ./node-state listnetworks --json
```

Use `rusttierctl --help` for peer queries and membership commands. The ZeroTier One 1.16.2 CLI also supports `info`, `listpeers`, `listnetworks`, `join`, and `leave` against this daemon with `-D./node-state`. This mode runs without a host network interface. The HTTP API uses the `X-ZT1-Auth` header. OS network settings and the remaining management endpoints are still in development.

## License

Original RustTier code is [Apache-2.0](LICENSE). The [vendored ZeroTier One snapshot](vendor/zerotier-one/UPSTREAM.md) retains the upstream MPL-2.0 terms and the original notices for its third-party code.
