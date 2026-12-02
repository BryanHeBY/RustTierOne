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

## License

Original RustTier code is [Apache-2.0](LICENSE). The [vendored ZeroTier One snapshot](vendor/zerotier-one/UPSTREAM.md) retains the upstream MPL-2.0 terms and the original notices for its third-party code.
