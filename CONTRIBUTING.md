# Contributing to RustTierOne

Build requirements and checks are in [Building and testing](docs/testing.md). The [architecture guide](docs/architecture.md) describes the division between the Rust host, native core, and external controller.

For a bug report, include the RustTierOne commit or version, the Linux distribution or SDK target, the relevant command output, and the steps that reproduce the issue. `rusttier-one --version` prints the RustTierOne package version and `rusttier-one -v` prints the linked ZeroTier One version. Review diagnostics before sharing them. They can include network and node IDs, IP addresses, and interface details.

When a change affects ZeroTier compatibility, include the upstream version and the scenario used to compare behavior. Record changes to the native snapshot in [UPSTREAM.md](crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md). Put user-visible configuration changes in the [daemon guide](docs/daemon.md) and SDK integration changes in the [embedding guide](docs/embedding.md).

The primary repository icon is [`docs/assets/rusttierone.svg`](docs/assets/rusttierone.svg). Its dark T and R mark sits on a Ferris-inspired orange-red background. The upper bar and circle draw on the [ZeroTier icon](https://www.zerotier.com/media-kit/).
