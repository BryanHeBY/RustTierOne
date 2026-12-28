# Architecture

RustTierOne builds around the C API of the [vendored ZeroTier One 1.16.2 core](../crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md). The same node runs inside the Linux daemon or an application that embeds the SDK.

## Data plane

- **Native core.** Encodes and decodes ZeroTier packets, authenticates and encrypts traffic on standard paths, applies signed network rules, switches Ethernet frames, and handles fragmentation, multicast, and native multipath selection.
- **Rust underlay.** Owns UDP sockets and delivers datagrams to and from the core. The Linux daemon also owns physical interface binding, router port mapping, and TCP fallback.
- **Host packet I/O.** The daemon attaches a `FramePort` to a Linux TAP. An embedded application can use a `FramePort` for Ethernet or an `IpPort` for complete IPv4 and IPv6 packets. The IP adapter handles ARP and IPv6 neighbor discovery so the host can use its existing L3 TUN.

```mermaid
flowchart LR
    TAP[Linux TAP] <--> FramePort[FramePort]
    TUN[Application-owned TUN] <--> IpPort[IpPort]
    IpPort <--> FramePort
    FramePort <--> Core[Native protocol core]
    Core <--> Wire[WireTransport]
    Wire <--> Underlay[Physical sockets]
```

An application that shares its TUN with other network backends selects the packets it sends to `IpPort`.

## Control plane

| Layer | Responsibilities |
| --- | --- |
| Native client protocol | Node identity, peer discovery and authentication, direct paths, root topology, signed network configuration requests and validation, and in-core membership state. |
| Rust runtime and local management | Serializes node calls onto an owner thread. Exposes join/leave, events, and snapshots. The daemon implements the management API, CLI integration, config reload, Linux address/route/DNS policy, SSO, and Vault-backed identity storage. |
| External network controller | Determines which members may join a managed network and issues signed network configuration and credentials, including address assignments and flow rules. |
| Root infrastructure | Provides discovery and introductions. Clients can load signed Planet and Moon definitions through the native core. |

A join from the CLI goes through the daemon's local HTTP API to the node owner thread. The native node requests network configuration. Once it accepts an authorized configuration, the daemon can create the TAP and apply the host's managed network policy. An embedded host receives the same network state so it can apply addresses, MTU, routes, and DNS itself.

The repository builds the core with `ZT_NONFREE=0` and `ZT_CONTROLLER=0`. The [client test suite](testing.md#full-linux-acceptance-suite) uses a fixture for signed controller scenarios. `rusttier-idtool` can sign root definitions for clients to load. See [identities, Moons, and Planets](daemon.md#identities-moons-and-planets).

## Workspace

| Crate | Role |
| --- | --- |
| [`rusttier-sys`](../crates/rusttier-sys) | Builds the native archive and generates raw C bindings from the vendored header. |
| [`rusttier`](../crates/rusttier) | Safe node wrapper, Tokio-facing runtime, transport and storage traits, Ethernet and IP ports, identities, and signed worlds. |
| [`rusttier-linux`](../crates/rusttier-linux) | Linux interface address discovery and reconciliation. |
| [`rusttier-macos`](../crates/rusttier-macos) | utun forwarding and managed interface configuration on macOS. |
| [`rusttier-windows`](../crates/rusttier-windows) | Wintun and TAP forwarding, managed routes, and Windows DNS policy. |
| [`rusttier-oidc`](../crates/rusttier-oidc) | OIDC client for version 1 network SSO challenges. |
| [`rusttier-daemon`](../crates/rusttier-daemon) | Linux and Windows client host and HTTP management API. Builds `rusttier-one`. |
| [`rusttier-desktop-ui`](../crates/rusttier-desktop-ui) | Native Windows notification icon and network management. |
| [`rusttier-management-client`](../crates/rusttier-management-client) | Service discovery, authentication, and HTTP requests for management applications. |
| [`rusttier-cli`](../crates/rusttier-cli) | Commands and output for the local management API. Builds `rusttier-cli`. |
| [`rusttier-idtool`](../crates/rusttier-idtool) | Identity and signed world tooling. Builds `rusttier-idtool`. |

For an application-owned transport or TUN, start with the [embedding guide](embedding.md). For native patch details and source provenance, see the [upstream snapshot notes](../crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md).
