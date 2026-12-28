# Linux daemon and CLI

Follow the [quick start](../README.md#quick-start-on-linux) for a new client. This guide covers Linux host configuration, migration from ZeroTier One, and the local API.

## Cargo features

Official packages use the default client features. Source builds can disable extensions with `--no-default-features`. Basic node operation, joining and pausing networks, and signed ZeroTier Moon orbits remain available.

| Feature | Daemon and CLI behavior |
| --- | --- |
| `moon-endpoints` | Extended Moon endpoints, DNS resolution, and physical endpoint probes |
| `peer-display-names` | Publish a display name, manage local peer aliases, and show peer names |
| `peer-network-ips` | Request and show learned peer addresses from joined networks |
| `network-probe` | Run overlay ICMP echo and TCP connection tests |
| `peer-speed-test` | Measure bidirectional throughput and latency on authorized peer paths |
| `linux-split-dns` | Apply per-network DNS policy through systemd-resolved on Linux |

For example, build the daemon and CLI with only Moon endpoint extensions enabled.

```sh
cargo build --locked -p rusttier-daemon -p rusttier-cli --no-default-features --features rusttier-daemon/moon-endpoints
```

`rusttier-cli capabilities` reads the authenticated `GET /capabilities` endpoint. The response contains boolean fields `moonEndpoints`, `peerDisplayNames`, `peerNetworkIps`, `networkProbe`, `peerSpeedTest`, and `linuxSplitDns`. These describe the running daemon's build. Check the individual operations for runtime availability.

## macOS development package

The Apple Silicon CI job produces a development `.pkg` for macOS 13 and later. It installs the desktop app, the `org.rusttier.one` LaunchDaemon, the CLI, and the identity tool. Node state lives under `/Library/Application Support/RustTierOne`. Run `sudo installer -pkg RustTierOne-0.1.0-arm64.pkg -target /` to install it. Use `sudo rusttier-cli status` for the node and `sudo rusttier-cli service status` for the LaunchDaemon.

Run `sudo /Library/PrivilegedHelperTools/org.rusttier.one.uninstall` to remove the development package and its LaunchDaemon while preserving the local identity and network membership. The package can be built with `sh packaging/macos/build.sh target/release 0.1.0 target/macos-package/RustTierOne-0.1.0-arm64.pkg` after building the four executables on Apple Silicon.

## Starting and stopping the daemon

The Linux executables are `rusttier-one`, `rusttier-cli`, and `rusttier-idtool`. The build also provides `rusttierd` and `rusttierctl` as compatibility aliases for existing scripts.

CI builds `.deb`, `.rpm`, and pacman `.pkg.tar.zst` packages on x86-64 and ARM64. Install `rusttier-one` for the daemon, CLI, identity tool, and systemd unit. Install the matching `rusttier-desktop` package for the desktop interface and tray.

The Debian service and desktop packages share the Ubuntu 20.04 sysroot and glibc 2.31 build baseline. CI builds both with Clang 20 and stable Rust on Ubuntu 24.04. For each architecture, it installs the same pair and checks desktop startup and service management on Debian 11 through 13 and Ubuntu 20.04, 22.04, 24.04, 26.04 and 26.10. RPM and pacman packages use the Ubuntu 24.04 system libraries.

The tag release also includes standalone `rusttier-one-v<version>-linux-x86_64-gnu.tar.gz` and `rusttier-one-v<version>-linux-aarch64-gnu.tar.gz` archives built on Ubuntu 24.04. Verify the archive with the release's `SHA256SUMS`, then extract it and run the programs in `bin/`. Use the distribution packages for systemd registration and desktop group setup.

For standalone installations on systems without glibc, use `rusttier-one-v<version>-linux-x86_64-musl.tar.gz` or `rusttier-one-v<version>-linux-aarch64-musl.tar.gz`. Each archive contains the statically linked `bin/rusttier-one` with the built-in `-q` CLI and `-i` identity tool. Set `--state-dir` to a persistent directory and install the kernel TUN/TAP driver on the target device. For OpenWrt, native IPK and APK packages also register the procd service. [OpenWrt installation](openwrt.md)

On first install, the Debian package enables the service at boot and requests an immediate start through Debian's service policy. The RPM applies the distribution's systemd preset. With pacman, enable the service and start it explicitly. To do both, run `sudo systemctl enable --now rusttier-one`. Package upgrades preserve the chosen Linux startup mode and restart a running service. Removing the desktop leaves the service available. Removing the base package preserves the local state directory.

`cargo run --bin rusttier-one -- --state-dir ./node-state` starts a node with IPv4 and IPv6 UDP transport on port 9993 and a local HTTP API on `127.0.0.1:9993` and `[::1]:9993` when IPv6 is available. It discovers underlay addresses and binds each UDP socket to its interface. Use `--bind <address>` to select a single local address or `--port 0` to pick the port automatically. The daemon publishes the HTTP API port in `rusttier-one.port` and stores the private authentication token in `authtoken.secret` in the state directory. Pass `-p <port>` to the CLI to select a management port explicitly.

The daemon and CLI resolve the state directory in the same order. An explicit path takes precedence, followed by `RUSTTIER_HOME` and the platform default. On Linux the default is `/var/lib/rusttier-one`. The import command uses `ZEROTIER_HOME` as a source override.

The daemon trims surrounding spaces, tabs, line endings and NUL padding from existing management and metrics token files. It reads the original tokens in place, so clients can keep using the same credentials when switching from ZeroTier One. It tightens an imported private identity or token file to mode 0600 if the file grants access to its group or other users. [ZeroTier One 1.16.2 credential permissions](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2295)

For scripts that invoke the daemon binary directly, `rusttier-one -q <args>` runs the management CLI and `rusttier-one -i <args>` runs the identity tool. Both accept the same arguments and return the same status as `rusttier-cli` and `rusttier-idtool`.

Automatic port selection retries when a candidate conflicts with a UDP socket, a management TCP listener, or a configured auxiliary port. The daemon keeps the selected sockets open before publishing the port.

Run `rusttier-one -d <state-directory>` to start a detached process. The launcher returns success after the management listener is ready and the daemon has published `rusttier-one.pid` and `rusttier-one.port`. Background output goes to `rusttierd.log` in the state directory. The foreground mode also publishes the PID. Both modes close inherited descriptors above standard error during startup. Each RustTier process holds the state directory lock through shutdown and removes its PID and port files on a graceful exit. A restart replaces stale discovery files from a crashed process. [ZeroTier One 1.16.2 startup](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2330)

`SIGINT`, `SIGTERM`, and `SIGQUIT` request shutdown. The daemon stops accepting management connections and waits for accepted network and Moon mutations to finish before stopping the core. It then gives remaining HTTP connections two seconds to finish and allows five seconds for the other asynchronous shutdown work. `SIGHUP`, `SIGIO`, `SIGUSR1`, and `SIGUSR2` leave the daemon running. [ZeroTier One 1.16.2 signal handling](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2104)

A root launcher can pass `--user <account>` to run `rusttier-one` under an existing non-root Linux account. Use a state directory and files owned by that account. The daemon switches to its UID and primary GID before starting worker threads and retains only `CAP_NET_ADMIN`, `CAP_NET_RAW`, and `CAP_NET_BIND_SERVICE` available to the launcher. This also works with `-d`. [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html)

A root launch automatically uses `rusttier-one` or `zerotier-one` when the account owns the existing state directory. This preserves the service account when taking over a ZeroTier installation. To enable automatic selection for a new installation, provision the directory under the dedicated account before startup. RustTier keeps the launcher's credentials for other directories, and `-U` (`--keep-user`) explicitly preserves them in both launch modes. `-U` and `--user` are mutually exclusive. [ZeroTier One 1.16.2 service account selection](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L1762)

## State directory and migration

Preview a copy into RustTier's state directory, then stop both daemons before applying it.

```sh
rusttier-cli migrate zerotier --dry-run
rusttier-cli migrate zerotier
```

Use `--from <directory>` for a custom ZeroTier source and `-D <directory>` for a custom RustTier destination. The Linux default source is `/var/lib/zerotier-one`. The command checks and copies the source identity, remembered networks, local network policies, installed Moon definitions, and compatible transport settings from `local.conf`. Existing destination values take precedence for global options. RustTier generates its own PID and port files when its management listener starts. The controller supplies fresh network authorization and configuration after startup.

Pass `--replace-identity` to replace a different destination identity. RustTier saves the displaced state in a backup directory and keeps its existing management credentials. Source files stay in the original directory. On Windows, `--activate` switches the installed services and verifies the imported node address. [Windows import](windows.md#import-from-zerotier)

To migrate a local ZeroTier One state directory, stop the original daemon and start `rusttier-one --state-dir <directory>`. RustTier checks whether the directory's PID identifies a running ZeroTier One process using that directory. The daemon uses the existing node identity, peer cache, network memberships, and local network settings. Saved network and Moon IDs can use either letter case. RustTier reads the lowercase filename first and removes all variants when leaving the network or deorbiting the Moon. Updates to a network's local policy use the lowercase filename for compatibility with ZeroTier One. On Linux, the daemon reads `devicemap` each time it creates a TAP and uses the original client's stable `zt…` names if the mapping is unavailable or the requested name is occupied. [ZeroTier network state files](https://docs.zerotier.com/config/#configuration-files)

At startup and once per hour, `rusttier-one` removes regular peer cache files in `peers.d` that have gone more than 30 days without modification. It recognizes the `<node-id>.peer` name and the older RustTier name without an extension. [ZeroTier One 1.16.2 peer cache maintenance](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1434)

RustTier reads saved network, peer, Moon, and Planet data only up to the native buffer size, matching the original daemon's cache reads. The native parsers still validate the data. An oversized private identity file stops startup and stays on disk for recovery.

On startup, RustTier rebuilds a missing, truncated, or stale `identity.public` from the validated local private identity. An unreadable public copy is treated as a cache miss. The daemon logs an error if the public copy cannot be written and starts with the validated key. A malformed `identity.secret`, a file containing only a public key, or a mismatched key pair causes a startup error that names the identity file.

The daemon logs unreadable caches and falls back to the core's normal recovery. It can request fresh network configuration even if the service account cannot read the old cache file. Failed peer or Planet cache writes are logged while the daemon continues to run with its in-memory state. State reads require regular files and can follow links to regular files.

The daemon trims surrounding spaces, tabs, line endings and NUL padding from existing management and metrics token files. It reads the original tokens in place, so clients can keep using the same credentials when switching from ZeroTier One. It tightens an imported private identity or token file to mode 0600 if the file grants access to its group or other users. [ZeroTier One 1.16.2 credential permissions](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2295)

The per-network settings API also returns HTTP 413 if its serialized output would exceed the 256 KiB read limit. Before handing a state directory back to ZeroTier One 1.16.2, check long per-network policies. Its reader can truncate values beyond 1,023 bytes and skip fields at the end of large files. Verify each policy on the stock daemon as part of the handover. Keep the daemon state directory on a local filesystem. Discovery of legacy filename aliases relies on local directory notifications.

## Identity recovery and Vault

When the core reports a fatal identity collision, `rusttier-one` saves the old key as `identity.secret.saved_after_collision`, starts with a new identity, and rejoins saved networks. Private networks may require a controller to authorize the new address. Embedded hosts can wait for the runtime to stop with `NodeHandle::wait_for_stop` and read the error from `NodeRuntime::shutdown`. [ZeroTier One 1.16.2 identity recovery](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/one.cpp#L2057)

For Vault-backed identity storage, set `settings.vault.vaultURL` and `settings.vault.vaultToken` in `local.conf`, or supply `VAULT_ADDR` and `VAULT_TOKEN` together. A file token can accompany an environment address only when the configured file address has the same origin. `VAULT_PATH` overrides the file path. Give each node a dedicated KV v1 or cubbyhole record. The default path is `cubbyhole/zerotier`, and `settings.vault.vaultPath` selects a different path. Vault settings take effect at daemon startup. [Vault KV v1 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v1)

The daemon reads the identity before starting the native node. It writes the public and private fields together, verifies the remote record, and saves the public identity in `identity.vault.public` before retiring local key files. When Vault is temporarily unavailable, a valid matching local key can keep the node running. A Vault-only node stops at startup if its remote key is missing or differs from the pinned identity. Before replacing a cubbyhole token, move the same identity to a record available with the replacement credential. To use conditional writes with KV v2, set `settings.vault.vaultKvVersion` to `2` and use a data path such as `secret/data/rusttier/node1`. Management responses and `rusttier-cli dump` omit the configured Vault token. [Vault KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2)

To upgrade a Vault-only node without a public pin, stop the old daemon and place its trusted public identity in `identity.vault.public` in the state directory before starting this version. Use a previously exported public identity or verify it against the original Vault record and the controller's registered node ID. A directory the daemon has never opened can initialize an empty Vault record with preprovisioned management and metrics credentials. If the directory was previously opened and has neither a recognized local identity nor a Vault pin, use `--initialize-identity` only when registering a new node. Importing an existing Vault record without a local private key requires the trusted public pin.

Before changing the Vault record after a collision, the daemon saves its recovery metadata in `identity.vault.rotation` and the replacement private key in a mode-0600 staging file. Startup can replay the same write or finish updating the pin after a confirmed commit. An older KV v1 or cubbyhole journal without a staged key requires confirming that any earlier write has stopped before removing the journal when the old record is still active.

First-time enrollment stores its candidate in the private `identity.vault.registration` journal. A restart reuses the candidate and requires Vault to confirm it before starting the node. To return to local identity storage, restore the matching private key and remove the Vault configuration. Startup records the change to local storage and retires the Vault pin.

Older releases could leave a private key and `identity.initializing` after either an interrupted local startup or an unfinished Vault enrollment. If the directory has neither `identity.local` nor a Vault pin, restore the configured Vault record to finish enrollment with the original key. For a known local node, restore a copy of its independently verified original public identity to `identity.vault.public` and start with Vault disabled. The daemon checks that the saved private key matches this pin, records local ownership, and retires the pin. Verify the public identity against a trusted backup or the known node ID and public key during migration.

## TAP, managed routes, and Ethernet bridging

The daemon creates a Linux TAP interface for each authorized network using `CAP_NET_ADMIN`. It opens `/dev/net/tun` first and tries `/dev/tun` if the first open fails. It reconciles assigned addresses, routes, and multicast subscriptions. `allowManaged` controls address and route installation, and `allowGlobal` opts into globally scoped prefixes. With `allowDefault` enabled, a controller-provided default route is installed as two `/1` routes while the node is online. Device-bound UDP can still use the physical default route, and more-specific LAN routes retain priority. Settings are stored in `networks.d/<network-id>.local.conf`. Use `--headless` for control-only operation without host interfaces. [Upstream Linux TAP device discovery](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/LinuxEthernetTap.cpp#L140)

RustTier caps the advertised virtual MTU at 9,869 bytes so the largest frame header still fits within seven fragments on the default UDP path. On paths with a smaller physical MTU, the core drops packets that would exceed the path's fragment limit before sending any fragment.

For Ethernet bridging, the controller designates the RustTier member as an active bridge. The `bridge` field in `rusttier-cli listnetworks --json` reports this permission. Attach the TAP and the LAN interface to a Linux bridge. For manually managed addresses, set `allowManaged=false` on the network and assign the addresses to the bridge device. [ZeroTier Layer 2 bridge setup](https://docs.zerotier.com/bridging/)

RustTier marks its managed routes with Linux route protocol number 252 so it can distinguish them from administrator routes after an unconfirmed netlink write. Reserve that number for RustTier in its network namespace. If another local tool uses it, set `settings.managedRouteProtocol` to an unused number between 200 and 252 in `local.conf` and restart the daemon.

The daemon uses ZeroTier's address scopes for `allowGlobal`. A comma-separated list of CIDRs in the per-network `allowManaged` file setting limits managed addresses and routes to prefixes contained in that list. Managed gateway routes use Linux metric 5000 so lower-metric physical routes with the same destination prefix retain priority. [ZeroTier One 1.16.2 managed network policy](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L2997)

Turning `allowManaged` off through the CLI keeps the CIDR list in `allowManagedWhitelist` while the policy is disabled. Turning it back on restores the same restrictions, including after a daemon restart, and writes the list using the original `allowManaged=<cidrs>` syntax.

RustTier accepts legacy saved values such as `allowManaged=off`. An unreadable or malformed per-network policy disables managed addresses, routes, and DNS on that network and preserves the file. After repairing the file, a settings update reloads that policy while the daemon is running.

The daemon installs directly reachable IPv4 prefixes with link scope before adding gateway routes. This lets a managed route reach a gateway through a separate on-link prefix, even when the TAP only has an IPv4 `/32`. Managed IPv6 routes can coexist with routes for the same destination that match a specific source prefix.

An installed managed default route stays active when the node temporarily loses contact with its roots. The node must be online to install missing default routes. Disabling `allowDefault` or leaving the network still removes its managed defaults. [ZeroTier One 1.16.2 managed route synchronization](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L3190)

When withdrawing a managed route, the daemon releases ownership once Linux reports that its route is gone. An administrator can take over that route by replacing it with a different routing protocol before the withdrawal.

RustTier periodically restores missing assigned addresses on its TAP. It removes managed addresses by address and prefix, and enables IPv4 secondary address promotion on the TAP when the kernel allows it. [Linux `promote_secondaries`](https://docs.kernel.org/networking/ip-sysctl.html)

Set `settings.multicoreEnabled` to `true` in `local.conf` to run TAP I/O on a separate Rust thread pool. `settings.concurrency` sets the worker and per-interface queue count. It defaults to two when at least four CPUs are available, and one otherwise. With `settings.cpuPinningEnabled` set to `true`, the workers pin to distinct CPUs from the process's allowed CPU mask. The native node retains its dedicated owner thread. [Linux multiqueue TUN/TAP](https://docs.kernel.org/networking/tuntap.html#multiqueue-tuntap-interface)

## Split DNS

The default Linux build includes the `linux-split-dns` feature. The per-network `allowDNS` setting defaults to `false`. Run `rusttier-cli set <network-id> allowDNS=true` to apply the controller's DNS servers and routing-only domain through `systemd-resolved`. The daemon periodically verifies and restores these per-link settings. The resolver must be in the same network namespace, and the daemon needs permission to inspect its `/proc/<pid>/ns/net` and configure the link. [systemd-resolved D-Bus API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html)

Stock ZeroTier One 1.16.2 on Linux accepts the same `allowDNS` setting and exposes the controller configuration through its API. Its Linux TAP logs a warning when asked to configure DNS, leaving the host responsible for resolver settings. Applications on either client can reach peers by their overlay IPs and query a DNS server directly over the overlay, including with `allowDNS=false`. [ZeroTier One 1.16.2 Linux TAP](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/LinuxEthernetTap.hpp#L55-L58)

## UDP, NAT port mapping, and TCP fallback

If public IPv4 UDP traffic is unavailable for 60 seconds, the daemon can send IPv4 underlay packets through a TCP relay while continuing to try UDP. It switches back when public IPv4 UDP traffic returns. IPv6 traffic does not reset this timer because the fallback carries IPv4 destinations only. Set `settings.allowTcpFallbackRelay` to `false` in the state directory's `local.conf` to disable fallback. Use `settings.tcpFallbackRelay` with an `IP/port` endpoint to select a relay, or set `settings.forceTcpRelay` to `true` to use TCP only. The relay uses ZeroTier's framed transport, and the protocol core still authenticates and encrypts overlay traffic. [ZeroTier TCP relay configuration](https://docs.zerotier.com/relay/)

By default the daemon opens an auxiliary UDP port for additional direct paths and a separate UDP port for router mappings. It tries NAT-PMP on the physical IPv4 gateway, then UPnP IGD. It advertises the assigned endpoint to peers, renews it, and requests removal at shutdown or when the mapping is disabled. In `local.conf`, set `settings.allowSecondaryPort` or `settings.portMappingEnabled` to `false` to disable the corresponding port. Set `settings.secondaryPort` or `settings.tertiaryPort` to choose its number. These settings reload while the daemon is running. If a requested port is busy, the daemon keeps sockets allowed by the current interface policy and retries. `--port` overrides `settings.primaryPort` at startup. In `rusttier-cli info --json`, `config.settings.listeningOn` lists bound endpoints and `portMappedAddress` shows the current mapping. [ZeroTier local configuration](https://docs.zerotier.com/config/)

For UPnP gateways that only support permanent leases, RustTier tries another external port when the first is occupied. The daemon rechecks ownership when renewing a permanent mapping. If shutdown interrupts a request, the daemon keeps its recovery record in `upnp-mappings.json` and checks ownership when it rediscovers the same gateway. If that file is full, new gateway records go in separate files under `upnp-mappings.d`. Preserve both locations when migrating state. Each gateway has a spare registration slot above the previous history limit, so a full history can be checked independently of the current lease. Delayed mappings are checked while either UPnP or NAT-PMP serves the active endpoint.

The daemon tries a new automatically assigned secondary UDP port after two minutes offline. A pause that overruns the interface poll makes a previously offline node retry immediately. A node that was online before the pause keeps its secondary port for another two minutes of offline recovery so existing peers can keep using that endpoint. The daemon opens the replacement before retiring the old sockets and keeps the mapping port and manually configured ports. [ZeroTier One 1.16.2 auxiliary port recovery](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1346)

After a detected pause or suspend, automatic TCP fallback gives UDP another 60 seconds to recover. Forced relay can carry traffic as soon as the daemon resumes. [ZeroTier One 1.16.2 fallback timing](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L3989)

## Underlay interface and path policy

Use `settings.bind` in `local.conf` to select local underlay addresses and `settings.interfacePrefixBlacklist` to exclude interface names by prefix. Both bare IP addresses and ZeroTier's `IP/port` form select an address for the configured daemon ports. A concrete `--bind` overrides the address list. A `physical` entry with `"blacklist": true` excludes a CIDR from binding and underlay traffic. Under `virtual`, use a peer's ten-digit node ID and set `blacklist` to exclude direct paths for that peer or `try` to supply numeric `IP/port` hints for a known peer that has no active direct path. When embedding the node, implement the nonblocking `WireTransport::allow_path` and `path_hint` hooks to supply your own policy. [ZeroTier local configuration](https://docs.zerotier.com/config/#local-configuration-options)

Linux link and address notifications trigger UDP rebinding when a physical interface or address is removed. The daemon retires the affected socket IDs even when Linux reuses the same interface name, address, and index. Once sockets of the affected address family are available again, the core probes the previously known direct endpoints. Periodic discovery also runs as a fallback. [ZeroTier One 1.16.2 interface recreation report](https://github.com/zerotier/ZeroTierOne/issues/2622)

When a live blacklist edit excludes an established direct path, the daemon retires that path from peer and bond selection. Clearing the exclusion lets the node probe the endpoint again without replacing the local UDP socket. Embedded hosts can call `NodeHandle::update_wire_endpoints` after changing their `allow_path` policy.

Physical peer path checks exclude endpoints inside the daemon's TAP prefixes, including manually assigned addresses. The daemon refreshes the prefixes while the TAP is running. [ZeroTier One 1.16.2 path checks](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L4073)

Automatic underlay discovery uses the upstream address scopes and skips temporary IPv6 addresses when Linux exposes the address flags. An explicit `settings.bind` entry or `--bind` can opt into a specific temporary address. The management API stays available while a configured address is missing or waiting for duplicate address detection, and the daemon binds the address once it becomes usable. [ZeroTier One 1.16.2 interface discovery](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/Binder.hpp#L223)

A `physical` entry may also set `mtu` to bound ZeroTier's UDP payload size for its CIDR. Zero uses the native default. For legacy trusted networks, a nonzero `trustedPathId` disables ZeroTier encryption and authentication on the matched path. Both peers need the same ID on that physical network. The legacy `trustedpaths` state file uses hexadecimal IDs followed by an IP prefix. `local.conf` accepts decimal IDs and overrides entries for the same prefix when it supplies a nonzero ID. The daemon reloads both files while running. Embedded hosts can set or remove individual entries through `NodeHandle::set_physical_path` or replace the table with `NodeHandle::configure_local`. [ZeroTier trusted paths](https://docs.zerotier.com/config/#trustedpathid)

## Multipath bonding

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

## Management CLI and HTTP API

Pause or resume a saved network with `rusttier-cli disable <network-id>` or `rusttier-cli enable <network-id>`. Use `all` in place of the ID for every saved network. The management API accepts `{"enabled":false}` or `{"enabled":true}` at `PUT /network/{id}/enabled` and `PUT /network/enabled`. Paused memberships show `PAUSED` in the list and retain their local policies.

In another terminal, use the Rust CLI with the same state directory.

```sh
cargo run --bin rusttier-cli -- -D ./node-state info
cargo run --bin rusttier-cli -- -D ./node-state listnetworks --json
```

Use `rusttier-cli service status` to query the installed system service. The `start`, `stop`, and `restart` subcommands work even before the management API starts. Use `service startup` to inspect the boot policy. On Linux and Windows, `service enable` and `service disable` select automatic or manual startup without changing the current running state. On macOS the startup policy is read-only in the CLI. Pass `--json` to read the `status` and `startup` fields. Use `info` to query the running node's overlay connectivity.

Use `rusttier-cli --help` for peer queries and membership commands. `listpeers` prints the ZeroTier text columns and appends send and receive ages to the preferred endpoint. `peers` shows the ages in separate columns with the direct or relay state. Ages are in milliseconds, and `-1` means the timestamp is unavailable. `listnetworks` includes the virtual MAC and assigned addresses. Use `-j` for the ZeroTier One JSON mode. RustTier also accepts `--json` for typed network properties, Moon state and diagnostic reports. Both `rusttier-cli` and the ZeroTier One 1.16.2 CLI can run these commands with `-D./node-state`. The HTTP API uses the `X-ZT1-Auth` header.

The default `peer-display-names` feature shows names next to node IDs in `rusttier-cli peers` when any are known. Pass `--names` to show the column with placeholders even before names are learned, or `--no-names` to hide it and skip name queries. `listpeers` and legacy `-j` keep the upstream format. `peers --json` and `peer <node-id>` include available names and their sources. In the HTTP API, request them with `GET /peer?names=true` or `GET /peer/<node-id>?names=true`.

Set `settings.peerAliases` to a JSON object keyed by 10-digit node IDs for locally preferred names. For example, `{"settings":{"peerAliases":{"123456789a":"Home NAS","123456789b":"Home NAS"}}}` gives two nodes the same label. Set `settings.displayName` to opt in to reporting a name to authenticated RustTier peers that request it. A first lookup can show the node ID alone while the response is pending. Changes to either setting reload while the daemon runs.

Use `rusttier-cli name "Office gateway"` to set the reported name and `rusttier-cli peer-alias 123456789a "Home NAS"` to label a peer locally. Omit the name argument to read the current value. Use `--clear` to delete it. Aliases take precedence on this device, and several node IDs may share a label. The management API reads settings at `GET /config/peer-names` and accepts individual edits at `PATCH /config/peer-names`.

`rusttier-cli peers` lists known controller-certified addresses as `address@network-id`. The JSON response from `peers --json` or `peer <node-id>` returns each address and its network ID in `networkIps`. Request the field through `GET /peer?ips=true` or `GET /peer/<node-id>?ips=true`. The client reads address credentials it has already learned on networks where it is authorized.

Run `rusttier-cli speed-test <peer-id> --network <network-id>` to measure the current path to a RustTier peer. Both nodes verify each other's credentials on the selected network. Private networks use signed membership certificates, including members without a controller-certified IP. Public networks require signed IP ownership credentials. With no `--network`, the SDK selects the lowest verified shared network ID. If no shared membership has been verified, it can request the peer's credentials on the only locally authorized network. The desktop Peers detail panel offers the same test with network and duration selection.

Use `--mode ping|download|upload|both`; the default is `both`. The initiating node runs an authenticated latency/jitter measurement, then download, then upload. The responder executes one requested operation at a time and does not select the next phase. Ping here measures the authenticated RustTier path, not system ICMP. A result omits directions that were not requested and jitter when there are not enough samples.

Independent transfers default to two seconds per direction with no fixed application rate or byte cap; `--duration-ms` controls the measurement window. The responder still requires authenticated shared-network credentials, limits concurrent sessions and rejects work outside the session deadline. Effective throughput still depends on the selected path and transport. `--max-bytes-per-second` and `--max-bytes-per-direction` are opt-in caps for existing callers; setting either uses the bounded mode. The legacy speed-test endpoints retain their prior traffic caps.

Use `--json` or authenticated `POST /peer/{id}/measurement` for structured results. Send `{"mode":"both","request":{"networkId":"0123456789abcdef"}}`, with optional `durationMs`, `maxBytesPerSecond`, and `maxBytesPerDirection` inside `request`. For live progress, use `Accept: application/x-ndjson`. The bounded stream sends best-effort observations followed by a terminal result or HTTP error frame. Disconnecting cancels pending work. For pre-existing callers the old `/speed-test` routes keep their original request and response contract.

When a `both` run confirms the download but fails during upload, `speed-test` and `speed-test-moon` can still display the confirmed download. The command exits with failure. In CLI JSON, check `outcome` first. A `timed-out` or `measurement-unconfirmed` outcome can carry a top-level `confirmed.download` object with `bytesReceived`, `bytesSent`, `durationMs` and `bitsPerSecond`. An absent direction has no confirmed result. Do not count it as zero throughput. The successful two-way JSON format is unchanged.

For NDJSON clients, read `reply.outcome` and the optional sibling `confirmed` from the terminal result frame. Plain JSON HTTP responses keep their existing shape. Progress samples alone never establish a completed transfer. Cancellation and authorization failures discard partial results. See [measurement windows](embedding.md) for the timing rules and the zero sender count on uncapped Moon TCP downloads.

A daemon built with `peer-speed-test` responds to authenticated requests by default. Use `rusttier-cli speed-test-responder` to read the setting, or append `true` or `false` to change it. The authenticated management route is `GET /config/peer-speed-test-responder` or `PATCH` with `{"enabled":false}`. This updates `settings.peerSpeedTestResponder` in the daemon state directory's `local.conf` atomically (typically `/var/lib/rusttier-one/local.conf` on packaged Linux). The service also applies valid manual changes during configuration reload. Disabling cancels inbound tests and rejects new inbound requests; locally initiated tests and shared-network authorization are unchanged.

The new routes never retry with the legacy whole-test protocol. A missing route requires updating the local service. `measurement-unconfirmed` means the requested operation did not complete its handshake. A timeout alone cannot tell you whether the remote peer supports the operation.

Use `rusttier-cli speed-test-support <peer-id> --network <network-id>` to check the peer before sending a test. If the selected private network is active and the peer is known, the check can request its signed credentials before exchanging capability messages. This works before either node forwards virtual network traffic. The reply reports support for current-path tests and exact Moon endpoint tests. The management API exposes the same check through `POST /peer/{id}/speed-test/support` with an optional `networkId`.

The desktop checks support when you first expand a peer or Moon. The dedicated **Speed test** action is in the peer details or at the end of each Moon endpoint row. The legacy support check does not prove that the peer can execute the new independent operations.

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

## Local configuration and live reload

The authenticated `GET /config` endpoint returns the accepted `local.conf` configuration. Send a JSON object up to 2 MiB to `POST /config/settings` or `PUT /config/settings` to replace the specified keys under `settings`. The daemon checks for changes once per second and reloads UDP bind addresses, auxiliary ports, port mapping, TCP relay, interface filters, physical and per-peer path policies, bonding profiles and assignments, management CIDRs, `encryptedHelloEnabled`, `lowBandwidthMode`, and `enableMetrics`. Peers with an unchanged bonding policy keep their current bond. An invalid edit leaves the previous configuration active. After a successful file replacement, a directory sync failure (500) or immediate responder update failure (503) returns a JSON body with `published: true`, `directorySync` and `responderPending`. Check the visible configuration before retrying. A confirmed directory sync describes file durability only. Other live options still follow the reload cycle. Restart to apply changes to the primary UDP and management TCP port, TAP worker settings, and `enableWebServer`. `GET /status` includes the effective transport settings, peer-observed UDP endpoints, and the signed planet's ID and timestamp. `GET /health` reports whether the node is online and its version without requiring an API token.

An absent or zero-byte `local.conf` uses defaults at startup and preserves the last accepted configuration while the daemon is running. Write `{}` to reset the live settings to their defaults. Client switches read by the original daemon as booleans also accept legacy JSON numbers and strings such as `0`, `1`, `"False"`, and `"True"`. The configuration API preserves the original JSON values. [Upstream config reader](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1554) · [Upstream boolean parser](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/OSUtils.cpp#L525)

Port settings, physical path MTUs, TAP concurrency, and numeric bonding settings accept decimal strings as well as JSON numbers. For example, `"secondaryPort": "10993"` selects UDP port 10993. Bonding quality limits and weights also accept quoted decimals. Normal range and profile validation applies, and the configuration API keeps the original representation. [Upstream numeric parser](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/osdep/OSUtils.cpp#L469)

Management writes merge into the current global or per-network settings file and return HTTP 409 if a file edit is detected before publishing the update. To guarantee ordering, coordinate direct file edits with management writes. The global settings API returns HTTP 413 if its serialized output would exceed the 4 MiB read limit.

## Management listeners, web assets, and metrics

Set `settings.enableWebServer` to `true` and restart to serve files from the state directory's `app/` directory at `/app/`. RustTier creates the directory if needed. A single-page app placed at `app/<name>/index.html` handles extensionless routes under `/app/<name>/`. Only regular files reached without symbolic links are served. The HTTP listener's source restrictions apply to app requests. App files are readable without a token, and management endpoints retain their token requirements. [ZeroTier One 1.16.2 web server](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1778)

Management clients can pass `?jsonp=dashboard.ready` to receive JSON API responses as JavaScript callback invocations. Callback names use dot-separated ASCII identifiers with letters, digits, underscores, or dollar signs. An identifier starts with a letter, underscore, or dollar sign. The usual authentication applies, and successful Prometheus scrapes retain their text format. [ZeroTier One 1.16.2 response formatter](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L1759)

Set `settings.allowManagementFrom` to an array of IPv4 or IPv6 CIDRs to allow management from those source networks. A bare IP authorizes that single address. The daemon reconfigures each address family's listener while running and checks the current source rules on every request, including requests on existing HTTP connections. Management and metrics endpoints still require their respective tokens. Set `allowManagementFrom` to `null` or `[]` to return to loopback listeners. If a new listener cannot bind, the daemon attempts to restore the previous listener and retries while enforcing the new source rules. If the IPv6 loopback port is busy at startup, the daemon keeps IPv4 management available while retrying the IPv6 listener. [ZeroTier client configuration](https://docs.zerotier.com/config/#local-configuration-options)

Set `settings.enableMetrics` to `true` in `local.conf` to export Prometheus client metrics. `GET /metrics` serves the snapshot from `metrics.prom`, which the daemon updates every five seconds in its state directory with mode 0600. Use `Authorization: Bearer <token>` with the value in `metricstoken.secret` to scrape the endpoint. The metrics token is scoped to `/metrics`. Metrics cover packet types and errors, network and peer activity, and bytes sent and received over UDP and TCP. [ZeroTier metrics tutorial](https://docs.zerotier.com/metrics-monitoring/)

Compare deltas of `rusttier_queue_rejections_total{queue,reason}` at both ends of a test. The fixed queues are `udp_rx`, `relay_rx`, `wire_tx`, `port_rx`, and Linux `tap_tx` for multi-queue writes. Reasons distinguish `full` from `closed`. The single-queue TAP keeps one guarded write pending and applies backpressure. `rusttier_fragment_groups_rejected_total` overlaps wire refusals. Do not add the two counts. `rusttier_transport_send_errors_total` counts failures after local admission. Monitor network changes and counter resets independently.

## Single sign-on

If `rusttier-cli listnetworks` shows `AUTHENTICATION_REQUIRED`, open the displayed login URL in a browser on the machine running the daemon. The authenticated network API also reports `ssoEnabled`, `authenticationURL`, and `authenticationExpiryTime`. For OIDC, the daemon starts a browser login through a one-time callback at `http://localhost:9993/sso` and renews authorization when the provider supplies a refresh token. If the daemon uses a custom HTTP port, register the corresponding callback URL with the provider. The node requests fresh network configuration once the authorization service accepts the verified ID token. [ZeroTier SSO documentation](https://docs.zerotier.com/sso/)

Place `sso-auth.template.html` in the state directory to customize the browser's `/sso` result page. The template receives the hexadecimal `networkId`, the boolean `isError`, and the human-readable `messageText`. Use `exists("networkId")` to check whether the callback matched a login or `default(networkId, "")` to supply a fallback value. Templates support HTML-escaped variable interpolation and Jinja conditionals, including Inja's `else if` and `##` line statements. The daemon reads the template for each callback and uses the built-in page if the file is unavailable or cannot be rendered. [ZeroTier One 1.16.2 callback handler](https://github.com/zerotier/ZeroTierOne/blob/1.16.2/service/OneService.cpp#L2496)

## Identities, Moons, and Planets

Use `rusttier-cli listmoons` to inspect loaded Moon definitions, `rusttier-cli orbit <world-id> <seed-id>` to request a definition from a seed, or `rusttier-cli deorbit <world-id>` to remove it. With a signed `.moon` file already under `moons.d`, `rusttier-cli orbit <world-id>` loads it directly. Use `listmoons --managed` or `moon <world-id> --managed` to see the same pending orbits, local names, and signed endpoint extensions as the desktop app. The legacy Moon API remains available for the upstream CLI.

`moon`, `orbit`, and `deorbit` accept the zero-padded IDs printed by `listmoons` when managing an original ZeroTier daemon. After a seeded `orbit`, use `--json` to see whether the signed definition is still pending.

With the default `moon-endpoints` feature, publish each root's endpoints in the signing template. The two endpoint lists are merged and deduplicated. The standard signed definition includes numeric UDP endpoints from either list. DNS and TCP entries are carried in an independently signed attachment to the same `.moon` file. RustTier peers request the attachment during orbit and refresh. Stock peers receive the standard World without the attachment.

```json
{
  "roots": [
    {
      "identity": "<root public identity>",
      "stableEndpoints": ["192.0.2.2/9993"],
      "rusttierEndpoints": [
        "udp://moon.example.net:9993",
        "udp://[2001:db8::2]:19993",
        "tcp://moon.example.net:443",
        "tcp://192.0.2.2:8443"
      ]
    }
  ]
}
```

Use `rusttier-cli reload-moon <world-id>` after publishing a newly signed revision to `moons.d/<world-id>.moon` on the root. The loaded root continues to use its last accepted revision if the replacement fails verification. Clients with a direct path ask trusted roots for updates. Old deployments can still use `settings.moonEndpoints` for Worlds without a signed attachment. An explicitly empty `rusttierEndpoints` list retires those local candidates for the World.

On a RustTier Moon root, set `settings.moonTcpListen` to the local TCP addresses and ports, such as `["0.0.0.0:443", "[::]:8443"]`. The root must load the signed definition containing its own identity. The daemon probes UDP first and attempts configured TCP paths when UDP is unavailable. It verifies the root's ZeroTier identity over TCP and prefers UDP when it becomes available. `tcpFallbackRelay` continues to select the legacy TCP-to-UDP relay. Stock ZeroTier clients use the numeric UDP endpoints in the signed definition.

The daemon re-resolves hostnames every 15 seconds through the operating system's resolver and probes new addresses. The resolver needs to be reachable before the overlay comes up. A failed lookup can reuse its last successful answer for up to 60 seconds. Numeric addresses and hostnames can be used together, and changes to the DNS answers apply to the matching hostname entries.

Use `rusttier-cli probe-moon <world-id>` to test advertised endpoints or filter with `--transport udp|tcp`, `--root <node-id>`, or `--endpoint <url>`. The management API exposes the same operation through `POST /moon/{id}/probe`. It reports each attempted address and verifies an authenticated reply on that address and transport. A successful TCP connection without the expected Moon response is reported as unverified. Use `--json` for automation. The command returns 0 when at least one address is verified, 1 when none are verified, and 2 if the request cannot run.

Use `rusttier-cli moon-preference <world-id> --root <node-id> --endpoint <url>` to prefer a configured endpoint for that Moon root. Omit both options to show the saved choice, or use `--auto` to clear it. The desktop app offers the same options under Peers → Moon orbits and exposes the choice via `GET`, `PUT` and `DELETE /moon/{id}/preference`. A preferred path becomes eligible after a direct, authenticated HELLO reply. Automatic paths remain available and take over after a preferred path closes or lacks a verified reply for 15 seconds. The daemon keeps testing the preferred endpoint so it can resume use when it recovers. These choices apply to paths to the selected root and are stored locally alongside the daemon state.

Broadcast bonding sends Ethernet frames and extended Ethernet frames across all eligible bonded paths, even when the destination is a Moon root with a preferred endpoint. Other traffic uses the preferred endpoint while it qualifies for selection.

With both `moon-endpoints` and `peer-speed-test` enabled, use `rusttier-cli speed-test-moon <world-id> --root <node-id> --endpoint <url>` or choose **Speed test** on a desktop Moon endpoint. The daemon selects a shared authorized network automatically unless you specify `--network`. When a hostname resolves to multiple addresses, the daemon authenticates the root on the chosen protocol and port before measuring one address. The result reports the actual address used. Use `--address` to pin one current DNS answer. The same `--mode` values apply. For authenticated `POST /moon/{id}/measurement`, place `root`, `endpoint`, optional `address`, and peer limits under `request`, with the limits in its `options` field. The selected physical endpoint is held for every phase.

For independent UDP measurements the daemon ranks existing sockets by route, interface policy and primary port. Even a single DNS answer and a known network membership require a fresh authenticated probe. The daemon tries at most eight address/socket pairs sequentially within six seconds. Once a root responds on the selected pair, the daemon pins all operations to that socket. A binding, policy or route change can interrupt the run. Start a new test to measure the new path. There is no automatic switch to TCP, a relay or another peer path.

Inspect the optional `diagnostics` object beside `outcome` in JSON, or beside `reply` in the terminal NDJSON frame. It includes `candidateCount`, `attemptedCount`, `attemptedPath`, `selectedPath`, `stage` and `reason`. Each path identifies the remote address, local address and port, interface when available and the process-local socket ID. A null selected path means no pair qualified. `no-direct-path` means no eligible socket could be used. `path-authentication-failed` means none of the attempted pairs produced an authenticated response. `handshake-timeout` occurs after qualification. Only an explicit negative endpoint capability yields `unsupported`. A `path-changed` or `transfer-failed` result cannot establish a completed run. Missing measurements remain unknown.

For a bounded two-second test, add `--duration-ms 2000 --max-bytes-per-second 1048576 --max-bytes-per-direction 2097152` or select **2 s** and **1 MiB/s** in the desktop dialog. Limits apply separately to each direction and count test payload. Protocol overhead is additional.

An uncapped Moon TCP download times the receiving window from the first accepted payload and reports throughput from bytes delivered within that window. It does not wait for a sender report: in structured results, download `bytesSent` is zero (unknown), while `bytesReceived` is the measured value. A download that receives no payload can still time out. Upload and capped, UDP, or legacy downloads keep their existing result semantics.

Convert a RustTier Moon signing template for ZeroTier One's `genmoon` with:

```sh
rusttier-idtool export-zerotier-moon moon.json -o moon.zerotier.json
zerotier-idtool genmoon moon.zerotier.json
```

The exported template retains the existing World ID, root identities, and signing keys. It includes only numeric UDP stable endpoints, and export fails if there are none. Keep the JSON private because it contains the signing key. `-o` uses the same atomic file publication as `genmoon`; omitting it prints the JSON.

Use `rusttier-idtool generate <secret-file> [public-file]` to create a ZeroTier identity. With both paths supplied, an optional third argument selects a hexadecimal node-address prefix. The tool creates private files and keeps any existing files at the requested paths intact. `validate` checks the key and address, `getpublic` exports the public identity, and `sign` and `verify` use ZeroTier-compatible signatures. `verify` accepts a hexadecimal signature directly or a path to a file containing it. Embedded hosts can use the same operations through `rusttier::Identity`. [ZeroTier identity format](https://docs.zerotier.com/protocol/#addressing)

Use `rusttier-idtool initmoon identity.public` to print a Moon template containing its signing secret. Set `umask 077` before redirecting it to a file. Edit the root's `stableEndpoints` with numeric `IP/port` entries, then run `rusttier-idtool genmoon moon.json`. Install the resulting `<world-id>.moon` in `moons.d`. The command also signs definitions with `worldType` set to `planet`. The same operations are available to embedded hosts through `WorldSigningKey` and `sign_world`.

To bootstrap a private Planet, set `worldType` to `planet` and install the signed output as `planet` in the state directory of the root and each client before startup. A subsequent revision keeps the same world ID and uses a newer timestamp. Sign it with the key named by the previous revision's `updatesMustBeSignedBy`. To rotate that key, put the next public key in the new revision while signing it with the currently trusted key.

See [testing and interoperability](testing.md) for the Linux acceptance suite and individual scenarios.
