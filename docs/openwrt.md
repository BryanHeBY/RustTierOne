# OpenWrt service packages

RustTierOne provides packages for OpenWrt 24.10 (OPKG) and 25.12 (APK v3). Both use the same statically linked RustTier daemon as the corresponding Linux musl release archive. CI builds the native packages alongside the archive and includes them in the tag release and its SHA-256 checksums. [OpenWrt package manager documentation](https://openwrt.org/docs/guide-user/additional-software/apk)

## Choose a package

Check the package architecture on the router.

```sh
opkg print-architecture  # OpenWrt 24.10
apk --print-arch          # OpenWrt 25.12
```

| OpenWrt architecture | Example target | Package suffix |
| --- | --- | --- |
| `x86_64` | x86/64 | `x86_64` |
| `aarch64_generic` | ARM SystemReady armv8 | `aarch64_generic` |
| `aarch64_cortex-a53` | MediaTek Filogic, including OpenWrt One | `aarch64_cortex-a53` |

The two ARM64 packages use the same generic AArch64 executable. Other OpenWrt package architectures, including ARMv7, have no native package in this release set. [ARM SystemReady target](https://github.com/openwrt/openwrt/blob/v25.12.6/target/linux/armsr/armv8/target.mk), [MediaTek Filogic target](https://github.com/openwrt/openwrt/blob/v25.12.6/target/linux/mediatek/filogic/target.mk)

## Install and manage the service

Verify the package against the release's `SHA256SUMS` and copy it to the router. Use the command for your package manager, replacing the version and architecture in this example. The package manager resolves `kmod-tun` and `ca-bundle` through the router's configured feeds. The release APK has no OpenWrt repository signature.

```sh
opkg update
opkg install /tmp/rusttier-one_0.1.0-r1_x86_64.ipk
```

```sh
apk update
apk add --allow-untrusted /tmp/rusttier-one-0.1.0-r1-x86_64.apk
```

The package registers `/etc/init.d/rusttier-one` with procd and enables and starts the service on first install. Manage start, stop, and boot settings with the init script.

```sh
/etc/init.d/rusttier-one status
rusttier-cli status
rusttier-cli join <network-id>
rusttier-one -i --help
```

The daemon creates `/etc/rusttier-one` for its private identity, network memberships, Moon data and configuration. Package upgrades and removal preserve this directory. OpenWrt's sysupgrade backup includes it when the upgrade keeps settings. That backup contains node credentials, so keep it private.

## Build from the existing Linux archives

On a Linux x86-64 host with GNU tar, binutils, curl and zstd, run the following from the repository root with the same version as the workspace.

```sh
version=0.1.0
bash packaging/openwrt/fetch-tools.sh target/openwrt-tools
bash packaging/openwrt/build.sh "$version" \
  "rusttier-one-v$version-linux-x86_64-musl.tar.gz" \
  "rusttier-one-v$version-linux-aarch64-musl.tar.gz" \
  target/openwrt-tools target/openwrt
```

The build checks both binaries for the expected ELF architecture and static linkage, then unpacks each package and compares its installed files with the staged payload. It also installs the x86-64 APK into an offline root and runs the installed daemon's version command.
