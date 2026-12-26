# RustTierOne KernelSU Daemon Module

Runs the Android Bionic (`aarch64-linux-android` or `x86_64-linux-android`) `rusttier-one` daemon under KernelSU so the
separate `RustTierOne KSU` APK (`org.rusttier.android.ksu`) can control it over a
peer-authenticated Unix domain socket with **zero root permissions**.

The module ships `skip_mount` and does **not** contain a `system/` overlay, so it requires
no metamodule, no `meta-overlayfs`, no bind mounts, and no global `PATH` edits.

## Packaging

```sh
bash packaging/android-kernelsu/build.sh \
    0.1.0 \
    target/aarch64-linux-android/release/rusttier-one \
    target/local-release
```

The default output is `target/local-release/rusttier-one-v0.1.0-android-arm64-kernelsu.zip`.
For x86_64, use `target/x86_64-linux-android/release/rusttier-one` and pass `x86_64` after the output directory.
The packager verifies the ELF architecture and the installer checks the device architecture.
Use `bash packaging/android-local-release.sh OUTPUT_DIR ABI` with local signing configured
to build both APKs and the module for one ABI (`arm64-v8a` by default or `x86_64`).

## Runtime layout

- State directory: `/data/local/rusttier-one` (`0700 root:root`, preserved on uninstall; automatically migrated from legacy `/data/adb/rusttier-one` when absent)
- Module config: `/data/local/rusttier-one/ksu.conf` (`0600 root:root`)
- Socket directory: `/dev/rusttier-one` (`0750 root:<app_uid>`, SELinux `rusttier_sock_file`)
- Socket path: `/dev/rusttier-one/rusttier.sock` (`0660 root:<app_uid>`, `SO_PEERCRED` allowlist)
- Policy routing: custom table `250`, IPv4/IPv6 `ip rule` priority `9500`
- CLI wrapper: `/data/adb/modules/rusttier-one/bin/rusttier-cli` (no `/system/bin` mount)

## CLI usage

Invoke the wrapper directly by absolute path:

```sh
/data/adb/modules/rusttier-one/bin/rusttier-cli info
```

Or add the module `bin/` directory to `PATH` inside your SSH/terminal session profile:

```sh
export PATH="/data/adb/modules/rusttier-one/bin:$PATH"
rusttier-cli info
```

Set `RUSTTIER_STATE_DIR` to override the default `/data/local/rusttier-one` state directory:

```sh
RUSTTIER_STATE_DIR=/path/to/state /data/adb/modules/rusttier-one/bin/rusttier-cli info
```

## After installing or reinstalling `RustTierOne KSU`

Android assigns a new UID on uninstall/reinstall. Open KernelSU Manager → Modules →
**RustTierOne Daemon** → **Action** to refresh `org.rusttier.android.ksu`'s UID allowlist
and restart the daemon. The APK itself never requests root.

## On-device verification checklist (SELinux Enforcing)

```sh
getenforce
ls -ldZ /dev/rusttier-one /dev/rusttier-one/rusttier.sock
ip rule show
ip route show table 250
/data/adb/modules/rusttier-one/bin/rusttier-cli info
/data/adb/modules/rusttier-one/bin/rusttier-cli status
dmesg | grep -i avc | grep -i rusttier || true
```
