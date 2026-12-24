# RustTierOne KernelSU Daemon Module

Runs the Android Bionic (`aarch64-linux-android`) `rusttier-one` daemon under KernelSU so the
separate `RustTierOne KSU` APK (`org.rusttier.android.ksu`) can control it over a
peer-authenticated Unix domain socket with **zero root permissions**.

## Packaging

```sh
bash packaging/android-kernelsu/build.sh \
    0.1.0 \
    target/linux-musl-tar/rusttier-one-v0.1.0-linux-aarch64-musl.tar.gz \
    target/android-kernelsu
```

Output: `target/android-kernelsu/rusttier-one-v0.1.0-android-arm64-kernelsu.zip`.

## Runtime layout

- State directory: `/data/local/rusttier-one` (`0700 root:root`, preserved on uninstall; automatically migrated from legacy `/data/adb/rusttier-one` when absent)
- Module config: `/data/local/rusttier-one/ksu.conf` (`0600 root:root`)
- Socket directory: `/dev/rusttier-one` (`0750 root:<app_uid>`, SELinux `rusttier_sock_file`)
- Socket path: `/dev/rusttier-one/rusttier.sock` (`0660 root:<app_uid>`, `SO_PEERCRED` allowlist)
- Policy routing: custom table `250`, IPv4/IPv6 `ip rule` priority `9500`
- CLI wrapper: `/system/bin/rusttier-cli`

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
rusttier-cli status
dmesg | grep -i avc | grep -i rusttier || true
```
