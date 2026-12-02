#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

# Shadow /dev in the test namespace while retaining access to its device nodes.
exec unshare -Urnm --propagation private sh -ceu '
    devices=$(mktemp -d)
    shadowed=false
    cleanup() {
        if "$shadowed"; then
            umount /dev
        fi
        if mountpoint -q "$devices"; then
            umount -l "$devices"
        fi
        rmdir "$devices"
    }
    trap cleanup EXIT
    mount --rbind /dev "$devices"
    test -c "$devices/net/tun"
    mount -t tmpfs -o mode=755 tmpfs /dev
    shadowed=true
    for name in null zero random urandom; do
        ln -s "$devices/$name" "/dev/$name"
    done
    ln -s "$devices/net/tun" /dev/tun
    test -c /dev/tun
    test ! -e /dev/net/tun
    python3 -u tests/linux-interop.py --isolated "$@"
' rusttier-legacy-tun "$@"
