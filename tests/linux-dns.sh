#!/bin/sh
set -eu

resolve=${SYSTEMD_RESOLVED_BIN:-/usr/lib/systemd/systemd-resolved}
if [ ! -x "$resolve" ]; then
    echo "systemd-resolved executable not found at $resolve" >&2
    exit 1
fi
cd "$(dirname "$0")/.."

mode=test
if [ "${1:-}" = "--serve" ]; then
    # The interoperability harness has already isolated the network and
    # assigned subordinate IDs to this process.
    mode=serve
    set --
elif [ "$(id -u)" -eq 0 ]; then
    set --
else
    user=$(id -un)
    users=$(getsubids "$user" | awk 'NR == 1 { print "1:" $3 ":" $4 }')
    groups=$(getsubids -g "$user" | awk 'NR == 1 { print "1:" $3 ":" $4 }')
    : "${users:?missing subordinate UID range}"
    : "${groups:?missing subordinate GID range}"
    set -- --map-root-user "--map-users=$users" "--map-groups=$groups"
fi
if [ "$mode" = test ]; then
    set -- --net "$@"
fi

exec unshare --mount --propagation private "$@" sh -ceu '
    mount -t tmpfs -o mode=755 tmpfs /run
    mkdir -p /run/dbus /run/systemd
    ip link set lo up
    export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/rusttier-test
    export RUSTTIER_TEST_SYSTEM_RESOLVED=1

    cat >/run/rusttier-bus.conf <<"BUS"
<busconfig>
    <type>system</type>
    <listen>unix:path=/run/dbus/rusttier-test</listen>
    <auth>EXTERNAL</auth>
    <policy context="default">
        <allow user="*"/>
        <allow own="*"/>
        <allow send_destination="*"/>
        <allow receive_sender="*"/>
    </policy>
</busconfig>
BUS
    dbus-daemon --config-file=/run/rusttier-bus.conf --nofork --nopidfile >/run/bus.log 2>&1 &
    bus=$!
    resolver=
    cleanup() {
        if [ -n "$resolver" ]; then
            kill "$resolver" 2>/dev/null || true
            wait "$resolver" 2>/dev/null || true
        fi
        kill "$bus" 2>/dev/null || true
        wait "$bus" 2>/dev/null || true
    }
    trap cleanup EXIT
    trap "exit 130" INT
    trap "exit 143" TERM

    i=0
    until [ -S /run/dbus/rusttier-test ]; do
        i=$((i + 1))
        if ! kill -0 "$bus" 2>/dev/null || [ "$i" -ge 60 ]; then cat /run/bus.log >&2; exit 1; fi
        sleep .05
    done

    "$1" >/run/resolver.log 2>&1 &
    resolver=$!
    i=0
    until busctl --address="$DBUS_SYSTEM_BUS_ADDRESS" status org.freedesktop.resolve1 >/run/status 2>/run/status.error; do
        i=$((i + 1))
        if ! kill -0 "$resolver" 2>/dev/null || [ "$i" -ge 60 ]; then cat /run/resolver.log /run/status.error >&2; exit 1; fi
        sleep .05
    done

    if [ "$2" = serve ]; then
        printf "%s\n" ready
        wait "$resolver"
    elif ! cargo test --offline -p rusttier-daemon system_resolver_applies_and_removes_tap_configuration -- --ignored --nocapture; then
        cat /run/resolver.log >&2
        exit 1
    fi
' sh "$resolve" "$mode"
