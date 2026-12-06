#!/bin/sh
# Run the executables from an extracted Linux release archive.
set -eu

archive=$1
version=$2
runner=${3:-}
work=$(mktemp -d)
daemon=
stop_node() {
    if [ -n "$daemon" ]; then
        kill "$daemon" 2>/dev/null || true
        wait "$daemon" 2>/dev/null || true
        daemon=
    fi
}
cleanup() {
    stop_node
    rm -rf -- "$work"
}
run_program() {
    if [ -n "$runner" ]; then
        set -- "$runner" "$@"
    fi
    "$@"
}
start_node() {
    (
        if [ -n "$runner" ]; then
            set -- "$runner" "$@"
        fi
        exec "$@"
    ) >"$work/node.log" 2>&1 &
    daemon=$!
    for attempt in $(seq 1 100); do
        if [ -s "$work/state/rusttier-one.port" ]; then
            return 0
        fi
        if ! kill -0 "$daemon" 2>/dev/null; then
            break
        fi
        sleep .1
    done
    cat "$work/node.log" >&2
    return 1
}
read_network_device() {
    run_program "$binary" -q -D "$work/state" network "$1" |
        jq -er 'select(.status == "OK" and .enabled == true) | .portDeviceName | select(length > 0 and . != "-")'
}
trap cleanup EXIT
tar -xzf "$archive" -C "$work"
bundle="$work/$(basename "$archive" .tar.gz)"
for name in README.txt LICENSE LICENSE-MPL.txt UPSTREAM.md; do
    test -s "$bundle/$name"
done
binary="$bundle/bin/rusttier-one"
case "${bundle##*/}" in
    *-musl)
        case "${bundle##*/}" in
            *-x86_64-musl) machine='Advanced Micro Devices X86-64' ;;
            *-aarch64-musl) machine=AArch64 ;;
            *) exit 1 ;;
        esac
        test "$(LC_ALL=C readelf -hW "$binary" | sed -n 's/^ *Machine: *//p')" = "$machine"
        if readelf -lW "$binary" | grep -q 'INTERP' || readelf -dW "$binary" | grep -q '(NEEDED)'; then
            printf '%s\n' 'The musl executable has a dynamic loader or shared library dependency' >&2
            exit 1
        fi
        test "$(run_program "$binary" --version)" = "rusttier-one $version"
        test "$(run_program "$binary" -q --version)" = "rusttier-cli $version"
        test "$(run_program "$binary" -i --version)" = "rusttier-idtool $version"
        start_node "$binary" --state-dir "$work/state" --port 0 --bind 127.0.0.1
        identity=$(run_program "$binary" -q -D "$work/state" --json status | jq -er '.address | select(test("^[0-9a-f]{10}$"))')
        network=ff5f645f65000000
        run_program "$binary" -q -D "$work/state" join "$network"
        device=
        for attempt in $(seq 1 100); do
            if device=$(read_network_device "$network") && ip link show dev "$device" >/dev/null 2>&1; then
                break
            fi
            sleep .1
        done
        if ! ip link show dev "$device"; then
            run_program "$binary" -q -D "$work/state" network "$network" >&2 || true
            cat "$work/node.log" >&2
            exit 1
        fi
        stop_node
        test ! -e "$work/state/rusttier-one.port"
        start_node "$binary" --state-dir "$work/state" --port 0 --bind 127.0.0.1
        test "$(run_program "$binary" -q -D "$work/state" --json status | jq -er '.address')" = "$identity"
        ;;
    *)
        for program in rusttier-one rusttier-cli rusttier-idtool; do
            test "$(run_program "$bundle/bin/$program" --version)" = "$program $version"
        done
        start_node "$binary" --state-dir "$work/state" --port 0 --headless --bind 127.0.0.1
        run_program "$bundle/bin/rusttier-cli" -D "$work/state" info
        ;;
esac
