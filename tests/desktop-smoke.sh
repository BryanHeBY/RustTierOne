#!/usr/bin/env bash
# Verify that the shared GPUI window opens against a real local daemon.
set -euo pipefail

bin=$1
work=$(mktemp -d)
daemon=
desktop=
cleanup() {
    for process in "$desktop" "$daemon"; do
        if [[ -n $process ]]; then
            kill "$process" 2>/dev/null || true
            wait "$process" 2>/dev/null || true
        fi
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
export XDG_RUNTIME_DIR="$work"
unset WAYLAND_DISPLAY
"$bin/rusttier-one" --state-dir "$work/node" --port 0 --headless --bind 127.0.0.1 >"$work/node.log" 2>&1 &
daemon=$!
for _ in {1..100}; do
    if [[ -s $work/node/rusttier-one.port ]]; then
        break
    fi
    sleep .1
done
if [[ ! -s $work/node/rusttier-one.port ]]; then
    cat "$work/node.log" >&2
    exit 1
fi
"$bin/rusttier-cli" -D "$work/node" join 123456789a000001
"$bin/rusttier-desktop-ui" -D "$work/node" --language zh-CN >"$work/desktop.log" 2>&1 &
desktop=$!
if ! timeout 35 xdotool search --sync --onlyvisible --name '^RustTierOne$'; then
    cat "$work/desktop.log" >&2
    exit 1
fi
kill -0 "$desktop"
