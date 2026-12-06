#!/usr/bin/env bash
# Verify the desktop launcher reuses its tray process and opens a single window.
set -euo pipefail

bin=$1
work=$(mktemp -d)
daemon=
desktop=
compositor=
cleanup() {
    for process in "$desktop" "$compositor" "$daemon"; do
        if [[ -n $process ]]; then
            kill "$process" 2>/dev/null || true
            wait "$process" 2>/dev/null || true
        fi
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
export XDG_RUNTIME_DIR="$work"
export XDG_CONFIG_HOME="$work/config"
export XDG_CACHE_HOME="$work/cache"
unset WAYLAND_DISPLAY
desktop_args=()
if [[ ${2:-} == --installed ]]; then
    # Old Xvfb servers cannot present Vulkan windows. Use a software Wayland compositor on Xvfb.
    renderer=--use-pixman
    if [[ $(weston --help) == *--renderer* ]]; then
        renderer=--renderer=pixman
    fi
    weston "$renderer" --socket=rusttier-test --log="$work/weston.log" &
    compositor=$!
    for _ in {1..50}; do
        if [[ -S $work/rusttier-test ]] || ! kill -0 "$compositor" 2>/dev/null; then
            break
        fi
        sleep .1
    done
    if [[ ! -S $work/rusttier-test ]]; then
        cat "$work/weston.log" >&2
        exit 1
    fi
    unset DISPLAY
    export WAYLAND_DISPLAY=rusttier-test WAYLAND_DEBUG=client
else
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
    desktop_args=(-D "$work/node")
fi
"$bin/rusttier-desktop-ui" "${desktop_args[@]}" --language zh-CN --tray >"$work/desktop.log" 2>&1 &
desktop=$!
for _ in {1..50}; do
    if compgen -G "$work/rto-*/*.sock" >/dev/null || ! kill -0 "$desktop" 2>/dev/null; then
        break
    fi
    sleep .1
done
if ! compgen -G "$work/rto-*/*.sock" >/dev/null; then
    cat "$work/desktop.log" >&2
    exit 1
fi
timeout 10 "$bin/rusttier-desktop-ui" "${desktop_args[@]}" --tray
timeout 10 "$bin/rusttier-desktop-ui" "${desktop_args[@]}"
if [[ -n $compositor ]]; then
    for _ in {1..300}; do
        # Wayland debug logs use either '@' or '#' to introduce object IDs.
        if grep -Eq 'xdg_toplevel[@#][0-9]+\.set_title\("RustTierOne"\)' "$work/desktop.log" &&
            grep -Eq 'wl_surface[@#][0-9]+\.attach\(wl_buffer[@#]' "$work/desktop.log"; then
            printf '%s\n' 'RustTierOne presented a Wayland window'
            kill -0 "$desktop"
            exit
        fi
        kill -0 "$desktop" 2>/dev/null || break
        sleep .1
    done
    cat "$work/desktop.log" >&2
    exit 1
elif ! timeout 35 xdotool search --sync --onlyvisible --name '^RustTierOne$'; then
    cat "$work/desktop.log" >&2
    exit 1
fi
timeout 10 "$bin/rusttier-desktop-ui" "${desktop_args[@]}"
mapfile -t windows < <(xdotool search --onlyvisible --name '^RustTierOne$')
test "${#windows[@]}" -eq 1
kill -0 "$desktop"
