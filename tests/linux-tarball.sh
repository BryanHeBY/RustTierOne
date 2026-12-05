#!/bin/sh
# Run the three executables from an extracted Linux release archive.
set -eu

archive=$1
version=$2
work=$(mktemp -d)
daemon=
cleanup() {
    if [ -n "$daemon" ]; then
        kill "$daemon" 2>/dev/null || true
        wait "$daemon" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
tar -xzf "$archive" -C "$work"
bundle="$work/$(basename "$archive" .tar.gz)"
for name in README.txt LICENSE LICENSE-MPL.txt UPSTREAM.md; do
    test -s "$bundle/$name"
done
for program in rusttier-one rusttier-cli rusttier-idtool; do
    test "$("$bundle/bin/$program" --version)" = "$program $version"
done

"$bundle/bin/rusttier-one" --state-dir "$work/state" --port 0 --headless --bind 127.0.0.1 >"$work/node.log" 2>&1 &
daemon=$!
for attempt in $(seq 1 100); do
    if [ -s "$work/state/rusttier-one.port" ]; then
        break
    fi
    if ! kill -0 "$daemon" 2>/dev/null; then
        break
    fi
    sleep .1
done
if ! test -s "$work/state/rusttier-one.port"; then
    cat "$work/node.log" >&2
    exit 1
fi
"$bundle/bin/rusttier-cli" -D "$work/state" info
