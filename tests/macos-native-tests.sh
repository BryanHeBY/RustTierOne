#!/bin/bash
# Run the pinned native self-tests and compile a pristine peer for utun testing.
set -euo pipefail

if [[ $# != 3 ]]; then
    echo "usage: $0 <pinned source archive> <vendored core archive> <stock peer executable>" >&2
    exit 2
fi

commit=fc5c3ec22090b5b2a0f274e863651fe9ca489bf4
expected=5f48e6a9492cc2a31f28f9f15e7fad5e1b4a82e95fe451464ff2b32d6bed9fa4
actual=$(shasum -a 256 < "$1")
[[ ${actual%% *} == "$expected" ]] || { echo "ZeroTier source archive digest mismatch" >&2; exit 1; }

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tar -xzf "$1" -C "$work"
upstream="$work/ZeroTierOne-$commit"
vendored="$work/vendored"
cp -R "$root/crates/rusttier-sys/vendor/zerotier-one" "$vendored"
cp "$upstream/selftest.cpp" "$vendored/"
cp "$upstream/osdep/PortMapper.hpp" "$upstream/osdep/Thread.hpp" "$vendored/osdep/"

flags=(-std=c++17 -O2 -Wall -Wno-unused-private-field -Wl,-stack_size,0x1000000)
include_flags() {
    includes=(-I"$1" -isystem "$1/ext")
    local prometheus="$1/ext/prometheus-cpp-lite-1.0"
    includes+=(-isystem "$prometheus/core/include" -isystem "$prometheus/simpleapi/include"
               -isystem "$prometheus/3rdparty/http-client-lite/include")
}

include_flags "$vendored"
xcrun --sdk macosx clang++ "${flags[@]}" "${includes[@]}" "$vendored/selftest.cpp" "$2" -o "$work/zerotier-selftest"
"$work/zerotier-selftest"
xcrun --sdk macosx clang++ "${flags[@]}" "${includes[@]}" "$root/tests/native-node.cpp" "$2" -o "$work/native-node"
"$work/native-node"

include_flags "$upstream"
sources=()
while IFS= read -r object; do
    sources+=("$upstream/${object%.o}.cpp")
done < <(awk 'NF == 0 { exit } { for (i = 1; i <= NF; ++i) if ($i ~ /\.o$/) print $i }' "$upstream/objects.mk")
xcrun --sdk macosx clang++ "${flags[@]}" "${includes[@]}" -DZT_BUILD_PLATFORM=3 -DZT_BUILD_ARCHITECTURE=4 \
    "${sources[@]}" "$root/tests/sso-controller.cpp" -o "$3"
