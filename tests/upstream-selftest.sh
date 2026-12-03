#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <pinned ZeroTier One source archive>" >&2
    exit 2
fi

archive=$1
commit=fc5c3ec22090b5b2a0f274e863651fe9ca489bf4
expected_sha256=5f48e6a9492cc2a31f28f9f15e7fad5e1b4a82e95fe451464ff2b32d6bed9fa4
archive_sha256=$(sha256sum < "$archive")
if [ "${archive_sha256%% *}" != "$expected_sha256" ]; then
    echo "expected the source archive for ZeroTier One commit $commit" >&2
    exit 1
fi

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
cp -R "$repo_root/vendor/zerotier-one/." "$build_dir"

# The default self-test includes these support headers but does not use the
# daemon objects that the upstream make target normally links.
source_dir="ZeroTierOne-$commit"
tar -xzf "$archive" -C "$build_dir" --strip-components=1 \
    "$source_dir/selftest.cpp" "$source_dir/osdep/PortMapper.hpp" "$source_dir/osdep/Thread.hpp"
make -C "$build_dir" ZT_NONFREE=0 ZT_CONTROLLER=0 ZT_SSO_SUPPORTED=0 ONE_OBJS= core selftest
"$build_dir/zerotier-selftest"
"${CXX:-c++}" -std=c++17 -O2 -I"$build_dir" -isystem "$build_dir/ext" \
    -isystem "$build_dir/ext/prometheus-cpp-lite-1.0/core/include" \
    -isystem "$build_dir/ext/prometheus-cpp-lite-1.0/simpleapi/include" \
    "$repo_root/tests/native-node.cpp" "$build_dir/libzerotiercore.a" -pthread -o "$build_dir/native-node"
"$build_dir/native-node"
