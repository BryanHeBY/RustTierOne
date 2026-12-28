#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <output executable>" >&2
    exit 2
fi

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
cp -R "$repo_root/crates/rusttier-sys/vendor/zerotier-one/." "$build"
make -C "$build" ZT_NONFREE=0 ZT_CONTROLLER=0 core
"${CXX:-c++}" -std=c++17 -O2 -I"$build" -isystem "$build/ext" \
    "$repo_root/tests/sso-controller.cpp" "$build/libzerotiercore.a" -pthread -o "$1"
