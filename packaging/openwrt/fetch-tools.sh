#!/usr/bin/env bash
# Fetch the official OpenWrt tools used to build native packages on Linux x86_64.
set -euo pipefail

if (( $# != 1 )); then
    echo "Usage: $0 TOOL_DIRECTORY" >&2
    exit 2
fi

mkdir -p "$1"
tools=$(realpath "$1")
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

download() {
    local url=$1 sha256=$2 destination=$3
    curl --fail --silent --show-error --location --retry 3 "$url" -o "$destination"
    printf '%s  %s\n' "$sha256" "$destination" | sha256sum --check
}

# The 24.10 branch still builds OPKG archives with ipkg-build.
download https://raw.githubusercontent.com/openwrt/openwrt/v24.10.5/scripts/ipkg-build \
    60714afe9b93fd0d3ecfd2fcef7839928b1a99e826ae30e2e3c0e24f1efde474 "$scratch/ipkg-build"
install -m 0755 "$scratch/ipkg-build" "$tools/ipkg-build"

# The Image Builder provides APK v3 with OpenWrt's support for target architecture names.
version=25.12.6
imagebuilder="openwrt-imagebuilder-$version-x86-64.Linux-x86_64"
archive="$scratch/$imagebuilder.tar.zst"
download "https://downloads.openwrt.org/releases/$version/targets/x86/64/$imagebuilder.tar.zst" \
    a792e29bd2233cda67a0823030bfb53c0b61fbb3836b2063e88adf89730d563b "$archive"

host="$imagebuilder/staging_dir/host"
tar --zstd -xf "$archive" -C "$tools" --strip-components=3 --wildcards \
    "$host/bin/apk" "$host/bin/.apk.bin" "$host/bin/fakeroot" "$host/bin/faked" \
    "$host/bin/.faked.bin" "$host/lib/*"
"$tools/bin/apk" --version
