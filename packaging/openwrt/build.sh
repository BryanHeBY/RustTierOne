#!/usr/bin/env bash
# Package and verify the same static daemon for OpenWrt's OPKG and APK releases.
set -euo pipefail
export LC_ALL=C

if (( $# != 5 )); then
    echo "Usage: $0 VERSION X86_64_MUSL_TARBALL AARCH64_MUSL_TARBALL TOOL_DIRECTORY OUTPUT" >&2
    exit 2
fi

version=$1
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid version: $version" >&2; exit 2; }
package_version="$version-r1"
x64_archive=$(realpath "$2")
arm64_archive=$(realpath "$3")
tools=$(realpath "$4")
mkdir -p "$5"
output=$(realpath "$5")
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
project=$(realpath "$source_dir/../..")
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$project" log -1 --format=%ct)}"
apk="$tools/bin/apk"
license='Apache-2.0 AND MPL-2.0'
url='https://github.com/BryanHeBY/RustTierOne'
description='RustTierOne virtual network service and management CLI'
dependencies=(ca-bundle kmod-tun)

static_daemon() {
    local binary_arch=$1 archive=$2 machine=$3
    local destination="$scratch/$binary_arch"
    tar -xOzf "$archive" "rusttier-one-v$version-linux-$binary_arch-musl/bin/rusttier-one" > "$destination"
    local header program_headers dynamic
    header=$(readelf -h "$destination")
    program_headers=$(readelf -lW "$destination")
    dynamic=$(readelf -dW "$destination")
    if [[ $header != *ELF64* || $header != *"$machine"* ||
          $program_headers == *INTERP* || $dynamic == *NEEDED* ]]; then
        echo "$archive must contain a static $binary_arch daemon" >&2
        return 1
    fi
}

stage_payload() {
    local binary=$1 stage=$2
    install -Dm0755 "$binary" "$stage/usr/bin/rusttier-one"
    install -Dm0755 "$source_dir/rusttier-cli" "$stage/usr/bin/rusttier-cli"
    install -Dm0755 "$source_dir/rusttier-one.init" "$stage/etc/init.d/rusttier-one"
    install -Dm0644 "$project/LICENSE" "$stage/usr/share/doc/rusttier-one/LICENSE"
    install -Dm0644 "$project/crates/rusttier-sys/vendor/zerotier-one/LICENSE-MPL.txt" "$stage/usr/share/doc/rusttier-one/LICENSE-MPL.txt"
    install -Dm0644 "$project/crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md" "$stage/usr/share/doc/rusttier-one/UPSTREAM.md"
    mkdir -p "$stage/lib/upgrade/keep.d"
    printf '%s\n' /etc/rusttier-one/ > "$stage/lib/upgrade/keep.d/rusttier-one"
}

# Delegate service registration, startup and removal to OpenWrt's package helpers.
write_hook() {
    local helper=$1
    shift
    printf '%s\n' '#!/bin/sh' "$@" \
        '[ "${IPKG_NO_SCRIPT:-0}" = 1 ] && exit 0' \
        '[ -s "${IPKG_INSTROOT:-}/lib/functions.sh" ] || exit 0' \
        '. "${IPKG_INSTROOT:-}/lib/functions.sh"' \
        'export pkgname=rusttier-one' "$helper"
}

with_fake_root() {
    STAGING_DIR_HOST="$tools" "$tools/bin/fakeroot" "$@"
}

package_as_root() {
    local stage=$1
    shift
    with_fake_root sh -ec 'chown -R 0:0 "$1"; shift; exec "$@"' sh "$stage" "$@"
}

verify_payload() {
    local staged=$1 extracted=$2
    diff -r "$staged" "$extracted"
    test "$(stat -c '%a' "$extracted/usr/bin/rusttier-one")" = 755
    test "$(stat -c '%a' "$extracted/usr/bin/rusttier-cli")" = 755
    test "$(stat -c '%a' "$extracted/etc/init.d/rusttier-one")" = 755
}

build_ipk() {
    local arch=$1 payload=$2
    local stage="$scratch/ipk-$arch" unpacked="$scratch/check-ipk-$arch"
    local depends
    depends=$(IFS=,; printf '%s' "${dependencies[*]}")
    mkdir -p "$stage" "$unpacked/payload"
    cp -a "$payload/." "$stage"
    mkdir -p "$stage/CONTROL"
    cat > "$stage/CONTROL/control" <<EOF
Package: rusttier-one
Version: $package_version
Architecture: $arch
Depends: $depends
License: $license
Source: $url
Section: net
Priority: optional
Installed-Size: 0
Description: $description
EOF
    write_hook 'default_postinst "$0" "$@"' > "$stage/CONTROL/postinst"
    write_hook 'default_prerm "$0" "$@"' > "$stage/CONTROL/prerm"
    chmod 0755 "$stage/CONTROL/"{postinst,prerm}
    TAR_OPTIONS='--owner=0 --group=0' "$tools/ipkg-build" "$stage" "$output"

    tar -xzf "$output/rusttier-one_${package_version}_${arch}.ipk" -C "$unpacked"
    test "$(cat "$unpacked/debian-binary")" = 2.0
    tar -xzf "$unpacked/control.tar.gz" -C "$unpacked"
    local member
    for member in control postinst prerm; do
        cmp "$stage/CONTROL/$member" "$unpacked/$member"
    done
    tar --numeric-owner -tvzf "$unpacked/data.tar.gz" |
        awk '$2 != "0/0" { exit 1 }'
    tar --no-same-owner -xzf "$unpacked/data.tar.gz" -C "$unpacked/payload"
    verify_payload "$payload" "$unpacked/payload"
}

build_apk() {
    local arch=$1 payload=$2
    local stage="$scratch/apk-$arch" hooks="$scratch/hooks-$arch" unpacked="$scratch/check-apk-$arch"
    local package="$output/rusttier-one-$package_version-$arch.apk"
    mkdir -p "$stage" "$hooks" "$unpacked"
    cp -a "$payload/." "$stage"
    mkdir -p "$stage/lib/apk/packages"
    (cd "$stage" && find . -type f -printf '/%P\n' | sort) > "$hooks/rusttier-one.list"
    install -m 0644 "$hooks/rusttier-one.list" "$stage/lib/apk/packages/rusttier-one.list"
    write_hook default_postinst > "$hooks/post-install"
    write_hook default_postinst 'export PKG_UPGRADE=1' > "$hooks/post-upgrade"
    write_hook default_prerm > "$hooks/pre-deinstall"
    # APK's upgrade path has a separate hook. Stop the old daemon before replacing
    # the binary and let post-upgrade restart it without altering its boot setting.
    write_hook default_prerm 'export PKG_UPGRADE=1' '[ -n "${IPKG_INSTROOT:-}" ] && exit 0' > "$hooks/pre-upgrade"

    find "$stage" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
    package_as_root "$stage" "$apk" mkpkg --compat 3.0.0 \
        --info name:rusttier-one --info "version:$package_version" --info "arch:$arch" \
        --info "license:$license" --info "url:$url" --info "description:$description" --info "build-time:$SOURCE_DATE_EPOCH" \
        --info "depends:${dependencies[*]}" --files "$stage" --output "$package" \
        --script "post-install:$hooks/post-install" --script "pre-upgrade:$hooks/pre-upgrade" \
        --script "post-upgrade:$hooks/post-upgrade" --script "pre-deinstall:$hooks/pre-deinstall"
    "$apk" adbdump --allow-untrusted "$package" > "$hooks/metadata"
    grep -Fx "  arch: $arch" "$hooks/metadata"
    grep -Fx "  version: $package_version" "$hooks/metadata"
    grep -Fx "  depends: # ${#dependencies[@]} items" "$hooks/metadata"
    local dependency directory
    for dependency in "${dependencies[@]}"; do
        grep -Fx "    - $dependency" "$hooks/metadata"
    done
    awk '/^[[:space:]]+(user|group): / { count++; if ($2 != "root") exit 1 }
         END { if (!count) exit 1 }' "$hooks/metadata"
    # Standalone extraction needs parent directories normally present on the router.
    while IFS= read -r -d '' directory; do
        mkdir -p "$unpacked/$directory"
    done < <(cd "$stage" && find . -type d -print0)
    "$apk" extract --allow-untrusted --no-chown --destination "$unpacked" "$package"
    verify_payload "$stage" "$unpacked"
}

verify_apk_install() {
    local root="$scratch/install-apk" empty="$scratch/empty"
    local dependency package
    local packages=()
    mkdir -p "$root" "$empty"
    # Give the offline install test the names declared by the OpenWrt feeds.
    for dependency in "${dependencies[@]}"; do
        package="$scratch/$dependency.apk"
        "$apk" mkpkg --info "name:$dependency" --info version:1-r1 --info arch:noarch \
            --files "$empty" --output "$package"
        packages+=("$package")
    done
    with_fake_root "$apk" add --root "$root" --root-tmpfs=no --initdb --arch x86_64 \
        --allow-untrusted --network=no --no-scripts --repositories-file /dev/null \
        "${packages[@]}" "$output/rusttier-one-$package_version-x86_64.apk"
    test "$("$root/usr/bin/rusttier-one" --version)" = "rusttier-one $version"
    test -x "$root/etc/init.d/rusttier-one"
}

static_daemon x86_64 "$x64_archive" 'Advanced Micro Devices X86-64'
static_daemon aarch64 "$arm64_archive" AArch64
for arch in x86_64 aarch64_generic aarch64_cortex-a53; do
    binary_arch=${arch%%_*}
    if [[ $arch == x86_64 ]]; then
        binary_arch=x86_64
    fi
    payload="$scratch/payload-$arch"
    stage_payload "$scratch/$binary_arch" "$payload"
    build_ipk "$arch" "$payload"
    build_apk "$arch" "$payload"
done
verify_apk_install
