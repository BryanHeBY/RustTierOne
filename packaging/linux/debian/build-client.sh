#!/usr/bin/env bash
# Build the Debian client binaries with the host toolchain and an older sysroot.
set -euo pipefail

if (( $# != 2 )); then
    printf '%s\n' 'Usage: bash packaging/linux/debian/build-client.sh CHROOT BINARY_DIR' >&2
    exit 2
fi
sysroot=$(realpath -e -- "$1")
case $(uname -m) in
    x86_64) triple=x86_64-linux-gnu ;;
    aarch64) triple=aarch64-linux-gnu ;;
    *) printf '%s\n' 'Unsupported Debian build architecture' >&2; exit 2 ;;
esac
target=${triple/-linux/-unknown-linux}
target_env=${target//-/_}
output=$2
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-target/debian-build}
export RUSTTIER_DEB_SYSROOT=$sysroot RUSTTIER_DEB_TRIPLE=$triple
export RUSTTIER_DEB_CLANG=${RUSTTIER_DEB_CLANG:-clang-20}
export RUSTTIER_DEB_CLANGXX=${RUSTTIER_DEB_CLANGXX:-clang++-20}

# Dev packages can contain absolute links such as libpthread.so -> /lib/… .
# Make these links relative in the extracted sysroot before running the host linker.
python3 - "$sysroot" "$triple" <<'PY'
import os
from pathlib import Path
import sys

root = Path(sys.argv[1])
triple = sys.argv[2]
directories = {(root / path / triple).resolve() for path in ("lib", "usr/lib")}
for directory in directories:
    if not directory.is_relative_to(root):
        raise ValueError(f"library directory escapes the sysroot: {directory}")
    for entry in directory.iterdir():
        if entry.is_symlink():
            target = os.readlink(entry)
            if target.startswith(("/lib/", "/usr/lib/")):
                relative = os.path.relpath(root / target.lstrip("/"), directory)
                entry.unlink()
                entry.symlink_to(relative)
PY

mkdir -p "$CARGO_TARGET_DIR/debian-tools"
tools=$(realpath -e -- "$CARGO_TARGET_DIR/debian-tools")
cat > "$tools/clang" <<'SH'
#!/bin/sh
set -eu
case "${0##*/}" in
    clang++) compiler=$RUSTTIER_DEB_CLANGXX ;;
    linker)
        compiler=$RUSTTIER_DEB_CLANG
        # Resolve dependencies of shared libraries such as libxcb in the sysroot.
        set -- "-Wl,-rpath-link,$RUSTTIER_DEB_SYSROOT/usr/lib/$RUSTTIER_DEB_TRIPLE:$RUSTTIER_DEB_SYSROOT/lib/$RUSTTIER_DEB_TRIPLE" "$@"
        ;;
    *) compiler=$RUSTTIER_DEB_CLANG ;;
esac
exec "$compiler" --target="$RUSTTIER_DEB_TRIPLE" --sysroot="$RUSTTIER_DEB_SYSROOT" \
    --gcc-toolchain="$RUSTTIER_DEB_SYSROOT/usr" "$@"
SH
chmod 755 "$tools/clang"
ln -sfn clang "$tools/clang++"
ln -sfn clang "$tools/linker"
export "CC_$target_env=$tools/clang" "CXX_$target_env=$tools/clang++"
export "CARGO_TARGET_${target_env^^}_LINKER=$tools/linker"
export "BINDGEN_EXTRA_CLANG_ARGS_$target_env=--sysroot=\"$sysroot\" --target=$triple"
export "PKG_CONFIG_SYSROOT_DIR_$target_env=$sysroot"
export "PKG_CONFIG_LIBDIR_$target_env=$sysroot/usr/lib/$triple/pkgconfig:$sysroot/usr/lib/pkgconfig:$sysroot/usr/share/pkgconfig"
export "PKG_CONFIG_PATH_$target_env="

rustc --version
"$tools/clang++" --version
cargo build --locked --release --target "$target" -p rusttier-daemon -p rusttier-cli -p rusttier-idtool -p rusttier-desktop-ui
mkdir -p "$output"
for program in rusttier-one rusttier-cli rusttier-idtool rusttier-desktop-ui; do
    binary="$CARGO_TARGET_DIR/$target/release/$program"
    glibc=$(LC_ALL=C readelf --version-info "$binary" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sort -Vu | tail -n 1)
    if [[ $(printf '%s\n' "$glibc" GLIBC_2.31 | sort -V | tail -n 1) != GLIBC_2.31 ]]; then
        printf '%s requires %s, exceeding the Debian package baseline GLIBC_2.31\n' "$program" "$glibc" >&2
        exit 1
    fi
    printf '%s requires at most %s\n' "$program" "$glibc"
    install -m755 "$binary" "$output/$program"
done
