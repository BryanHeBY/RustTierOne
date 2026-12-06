#!/usr/bin/env bash
# Build the single executable distributed in the static Linux tarball.
set -euo pipefail

if (( $# != 1 )); then
    printf '%s\n' 'Usage: bash packaging/linux/build-musl.sh RUST_TARGET' >&2
    exit 2
fi
target=$1
case "$target" in
    x86_64-unknown-linux-musl|aarch64-unknown-linux-musl) ;;
    *) printf 'Unsupported release target %s\n' "$target" >&2; exit 2 ;;
esac

target_env=${target//-/_}
export "AR_$target_env=llvm-ar" "CXXSTDLIB_$target_env=c++"
if [[ $target == x86_64-unknown-linux-musl ]]; then
    # Zig 0.13 requires this encoding flag for the core's runtime-dispatched AVX-512 code.
    export CXXFLAGS_x86_64_unknown_linux_musl="${CXXFLAGS_x86_64_unknown_linux_musl:-${CXXFLAGS:--O3 -fstack-protector}} -mevex512"
fi

# Zig can report relative include paths when installed inside the checkout.
# Bindgen runs from a crate directory and needs absolute paths to the headers.
zig_lib=$(zig env | jq -er .lib_dir)
zig_lib=$(realpath -e -- "$zig_lib")
musl_headers="$zig_lib/libc/include"
arch=${target%%-*}
bindgen_args="-isystem \"$zig_lib/include\" -isystem \"$musl_headers/$arch-linux-musl\" -isystem \"$musl_headers/generic-musl\""
env "BINDGEN_EXTRA_CLANG_ARGS_$target=$bindgen_args" \
    cargo zigbuild --release --locked --target "$target" -p rusttier-daemon --bin rusttier-one
