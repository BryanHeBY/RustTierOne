#!/bin/sh
# Build and stage the JNI library for the selected Android app ABI.
set -eu

case "${1:-arm64-v8a}" in
    arm64-v8a)
        abi=arm64-v8a
        target=aarch64-linux-android
        ;;
    x86_64)
        abi=x86_64
        target=x86_64-linux-android
        ;;
    *)
        printf '%s\n' 'The Android app builds for arm64-v8a or the x86_64 test emulator.' >&2
        exit 2
        ;;
esac

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an installed Android NDK}"
case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) printf '%s\n' 'Run the Android native build on Linux or macOS.' >&2; exit 2 ;;
esac
toolchain=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$os-x86_64/bin
case "$target" in
    aarch64-*) export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$toolchain/${target}24-clang" ;;
    x86_64-*) export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$toolchain/${target}24-clang" ;;
esac
export CARGO_TARGET_DIR="$root/target"
case "${RUSTTIER_BUILD_SPEED_DIAGNOSTICS:-0}" in
    0) set -- ;;
    1) set -- --features speed-diagnostics ;;
    *) printf '%s\n' 'RUSTTIER_BUILD_SPEED_DIAGNOSTICS must be 0 or 1.' >&2; exit 2 ;;
esac
cargo build --release --locked -p rusttier-android --target "$target" "$@"
destination="$root/apps/android/app/build/rusttier/jniLibs/$abi"
install -d "$destination"
install -m 644 "$CARGO_TARGET_DIR/$target/release/libRustTierOneJNI.so" "$destination/"
rm -f "$destination/librusttier_android.so"
