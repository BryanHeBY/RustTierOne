#!/bin/sh
# Build and stage the JNI library for the selected Android app ABI.
set -eu

hosted="${RUSTTIER_BUILD_HOSTED_SDK:-0}"
case "$hosted" in
    0|1) ;;
    *) printf '%s\n' 'RUSTTIER_BUILD_HOSTED_SDK must be 0 or 1.' >&2; exit 2 ;;
esac
output_dir=''
abi_arg=''

while [ "$#" -gt 0 ]; do
    case "$1" in
        --hosted)
            hosted=1
            ;;
        --output-dir)
            if [ "$#" -lt 2 ]; then
                printf '%s\n' '--output-dir requires a directory argument.' >&2
                exit 2
            fi
            output_dir=$2
            shift
            ;;
        --output-dir=*)
            output_dir=${1#--output-dir=}
            ;;
        -*)
            printf 'Unknown option: %s\n' "$1" >&2
            exit 2
            ;;
        *)
            if [ -n "$abi_arg" ]; then
                printf 'Unexpected extra argument: %s\n' "$1" >&2
                exit 2
            fi
            abi_arg=$1
            ;;
    esac
    shift
done

case "${abi_arg:-arm64-v8a}" in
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
    aarch64-*)
        export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="${CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER:-$toolchain/${target}24-clang}"
        export CC_aarch64_linux_android="${CC_aarch64_linux_android:-$toolchain/${target}24-clang}"
        export CXX_aarch64_linux_android="${CXX_aarch64_linux_android:-$toolchain/${target}24-clang++}"
        export AR_aarch64_linux_android="${AR_aarch64_linux_android:-$toolchain/llvm-ar}"
        ;;
    x86_64-*)
        export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="${CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER:-$toolchain/${target}24-clang}"
        export CC_x86_64_linux_android="${CC_x86_64_linux_android:-$toolchain/${target}24-clang}"
        export CXX_x86_64_linux_android="${CXX_x86_64_linux_android:-$toolchain/${target}24-clang++}"
        export AR_x86_64_linux_android="${AR_x86_64_linux_android:-$toolchain/llvm-ar}"
        ;;
esac
export CARGO_TARGET_DIR="$root/target"

features=''
if [ "$hosted" = 1 ]; then
    features='hosted-sdk,hosted-service-ports'
fi
case "${RUSTTIER_BUILD_SPEED_DIAGNOSTICS:-0}" in
    0) ;;
    1)
        if [ -n "$features" ]; then
            features="$features,speed-diagnostics"
        else
            features='speed-diagnostics'
        fi
        ;;
    *) printf '%s\n' 'RUSTTIER_BUILD_SPEED_DIAGNOSTICS must be 0 or 1.' >&2; exit 2 ;;
esac

if [ -n "$features" ]; then
    set -- --features "$features"
else
    set --
fi

cargo build --release --locked -p rusttier-android --target "$target" "$@"
if [ -n "$output_dir" ]; then
    destination=$output_dir
elif [ "$hosted" = 1 ]; then
    destination="$root/apps/android/sdk/build/rusttier/jniLibs/$abi"
else
    destination="$root/apps/android/app/build/rusttier/jniLibs/$abi"
fi
install -d "$destination"
install -m 644 "$CARGO_TARGET_DIR/$target/release/libRustTierOneJNI.so" "$destination/"
rm -f "$destination/librusttier_android.so"
