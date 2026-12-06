#!/bin/sh
# Link a host JNI library exclusively against the staged Android C SDK.
set -eu
if [ "$#" -ne 2 ]; then
    printf '%s\n' 'Usage: sh examples/android-sdk-host/build.sh EXTRACTED_SDK OUTPUT_DIR' >&2
    exit 2
fi
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
sdk=$(CDPATH='' cd -- "$1" && pwd)
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the installed NDK}"
case "$(uname -s)" in
    Linux) host=linux ;;
    Darwin) host=darwin ;;
    *) printf '%s\n' 'Run this sample on Linux or macOS.' >&2; exit 2 ;;
esac
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host-x86_64/bin"
library="$sdk/jniLibs/arm64-v8a"
out="$2/jniLibs/arm64-v8a"
mkdir -p -- "$out"
"$bin/aarch64-linux-android24-clang" -std=c17 -Wall -Wextra -Werror -fPIC -shared \
    -Wl,--no-undefined,-z,max-page-size=16384,-z,common-page-size=16384 \
    -I"$sdk/include" "$here/host.c" -L"$library" -lrusttierone -o "$out/librusttier_sdk_host.so"
install -m 644 "$library/librusttierone.so" "$out/"
READELF="$bin/llvm-readelf" python3 "$here/../../tests/android-elf.py" "$out/librusttierone.so"
READELF="$bin/llvm-readelf" python3 "$here/../../tests/android-elf.py" --needs-rusttier "$out/librusttier_sdk_host.so"
