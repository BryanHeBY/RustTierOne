#!/usr/bin/env bash
# Both APKs may carry AndroidX native code. Only the VPN app owns a RustTier JNI library.
set -euo pipefail
if [[ $# != 3 || ( $1 != arm64-v8a && $1 != x86_64 ) ]]; then
    echo 'Usage: bash tests/android-apks.sh ABI STANDARD_APK KSU_APK' >&2
    exit 2
fi
abi=$1
for apk in "$2" "$3"; do
    entries=$(unzip -Z1 "$apk")
    libraries=$(grep -E '\.so$' <<< "$entries" || true)
    allowed='libandroidx\.[^/]+'
    if [[ $apk == "$2" ]]; then
        grep -Fx "lib/$abi/libRustTierOneJNI.so" <<< "$libraries"
        allowed="$allowed|libRustTierOneJNI"
    fi
    if [[ -n $libraries ]]; then
        if grep -Ev "^lib/$abi/($allowed)\.so$" <<< "$libraries" >&2; then
            echo "Unexpected native library or ABI in $apk" >&2
            exit 1
        fi
        python3 tests/android-elf.py --abi "$abi" --apk "$apk"
    fi
    "$ANDROID_HOME/build-tools/35.0.0/zipalign" -c -P 16 4 "$apk"
done
