#!/usr/bin/env bash
# Build and verify local ARM64 Android release artifacts (KSU ZIP + fixed-key release APKs).
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

export ANDROID_HOME=${ANDROID_HOME:-$HOME/Android/Sdk}
export ANDROID_SDK_ROOT=${ANDROID_SDK_ROOT:-$ANDROID_HOME}
NDK_VERSION=${NDK_VERSION:-28.2.13676358}
export ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/$NDK_VERSION}
SIGNING_ENV=${RUSTTIER_SIGNING_ENV:-$HOME/.config/rusttier/android-signing.env}
out_dir=${1:-$root/target/local-release}
mkdir -p "$out_dir"
out_dir=$(realpath "$out_dir")

if [ -f "$SIGNING_ENV" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$SIGNING_ENV"
    set +a
fi

for var in RUSTTIER_KEYSTORE_PATH RUSTTIER_KEYSTORE_PASSWORD RUSTTIER_KEY_ALIAS RUSTTIER_KEY_PASSWORD; do
    if [ -z "${!var:-}" ]; then
        echo "Missing required signing variable: $var (expected in $SIGNING_ENV or environment)" >&2
        exit 2
    fi
done
if [ ! -f "$RUSTTIER_KEYSTORE_PATH" ]; then
    echo "Release keystore not found: $RUSTTIER_KEYSTORE_PATH" >&2
    exit 2
fi

build_tools="$ANDROID_HOME/build-tools/35.0.0"
ndk_bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
for required in \
    "$ANDROID_HOME/platforms/android-36/android.jar" \
    "$build_tools/zipalign" \
    "$build_tools/apksigner" \
    "$build_tools/aapt2" \
    "$ndk_bin/aarch64-linux-android24-clang" \
    "$ndk_bin/aarch64-linux-android24-clang++" \
    "$ndk_bin/llvm-ar"; do
    if [ ! -e "$required" ]; then
        echo "Missing required Android SDK/NDK component: $required" >&2
        exit 2
    fi
done

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ndk_bin/aarch64-linux-android24-clang"
export CC_aarch64_linux_android="$ndk_bin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$ndk_bin/aarch64-linux-android24-clang++"
export AR_aarch64_linux_android="$ndk_bin/llvm-ar"

version=$(sed -n 's/^version = "\([0-9.]*\)"$/\1/p' Cargo.toml)
if [ -z "$version" ]; then
    echo "Failed to read workspace version from Cargo.toml" >&2
    exit 2
fi

echo "==> Building ARM64 Bionic daemon (rusttier-one v$version)"
cargo build --locked --release -p rusttier-daemon --bin rusttier-one \
    --no-default-features --features android-ksu --target aarch64-linux-android
python3 tests/android-elf.py --executable target/aarch64-linux-android/release/rusttier-one
bash packaging/android-kernelsu/build.sh "$version" \
    target/aarch64-linux-android/release/rusttier-one \
    "$out_dir"

echo "==> Building ARM64 Android JNI library"
sh apps/android/build-native.sh arm64-v8a

echo "==> Running unit tests and assembling signed release APKs"
gradle_args=(
    -p apps/android
    --no-daemon
    -PrusttierAbi=arm64-v8a
    :perapp:testDebugUnitTest
    :sdk:testDebugUnitTest
    :ui:testDebugUnitTest
    :sdk-ui:testDebugUnitTest
    :app:testKsuDebugUnitTest
    :app:assembleStandardRelease
    :app:assembleKsuRelease
)
if ! apps/android/gradlew "${gradle_args[@]}"; then
    echo "==> Retrying Gradle with Central mirror"
    apps/android/gradlew "${gradle_args[@]}" -PrusttierCentralMirror=true
fi

std_src="apps/android/app/build/outputs/apk/standard/release/app-standard-release.apk"
ksu_src="apps/android/app/build/outputs/apk/ksu/release/app-ksu-release.apk"
std_name="rusttier-one-v$version-android-arm64-release.apk"
ksu_name="rusttier-one-v$version-android-arm64-ksu-release.apk"
zip_name="rusttier-one-v$version-android-arm64-kernelsu.zip"
std_out="$out_dir/$std_name"
ksu_out="$out_dir/$ksu_name"
cp "$std_src" "$std_out"
cp "$ksu_src" "$ksu_out"

echo "==> Verifying APK contents, alignment, non-debuggable flag, and signing certificates"
std_libs=$(unzip -Z1 "$std_out")
grep -Fx "lib/arm64-v8a/libRustTierOneJNI.so" <<< "$std_libs" >/dev/null
if grep -Eq '(^|/)(librusttier_android|librusttierone)\.so$' <<< "$std_libs"; then
    echo "The standard APK contains an unexpected RustTier library" >&2
    exit 1
fi
python3 tests/android-elf.py --apk "$std_out"
"$build_tools/zipalign" -c -P 16 4 "$std_out"

ksu_libs=$(unzip -Z1 "$ksu_out" | grep -E '\.so$' || true)
if [ -n "$ksu_libs" ] && grep -Ev '^lib/arm64-v8a/libandroidx\.[^/]+\.so$' <<< "$ksu_libs" >&2; then
    echo "The pure-daemon KSU APK contains unexpected native libraries" >&2
    exit 1
fi
if [ -n "$ksu_libs" ]; then
    python3 tests/android-elf.py --apk "$ksu_out"
fi
"$build_tools/zipalign" -c -P 16 4 "$ksu_out"

verify_apk_meta() {
    local apk=$1
    local expected_pkg=$2
    local badging
    badging=$("$build_tools/aapt2" dump badging "$apk")
    if ! grep -Fq "package: name='$expected_pkg'" <<< "$badging"; then
        echo "Unexpected package name in $apk (expected $expected_pkg)" >&2
        exit 1
    fi
    if grep -Fq "application-debuggable" <<< "$badging"; then
        echo "APK must not be debuggable: $apk" >&2
        exit 1
    fi
    local sig_out
    sig_out=$("$build_tools/apksigner" verify --verbose --print-certs "$apk")
    printf '%s\n' "$sig_out" | grep -E "Verifies|Verified using|Signer #1 certificate SHA-256 digest:"
}

echo "--- Standard APK ($std_name) ---"
std_cert=$(verify_apk_meta "$std_out" "org.rusttier.android")
printf '%s\n' "$std_cert"
std_sha=$(printf '%s\n' "$std_cert" | sed -n 's/^Signer #1 certificate SHA-256 digest: //p' | head -n 1)

echo "--- KSU APK ($ksu_name) ---"
ksu_cert=$(verify_apk_meta "$ksu_out" "org.rusttier.android.ksu")
printf '%s\n' "$ksu_cert"
ksu_sha=$(printf '%s\n' "$ksu_cert" | sed -n 's/^Signer #1 certificate SHA-256 digest: //p' | head -n 1)

if [ -z "$std_sha" ] || [ "$std_sha" != "$ksu_sha" ]; then
    echo "Certificate mismatch between standard ($std_sha) and KSU ($ksu_sha) APKs" >&2
    exit 1
fi

(
    cd "$out_dir"
    sha256sum "$zip_name" "$std_name" "$ksu_name" > SHA256SUMS.txt
)
echo "==> Release artifacts ready in $out_dir"
cat "$out_dir/SHA256SUMS.txt"
