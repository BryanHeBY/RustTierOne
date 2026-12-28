#!/usr/bin/env bash
# Check release APK metadata, architecture, and the approved signer when provided.
set -euo pipefail
if [[ $# != 4 && $# != 5 ]]; then
    echo "Usage: bash tests/android-release-apks.sh ABI VERSION STANDARD_APK KSU_APK [CERT_SHA256]" >&2
    exit 2
fi

abi=$1
version=$2
tools="${ANDROID_HOME:?}/build-tools/35.0.0"
cert=${5:-}
bash "$(dirname "$0")/android-apks.sh" "$abi" "$3" "$4"

check_apk() {
    local apk=$1 package=$2 version_name=$3 badging signatures actual
    badging=$("$tools/aapt2" dump badging "$apk")
    grep -F "package: name='$package' " <<< "$badging" | grep -F " versionName='$version_name' "
    if grep -q '^application-debuggable' <<< "$badging"; then
        echo "Release APK is debuggable: $apk" >&2
        exit 1
    fi
    if [[ -n $cert ]]; then
        signatures=$("$tools/apksigner" verify --verbose --print-certs "$apk")
        actual=$(sed -n 's/^Signer #[0-9][0-9]* certificate SHA-256 digest: //p' <<< "$signatures")
        if [[ $actual != "$cert" ]]; then
            echo "Release certificate mismatch: $apk" >&2
            exit 1
        fi
        grep -Fx 'Verified using v2 scheme (APK Signature Scheme v2): true' <<< "$signatures"
    fi
}

check_apk "$3" org.rusttier.android "$version"
check_apk "$4" org.rusttier.android.ksu "$version-ksu"
