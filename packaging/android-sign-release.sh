#!/usr/bin/env bash
# Sign the four APKs from the verified CI bundle.
set +x
set -euo pipefail
if [[ $# != 3 || ! $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo 'Usage: bash packaging/android-sign-release.sh VERSION UNSIGNED_DIR OUTPUT_DIR' >&2
    exit 2
fi

version=$1
input=$2
output=$3
: "${RELEASE_KEYSTORE_BASE64:?}" "${RELEASE_KEYSTORE_PASSWORD:?}" "${RELEASE_KEY_PASSWORD:?}" "${RELEASE_KEY_ALIAS:?}" "${RELEASE_CERT_SHA256:?}"
if [[ ! $RELEASE_CERT_SHA256 =~ ^[0-9a-f]{64}$ ]]; then
    echo 'The configured release certificate fingerprint must be lower-case SHA-256' >&2
    exit 2
fi

umask 077
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
printf '%s' "$RELEASE_KEYSTORE_BASE64" | base64 --decode > "$scratch/signing.p12"
unset RELEASE_KEYSTORE_BASE64

tools="${ANDROID_HOME:?}/build-tools/35.0.0"
for arch in arm64 x86_64; do
    for flavor in "" -ksu; do
        name="rusttier-one-v$version-android-$arch$flavor-release"
        "$tools/apksigner" sign --ks "$scratch/signing.p12" --ks-key-alias "$RELEASE_KEY_ALIAS" \
            --ks-pass env:RELEASE_KEYSTORE_PASSWORD --key-pass env:RELEASE_KEY_PASSWORD \
            --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false \
            --out "$scratch/$name.apk" "$input/$name-unsigned.apk"
    done
done
unset RELEASE_KEYSTORE_PASSWORD RELEASE_KEY_PASSWORD
rm -- "$scratch/signing.p12"

check="$(dirname "$0")/../tests/android-release-apks.sh"
for arch in arm64 x86_64; do
    abi=$arch
    if [[ $arch == arm64 ]]; then abi=arm64-v8a; fi
    bash "$check" "$abi" "$version" \
        "$scratch/rusttier-one-v$version-android-$arch-release.apk" \
        "$scratch/rusttier-one-v$version-android-$arch-ksu-release.apk" "$RELEASE_CERT_SHA256"
done
mkdir -p "$output"
cp -- "$scratch/"*.apk "$output/"
