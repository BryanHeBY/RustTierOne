#!/usr/bin/env bash
# Produce separate ABI archives from the same Kotlin publication.
set -euo pipefail

if (( $# < 2 )); then
    echo 'Usage: bash packaging/android-sdk.sh HOSTED_JNI_DIR OUTPUT_DIR [Gradle options]' >&2
    exit 2
fi
jni=$(realpath -e "$1")
output=$(realpath -m "$2")
shift 2
cd "$(dirname "$0")/.."
for abi in arm64-v8a x86_64; do
    library="$jni/$abi/libRustTierOneJNI.so"
    python3 tests/android-elf.py --abi "$abi" "$library"
    python3 tests/android-jni-symbols.py --mode hosted "$library"
done

# A fresh file repository prevents a failed publication from reusing stale AARs.
repo=$(mktemp -d)
trap 'rm -rf -- "$repo"' EXIT
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
args=(-p apps/android --no-daemon "-PrusttierSdkVersion=$version"
    "-PrusttierHostedJniDir=$jni" "-PrusttierMavenRepo=$repo" publishRustTierSdk)
if [[ ${GITHUB_ACTIONS:-} != true ]] || ! apps/android/gradlew "${args[@]}" "$@" -PrusttierCentralMirror=true; then
    apps/android/gradlew "${args[@]}" "$@"
fi
python3 -B packaging/release.py android-sdk "$repo" "$jni" "$output"
