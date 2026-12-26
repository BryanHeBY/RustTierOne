#!/usr/bin/env bash
# Consume only the published artifacts. Neither sample can see the Android source projects.
set -euo pipefail

archive=$(realpath -e "${1:?usage: bash tests/android-sdk.sh SDK_ZIP [--emulator] [Gradle options]}")
shift
emulator=false
if [[ ${1:-} == --emulator ]]; then
    emulator=true
    shift
fi
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
python3 -B packaging/release.py unpack-android-sdk "$archive" "$work"
(cd "$work" && sha256sum --strict --check SHA256SUMS)
read -r abi jni_digest < <(python3 - "$work/manifest.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as source:
    manifest = json.load(source)
print(manifest["abi"], manifest["jni_sha256"])
PY
)
if "$emulator" && [[ $abi != x86_64 ]]; then
    echo 'Use the x86_64 SDK ZIP for the emulator test' >&2
    exit 2
fi
export ANDROID_USER_HOME="$work/android-user"
mkdir -p "$ANDROID_USER_HOME"
args=(-p "$work/examples" --no-daemon :minimal-host:assembleRelease :compose-host:assembleRelease)
if [[ ${GITHUB_ACTIONS:-} != true ]] || ! apps/android/gradlew "${args[@]}" "$@" -PrusttierCentralMirror=true; then
    apps/android/gradlew "${args[@]}" "$@"
fi
for example in minimal-host compose-host; do
    outputs="$work/examples/$example/build/outputs"
    apk="$outputs/apk/release/$example-release.apk"
    test -s "$outputs/mapping/release/mapping.txt"
    libraries=$(unzip -Z1 "$apk" | grep -E '^lib/.*\.so$')
    if grep -Ev "^lib/$abi/(libRustTierOneJNI|libandroidx\.[^/]+)\.so$" <<< "$libraries" >&2; then
        echo "$example contains unexpected native libraries" >&2
        exit 1
    fi
    lib="$work/libRustTierOneJNI.so"
    unzip -p "$apk" "lib/$abi/libRustTierOneJNI.so" > "$lib"
    printf '%s  %s\n' "$jni_digest" "$lib" | sha256sum --strict --check
    python3 tests/android-elf.py --abi "$abi" --apk "$apk"
    python3 tests/android-jni-symbols.py --mode hosted "$lib"
    "$ANDROID_HOME/build-tools/35.0.0/zipalign" -c -P 16 4 "$apk"
done
if "$emulator"; then
    bash tests/android-app.sh --sdk-examples "$work/examples"
fi
