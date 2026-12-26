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
# Run the bridge and lifetime contracts against the actual classes in each
# archive. Copy only tests. The production source tree stays out of this build.
contract="$work/examples/aar-contract"
mkdir -p "$contract/libs" "$contract/src/test/kotlin"
cp tests/android-aar/build.gradle.kts "$contract/"
printf '\ninclude(":aar-contract")\n' >> "$work/examples/settings.gradle.kts"
for module in perapp ui sdk sdk-ui; do
    unzip -p "$work/maven/org/rusttier/rusttier-android-$module/"*/*.aar classes.jar > "$contract/libs/$module.jar"
done
cp apps/android/sdk-ui/src/test/java/org/rusttier/android/sdkui/*Test.kt \
   apps/android/sdk/src/gradleTest/java/org/rusttier/android/HostedPort{EntranceSwitch,RelayRetirement}Test.kt \
   "$contract/src/test/kotlin/"
args=(-p "$work/examples" --no-daemon :aar-contract:test :minimal-host:assembleRelease :compose-host:assembleRelease)
if [[ ${GITHUB_ACTIONS:-} != true ]] || ! apps/android/gradlew "${args[@]}" "$@" -PrusttierCentralMirror=true; then
    apps/android/gradlew "${args[@]}" "$@"
fi
python3 - "$contract" <<'PY'
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

root = Path(sys.argv[1])
results = {suite.attrib["name"].split(".")[-1]: suite for suite in
           (ET.parse(file).getroot() for file in (root / "build/test-results/test").glob("TEST-*.xml"))}
for test in sorted((root / "src/test/kotlin").glob("*Test.kt")):
    suite = results.get(test.stem)
    if suite is None or int(suite.attrib["tests"]) == 0 or int(suite.attrib["skipped"]):
        sys.exit(f"Missing or skipped AAR tests for {test.stem}")
    print(f'{test.stem}: {suite.attrib["tests"]} AAR checks passed')
PY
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
