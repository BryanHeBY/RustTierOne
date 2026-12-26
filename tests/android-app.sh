#!/usr/bin/env bash
# Exercise the Android service lifecycle or the published SDK on a fresh emulator.
set -euo pipefail

if (( $# )) && [[ $# != 2 || $1 != --sdk-examples ]]; then
    echo 'Usage: bash tests/android-app.sh [--sdk-examples EXAMPLES_DIR]' >&2
    exit 2
fi
sdk=${ANDROID_HOME:?set ANDROID_HOME}
image='system-images;android-36;google_apis;x86_64'
avd=rusttier-api36
ANDROID_USER_HOME=$(mktemp -d "${RUNNER_TEMP:-/tmp}/rusttier-android-user.XXXXXXXX")
export ANDROID_USER_HOME
trap 'rm -rf -- "$ANDROID_USER_HOME"' EXIT
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
mkdir -p "$ANDROID_AVD_HOME"
"$sdk/cmdline-tools/latest/bin/sdkmanager" "$image" emulator platform-tools < <(yes)
printf 'no\n' | "$sdk/cmdline-tools/latest/bin/avdmanager" create avd \
    --force --name "$avd" --package "$image" --path "$ANDROID_AVD_HOME/$avd.avd"
"$sdk/emulator/emulator" -list-avds | grep -Fx "$avd"
sudo chmod g+rw,o+rw /dev/kvm
export PATH="$sdk/platform-tools:$PATH"
# Never send fixture commands to a physical device or a pre-existing AVD.
port=5564
export ANDROID_SERIAL="emulator-$port"
if adb devices | grep -q "^$ANDROID_SERIAL[[:space:]]"; then
    echo "$ANDROID_SERIAL is already in use" >&2
    exit 1
fi
log="$ANDROID_USER_HOME/emulator.log"
"$sdk/emulator/emulator" -avd "$avd" -port "$port" -no-window -no-audio -no-snapshot -no-boot-anim \
    -gpu swiftshader_indirect >"$log" 2>&1 &
emulator_pid=$!
cleanup() {
    adb emu kill >/dev/null 2>&1 || kill "$emulator_pid" 2>/dev/null || true
    wait "$emulator_pid" || true
    rm -rf -- "$ANDROID_USER_HOME"
}
trap cleanup EXIT
timeout 150 adb wait-for-device || { cat "$log" >&2; exit 1; }
for _ in {1..120}; do
    if [[ $(adb shell getprop sys.boot_completed | tr -d '\r') == 1 ]]; then
        break
    fi
    sleep 1
done
[[ $(adb shell getprop sys.boot_completed | tr -d '\r') == 1 ]] || { cat "$log" >&2; exit 1; }
if [[ ${1:-} == --sdk-examples ]]; then
    wait_for_callback() {
        for _ in {1..30}; do
            if adb logcat -d -s RustTierSample:I | grep -F "$1 JNI OK"; then
                return 0
            fi
            sleep 1
        done
        adb logcat -d -s AndroidRuntime RustTierSample >&2
        return 1
    }
    adb shell input keyevent 82
    for host in minimal compose; do
        package="org.rusttier.example.$host"
        adb install "$2/${host}-host/build/outputs/apk/release/${host}-host-release.apk"
        adb shell appops set "$package" ACTIVATE_VPN allow
        adb shell am start -W -n "$package/.MainActivity"
        # Each R8 build opens and closes a Hosted session. Its success marker
        # requires a real JNI call and a callback into the host.
        wait_for_callback "$package"
        adb uninstall "$package"
    done
    exit 0
fi
# The screen-bound speed-panel assertions compare the positions of both
# gauges and the graph in one view. avdmanager's generic profile can clip
# the scrollable dialog, so use the same phone viewport as local UI QA.
adb shell wm size 1080x2400
adb shell wm density 420
adb shell wm size
adb shell wm density
adb shell input keyevent 82

instrument() {
    local package=$1 result
    echo "Running $package on $ANDROID_SERIAL"
    result=$(timeout 300 adb shell am instrument -w "$package/androidx.test.runner.AndroidJUnitRunner") || {
        printf '%s\n' "$result" >&2
        adb logcat -d -t 180 >&2
        return 1
    }
    printf '%s\n' "$result"
    # am instrument can exit successfully even when the runner failed or ran zero tests.
    if ! grep -Eq '^OK \([1-9][0-9]* tests?\)[[:space:]]*$' <<<"$result"; then
        adb logcat -d -t 180 >&2
        return 1
    fi
}

# Use the test-only VPN before the app tests. Uninstall each owner before
# starting the next one so a failed teardown cannot be hidden by another VPN.
hosted=org.rusttier.android.sdk.test
adb install -t apps/android/sdk/build/outputs/apk/androidTest/debug/sdk-debug-androidTest.apk
adb shell appops set "$hosted" ACTIVATE_VPN allow
instrument "$hosted"
adb uninstall "$hosted"

for flavor in standard ksu; do
    package=org.rusttier.android
    if [[ $flavor == ksu ]]; then package+=.ksu; fi
    directory=apps/android/app/build/outputs/apk
    apk="$directory/$flavor/debug/app-$flavor-debug.apk"
    adb install -t "$apk"
    # Same-signature replacement must keep the app's private data.
    adb shell run-as "$package" touch reinstall.marker
    adb install -t -r "$apk"
    adb shell run-as "$package" ls reinstall.marker
    adb install -t "$directory/androidTest/$flavor/debug/app-$flavor-debug-androidTest.apk"
    instrument "$package.test"
    adb uninstall "$package.test"
    adb uninstall "$package"
done
