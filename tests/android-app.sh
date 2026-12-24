#!/usr/bin/env bash
# Install the debug and test APKs and exercise the real Android service lifecycle.
set -euo pipefail

sdk=${ANDROID_HOME:?set ANDROID_HOME}
image='system-images;android-36;google_apis;x86_64'
avd=rusttier-api36
export ANDROID_USER_HOME="${RUNNER_TEMP:-/tmp}/rusttier-android-user"
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
mkdir -p "$ANDROID_AVD_HOME"
"$sdk/cmdline-tools/latest/bin/sdkmanager" "$image" emulator platform-tools < <(yes)
printf 'no\n' | "$sdk/cmdline-tools/latest/bin/avdmanager" create avd \
    --force --name "$avd" --package "$image" --path "$ANDROID_AVD_HOME/$avd.avd"
"$sdk/emulator/emulator" -list-avds | grep -Fx "$avd"
sudo chmod g+rw,o+rw /dev/kvm
export PATH="$sdk/platform-tools:$PATH"
log=${RUNNER_TEMP:-/tmp}/rusttier-android-emulator.log
"$sdk/emulator/emulator" -avd "$avd" -no-window -no-audio -no-snapshot -no-boot-anim \
    -gpu swiftshader_indirect >"$log" 2>&1 &
emulator_pid=$!
cleanup() {
    adb emu kill >/dev/null 2>&1 || kill "$emulator_pid" 2>/dev/null || true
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
# The screen-bound speed-panel assertions compare the positions of both
# gauges and the graph in one view. avdmanager's generic profile can clip
# the scrollable dialog, so use the same phone viewport as local UI QA.
adb shell wm size 1080x2400
adb shell wm density 420
adb shell wm size
adb shell wm density
adb shell input keyevent 82
adb install -r apps/android/app/build/outputs/apk/standard/debug/app-standard-debug.apk
adb install -r apps/android/app/build/outputs/apk/androidTest/standard/debug/app-standard-debug-androidTest.apk
result=$(adb shell am instrument -w org.rusttier.android.test/androidx.test.runner.AndroidJUnitRunner)
printf '%s\n' "$result"
# JUnit uses the singular for one test and the plural as the suite grows.
if ! grep -Eq '^OK \([1-9][0-9]* tests?\)[[:space:]]*$' <<<"$result"; then
    adb logcat -d -s AndroidRuntime RustTierOne >&2
    exit 1
fi
