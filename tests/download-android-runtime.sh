#!/bin/sh
# Download and extract the pinned Android Runtime APEX for SDK tests.
set -eu

case "${1:-}" in
    x86_64) sha256=11c91be1e1f1fe19af790a0c3a6f9db6e8e36d0ab74e403aabb3b81bbe31bdd9 ;;
    arm64) sha256=83bf0dce249728dae48149b80d28b48115c54adad95a352120d58a6ac669d1fc ;;
    *) echo "usage: $0 <x86_64|arm64> <new output directory>" >&2; exit 2 ;;
esac
output=${2:?output directory required}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

revision=98857cec0a64b4524a3d1acfa9848dd7a8f3487b
project=https://android.googlesource.com/platform/prebuilts/runtime
url="$project/+/$revision/mainline/runtime/apex/com.android.runtime-$1.apex?format=TEXT"
curl --fail --silent --show-error --location --retry 3 "$url" -o "$work/runtime.apex.b64"
base64 -d "$work/runtime.apex.b64" > "$work/runtime.apex"
printf '%s  %s\n' "$sha256" "$work/runtime.apex" | sha256sum --check
unzip -q "$work/runtime.apex" apex_payload.img -d "$work"

mkdir -- "$output"
output=$(CDPATH='' cd -- "$output" && pwd)
debugfs -R "rdump / $output" "$work/apex_payload.img" > "$work/extract.log" 2>&1
if ! test -x "$output/bin/linker64" || ! test -f "$output/lib64/bionic/libc.so"; then
    cat "$work/extract.log" >&2
    exit 1
fi
