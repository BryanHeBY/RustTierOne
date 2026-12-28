#!/usr/bin/env bash
# Package one Android Bionic rusttier-one binary into a deterministic KernelSU module ZIP.
set -euo pipefail
export LC_ALL=C

if (( $# < 3 || $# > 4 )); then
    echo "Usage: $0 VERSION ANDROID_BIN OUTPUT_DIR [arm64-v8a|x86_64]" >&2
    exit 2
fi

version=$1
abi=${4:-arm64-v8a}
case "$abi" in
    arm64-v8a) arch=arm64 ;;
    x86_64) arch=x86_64 ;;
    *) echo "Unsupported Android ABI: $abi" >&2; exit 2 ;;
esac
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid version: $version" >&2; exit 2; }
binary_src=$(realpath "$2")
mkdir -p "$3"
output=$(realpath "$3")
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
project=$(realpath "$source_dir/../..")
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

binary="$scratch/rusttier-one"
cp "$binary_src" "$binary"
python3 "$project/tests/android-elf.py" --abi "$abi" --executable "$binary"

IFS=. read -r major minor patch <<< "$version"
version_code=$(( major * 10000 + minor * 100 + patch ))
stage="$scratch/module"
mkdir -p "$stage/bin" "$stage/META-INF/com/google/android"

sed -e "s/@VERSION@/$version/g" -e "s/@VERSION_CODE@/$version_code/g" \
    "$source_dir/module.prop.in" > "$stage/module.prop"
: > "$stage/skip_mount"
chmod 0644 "$stage/skip_mount"
install -m 0755 "$binary" "$stage/bin/rusttier-one"
install -m 0755 "$source_dir/rusttier-cli" "$stage/bin/rusttier-cli"
sed "s/@ARCH@/$arch/g" "$source_dir/customize.sh" > "$stage/customize.sh"
chmod 0755 "$stage/customize.sh"
for script in common.sh service.sh action.sh uninstall.sh; do
    install -m 0755 "$source_dir/$script" "$stage/$script"
done
install -m 0644 "$source_dir/sepolicy.rule" "$stage/sepolicy.rule"
install -m 0644 "$project/LICENSE" "$stage/LICENSE"
install -m 0644 "$project/crates/rusttier-sys/vendor/zerotier-one/LICENSE-MPL.txt" "$stage/LICENSE-MPL.txt"
install -m 0644 "$project/crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md" "$stage/UPSTREAM.md"

cat > "$stage/META-INF/com/google/android/update-binary" <<'EOF'
#!/sbin/sh
umask 022
ui_print() { echo "$1"; }
require_new_magisk() {
    ui_print "Please install KernelSU or Magisk v20.4+."
    exit 1
}
OUTFD=$2
ZIPFILE=$3
mount /data 2>/dev/null
[ -f /data/adb/magisk/util_functions.sh ] || require_new_magisk
. /data/adb/magisk/util_functions.sh
[ "$MAGISK_VER_CODE" -lt 20400 ] && require_new_magisk
install_module
exit 0
EOF
chmod 0755 "$stage/META-INF/com/google/android/update-binary"
printf '%s\n' '#MAGISK' > "$stage/META-INF/com/google/android/updater-script"
chmod 0644 "$stage/META-INF/com/google/android/updater-script"

out_zip="$output/rusttier-one-v$version-android-$arch-kernelsu.zip"
python3 - "$stage" "$out_zip" <<'PY'
from pathlib import Path
import stat
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

stage = Path(sys.argv[1])
out_zip = Path(sys.argv[2])
with ZipFile(out_zip, "w") as archive:
    for path in sorted(stage.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(stage).as_posix()
        mode = stat.S_IMODE(path.stat().st_mode)
        info = ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = (0o100000 | mode) << 16
        archive.writestr(info, path.read_bytes(), compress_type=ZIP_DEFLATED)
PY
printf 'Created %s\n' "$out_zip"
