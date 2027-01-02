#!/system/bin/sh
# Native substrate only. Never owns or starts the DU-managed node.
set -eu
umask 077
MODDIR=/data/adb/modules/rusttier-one-du-substrate
STATE_DIR=/data/local/rusttier-one
STATE_RECORD="$STATE_DIR.du-provisioned"
CONF_FILE="$STATE_DIR/ksu.conf"
LEGACY_STATE_DIR=/data/adb/rusttier-one
SUPERVISOR_PID_FILE="$STATE_DIR/ksu-supervisor.pid"
. "$MODDIR/common.sh"
. "$MODDIR/du-common.sh"
while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 2; done
MARKER_DIR=/data/local/droidunit/ksu-readiness
MARKER="$MARKER_DIR/rusttier-one-du-substrate.json"
# DU creates the actual private directory. A provider started first may
# briefly wait; an existing unsafe directory never authorizes publication.
waits=0
while require_absent "$MARKER_DIR"; do
    [ "$waits" -lt 120 ] || exit 1
    waits=$((waits+1))
    sleep 1
done
require_du_traversal_root /data/local/droidunit && require_private_dir "$MARKER_DIR" || exit 1
if [ -e "$MARKER" ] || [ -L "$MARKER" ]; then
    require_private_file "$MARKER" || exit 1
    rm -f "$MARKER"
fi
prepare_fresh_state && strict_rt_config && strict_prepare_socket_dirs || exit 1
version_code=$(sed -n 's/^versionCode=//p' "$MODDIR/module.prop")
case "$version_code" in ''|*[!0-9]*) exit 1;; esac
boot=$(cat /proc/sys/kernel/random/boot_id)
[ "${#boot}" -eq 36 ] || exit 1
case "$boot" in *[!0-9a-f-]*) exit 1;; esac
hash=$(sha256sum "$MODDIR/module.prop" | cut -d ' ' -f1)
[ "${#hash}" -eq 64 ] || exit 1
case "$hash" in *[!0-9a-f]*) exit 1;; esac
tmp=$(mktemp "$MARKER_DIR/.rt-readiness.XXXXXX")
trap 'rm -f "$tmp"' EXIT HUP INT TERM
printf '{"schema_version":1,"id":"rusttier-one-du-substrate","version_code":%s,"module_prop_sha256":"%s","boot_id":"%s","daemon_owner":"droidunit","substrate_ready":true}\n' "$version_code" "$hash" "$boot" > "$tmp"
chmod 0600 "$tmp"
chown 0:0 "$tmp"
mv -f "$tmp" "$MARKER"
require_private_file "$MARKER"
