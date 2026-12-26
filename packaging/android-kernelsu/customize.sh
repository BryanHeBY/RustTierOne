#!/bin/sh
# KernelSU module installer for RustTierOne daemon.

SKIPUNZIP=0

case "${ARCH:-unknown}" in
    arm64|arm64-v8a) device_arch=arm64 ;;
    x64|x86_64) device_arch=x86_64 ;;
    *) device_arch=unknown ;;
esac
if [ "$device_arch" != "@ARCH@" ]; then
    abort "! RustTierOne KernelSU module requires @ARCH@ (got ${ARCH:-unknown})"
fi

MODDIR="$MODPATH"
. "$MODPATH/common.sh"

cleanup_legacy_system_wrapper "$MODPATH"
if [ "$LIVE_MODDIR" != "$MODPATH" ]; then
    cleanup_legacy_system_wrapper "$LIVE_MODDIR"
fi
[ -f "$MODPATH/skip_mount" ] || : > "$MODPATH/skip_mount"

had_legacy=0
if [ -d "$LEGACY_STATE_DIR" ] && [ ! -L "$LEGACY_STATE_DIR" ] && [ ! -e "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ]; then
    had_legacy=1
fi
migrate_legacy_state_dir || abort "! Failed to migrate legacy state directory"
if [ "$had_legacy" -eq 1 ]; then
    ui_print "- Migrated legacy state from $LEGACY_STATE_DIR to $STATE_DIR"
fi

ui_print "- Preparing $STATE_DIR state directory"
if [ -L "$STATE_DIR" ]; then
    abort "! Refusing symlink state directory $STATE_DIR"
fi
mkdir -p "$STATE_DIR"
chown 0:0 "$STATE_DIR"
chmod 0700 "$STATE_DIR"

if [ ! -f "$CONF_FILE" ]; then
    cat > "$CONF_FILE" <<EOF
APP_PACKAGE=$APP_PACKAGE
SOCKET_DIR=$SOCKET_DIR
SOCKET_PATH=$SOCKET_PATH
ROUTE_TABLE=$ROUTE_TABLE
ROUTE_RULE_PRIORITY=$ROUTE_RULE_PRIORITY
EOF
    chmod 0600 "$CONF_FILE"
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/skip_mount" 0 0 0644
set_perm "$MODPATH/bin/rusttier-one" 0 0 0755
set_perm "$MODPATH/bin/rusttier-cli" 0 0 0755
set_perm "$MODPATH/common.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755

if [ -r "$PACKAGES_LIST" ]; then
    app_uid=$(awk -v pkg="$APP_PACKAGE" '$1 == pkg { print $2; exit }' "$PACKAGES_LIST")
    if [ -n "$app_uid" ]; then
        ui_print "- Detected $APP_PACKAGE UID: $app_uid"
    else
        ui_print "- Install RustTierOne KSU APK, then run module action to refresh UID allowlist"
    fi
fi
