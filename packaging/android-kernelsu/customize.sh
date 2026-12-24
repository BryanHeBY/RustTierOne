#!/bin/sh
# KernelSU module installer for RustTierOne daemon.

SKIPUNZIP=0

if [ "$ARCH" != "arm64" ]; then
    abort "! RustTierOne KernelSU module requires arm64 (got ${ARCH:-unknown})"
fi

ui_print "- Preparing /data/adb/rusttier-one state directory"
mkdir -p /data/adb/rusttier-one
chown 0:0 /data/adb/rusttier-one
chmod 0700 /data/adb/rusttier-one

if [ ! -f /data/adb/rusttier-one/ksu.conf ]; then
    cat > /data/adb/rusttier-one/ksu.conf <<'EOF'
APP_PACKAGE=org.rusttier.android.ksu
SOCKET_DIR=/dev/rusttier-one
SOCKET_PATH=/dev/rusttier-one/rusttier.sock
ROUTE_TABLE=250
ROUTE_RULE_PRIORITY=9500
EOF
    chmod 0600 /data/adb/rusttier-one/ksu.conf
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/rusttier-one" 0 0 0755
set_perm "$MODPATH/system/bin/rusttier-cli" 0 0 0755
set_perm "$MODPATH/common.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755

if [ -r /data/system/packages.list ]; then
    app_uid=$(awk '$1 == "org.rusttier.android.ksu" { print $2; exit }' /data/system/packages.list)
    if [ -n "$app_uid" ]; then
        ui_print "- Detected org.rusttier.android.ksu UID: $app_uid"
    else
        ui_print "- Install RustTierOne KSU APK, then run module action to refresh UID allowlist"
    fi
fi
