#!/system/bin/sh
# Hybrid migration installer. It never initializes/rewrites node state.
SKIPUNZIP=0
case "${ARCH:-unknown}" in
    arm64|arm64-v8a) device_arch=arm64 ;;
    x64|x86_64) device_arch=x86_64 ;;
    *) device_arch=unknown ;;
esac
[ "$device_arch" = '@ARCH@' ] || abort '! RustTierOne DU substrate architecture mismatch'
OLD_MODDIR=/data/adb/modules/rusttier-one
[ -d "$OLD_MODDIR" ] && [ ! -L "$OLD_MODDIR" ] && [ "$(stat -c '%u' "$OLD_MODDIR")" = 0 ] || abort '! Retained standalone RT module required'
[ -f "$OLD_MODDIR/module.prop" ] && [ ! -L "$OLD_MODDIR/module.prop" ] || abort '! Standalone module metadata missing'
grep -qx 'id=rusttier-one' "$OLD_MODDIR/module.prop" || abort '! Standalone module ID mismatch'
if grep -qx 'duManaged=1' "$OLD_MODDIR/module.prop"; then abort '! Existing module is not the full standalone fallback'; fi
[ -f "$OLD_MODDIR/bin/rusttier-one" ] && [ ! -L "$OLD_MODDIR/bin/rusttier-one" ] && [ -x "$OLD_MODDIR/bin/rusttier-one" ] || abort '! Full fallback daemon missing'
[ ! -e "$OLD_MODDIR/remove" ] && [ ! -L "$OLD_MODDIR/remove" ] || abort '! Standalone fallback is pending removal'
# Staging may occur while old is enabled. The new provider and launcher refuse
# ownership until old has been explicitly disabled and a cold boot completed.
STATE_DIR=/data/local/rusttier-one
[ -d "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ] && [ "$(stat -c '%u:%g:%a' "$STATE_DIR")" = 0:0:700 ] || abort '! Existing private RT state required'
for f in ksu.conf identity.secret; do
    [ -f "$STATE_DIR/$f" ] && [ ! -L "$STATE_DIR/$f" ] && [ "$(stat -c '%u:%g:%a' "$STATE_DIR/$f")" = 0:0:600 ] || abort '! Existing private RT state/config required'
done
set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in common.sh du-common.sh service.sh action.sh uninstall.sh bin/rusttier-cli; do
    set_perm "$MODPATH/$f" 0 0 0755
done
ui_print '- Native DU substrate only; existing RT identity, state, config untouched. Disable the retained old rusttier-one module, then reboot and verify substrate before starting managed package.'
