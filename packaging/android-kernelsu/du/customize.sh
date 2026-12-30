#!/system/bin/sh
# Hybrid migration installer. It never initializes/rewrites node state.
SKIPUNZIP=0
case "${ARCH:-unknown}" in
    arm64|arm64-v8a) device_arch=arm64 ;;
    x64|x86_64) device_arch=x86_64 ;;
    *) device_arch=unknown ;;
esac
[ "$device_arch" = '@ARCH@' ] || abort '! RustTierOne DU substrate architecture mismatch'
STATE_DIR=/data/local/rusttier-one
[ -d "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ] && [ "$(stat -c '%u:%g:%a' "$STATE_DIR")" = 0:0:700 ] || abort '! Existing private RT state required'
for f in ksu.conf identity.secret; do
    [ -f "$STATE_DIR/$f" ] && [ ! -L "$STATE_DIR/$f" ] && [ "$(stat -c '%u:%g:%a' "$STATE_DIR/$f")" = 0:0:600 ] || abort '! Existing private RT state/config required'
done
set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in common.sh du-common.sh service.sh action.sh uninstall.sh bin/rusttier-cli; do
    set_perm "$MODPATH/$f" 0 0 0755
done
ui_print '- Native DU substrate only; existing RT identity, state, config untouched. Reboot and verify substrate before starting managed package.'
