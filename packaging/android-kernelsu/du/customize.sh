#!/system/bin/sh
# Hybrid migration installer. It never initializes/rewrites node state.
SKIPUNZIP=0
case "${ARCH:-unknown}" in
    arm64|arm64-v8a) device_arch=arm64 ;;
    x64|x86_64) device_arch=x86_64 ;;
    *) device_arch=unknown ;;
esac
[ "$device_arch" = '@ARCH@' ] || abort '! RustTierOne DU substrate architecture mismatch'
# Old standalone is optional. If present, never rewrite or remove it; stage
# while active is permitted but boot provider requires disabled/absent.
OLD_MODDIR=/data/adb/modules/rusttier-one
if [ -e "$OLD_MODDIR" ] || [ -L "$OLD_MODDIR" ]; then
    [ -d "$OLD_MODDIR" ] && [ ! -L "$OLD_MODDIR" ] && [ "$(stat -c '%u' "$OLD_MODDIR")" = 0 ] || abort '! Invalid standalone RT module'
    [ -f "$OLD_MODDIR/module.prop" ] && [ ! -L "$OLD_MODDIR/module.prop" ] || abort '! Standalone module metadata missing'
    grep -qx 'id=rusttier-one' "$OLD_MODDIR/module.prop" || abort '! Standalone module ID mismatch'
    if grep -qx 'duManaged=1' "$OLD_MODDIR/module.prop"; then abort '! Existing module is not full standalone'; fi
    [ -f "$OLD_MODDIR/bin/rusttier-one" ] && [ ! -L "$OLD_MODDIR/bin/rusttier-one" ] && [ -x "$OLD_MODDIR/bin/rusttier-one" ] || abort '! Full standalone daemon missing'
    # Removal requested with DU already stopped is valid at the next boot;
    # provider refuses until old is actually absent, not merely marked remove.
fi
MODDIR="$MODPATH"
STATE_DIR=/data/local/rusttier-one
STATE_RECORD="$STATE_DIR.du-provisioned"
CONF_FILE="$STATE_DIR/ksu.conf"
LEGACY_STATE_DIR=/data/adb/rusttier-one
SUPERVISOR_PID_FILE="$STATE_DIR/ksu-supervisor.pid"
. "$MODPATH/common.sh"
. "$MODPATH/du-common.sh"
if require_absent "$STATE_DIR"; then
    require_absent "$LEGACY_STATE_DIR" && require_absent "$STATE_RECORD" || abort '! Older RT state or prior provisioning exists; explicit recovery required'
else
    strict_private_state || abort '! Partial/unsafe/dirty existing RT state; explicit recovery required'
fi
set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in common.sh du-common.sh service.sh action.sh uninstall.sh bin/rusttier-cli; do
    set_perm "$MODPATH/$f" 0 0 0755
done
ui_print '- Native DU substrate only; existing RT state untouched; fresh state is created once at boot only if absent. If standalone exists, disable it or remove it while DU is stopped, then reboot and verify substrate.'
