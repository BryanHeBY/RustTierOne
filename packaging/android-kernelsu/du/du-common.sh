#!/system/bin/sh
# Shared strict substrate verification. Source only from fixed native path or
# the supervisor-verified signed revision; ordinary KSU scripts are unchanged.
require_private_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%g:%a' "$1")" = 0:0:700 ]
}
require_private_file() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%g:%a' "$1")" = 0:0:600 ]
}
require_absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
# Distinct native module IDs retain the full original KSU fallback. It must
# remain explicitly disabled during DU operation. Never kill or modify it.
require_fallback_disabled() {
    old=/data/adb/modules/rusttier-one
    pending=/data/adb/modules_update
    [ -d "$old" ] && [ ! -L "$old" ] && [ "$(stat -c '%u' "$old")" = 0 ] || return 1
    [ -f "$old/module.prop" ] && [ ! -L "$old/module.prop" ] &&
        [ "$(stat -c '%u' "$old/module.prop")" = 0 ] || return 1
    grep -qx 'id=rusttier-one' "$old/module.prop" || return 1
    if grep -qx 'duManaged=1' "$old/module.prop"; then return 1; fi
    [ -f "$old/bin/rusttier-one" ] && [ ! -L "$old/bin/rusttier-one" ] &&
        [ -x "$old/bin/rusttier-one" ] && [ "$(stat -c '%u' "$old/bin/rusttier-one")" = 0 ] || return 1
    [ -f "$old/disable" ] && [ ! -L "$old/disable" ] && [ "$(stat -c '%u' "$old/disable")" = 0 ] || return 1
    require_absent "$old/remove" && require_absent "$old/update" &&
        require_absent "$pending/rusttier-one" && require_absent "$pending/rusttier-one-du-substrate" || return 1
    # Old supervisor may still be draining after a disable toggle. Its recorded
    # PID alone is never trusted or signalled. Check only that exact live PID's
    # command identity; unreadable/malformed evidence refuses new ownership.
    if [ -e "$SUPERVISOR_PID_FILE" ] || [ -L "$SUPERVISOR_PID_FILE" ]; then
        [ -f "$SUPERVISOR_PID_FILE" ] && [ ! -L "$SUPERVISOR_PID_FILE" ] &&
            [ "$(stat -c '%u' "$SUPERVISOR_PID_FILE")" = 0 ] || return 1
        legacy_pid=$(cat "$SUPERVISOR_PID_FILE")
        case "$legacy_pid" in ''|*[!0-9]*|0|1) return 1;; esac
        if [ -d "/proc/$legacy_pid" ]; then
            [ -r "/proc/$legacy_pid/cmdline" ] || return 1
            legacy_cmd=$(tr '\0' '\n' < "/proc/$legacy_pid/cmdline") || return 1
            [ -n "$legacy_cmd" ] || return 1
            if printf '%s\n' "$legacy_cmd" | grep -Fxq "$old/service.sh"; then return 1; fi
        fi
    fi
    return 0
}
strict_rt_config() {
    [ "$(id -u)" = 0 ] && [ "$(id -g)" = 0 ] || return 1
    [ -f "$MODDIR/module.prop" ] && [ ! -L "$MODDIR/module.prop" ] || return 1
    grep -qx 'id=rusttier-one-du-substrate' "$MODDIR/module.prop" && grep -qx 'duManaged=1' "$MODDIR/module.prop" || return 1
    require_absent "$MODDIR/disable" && require_absent "$MODDIR/remove" && require_absent "$MODDIR/update" || return 1
    require_fallback_disabled || return 1
    require_private_dir "$STATE_DIR" && require_private_file "$CONF_FILE" || return 1
    # Check only existence and metadata. Never display credentials or keys.
    require_private_file "$STATE_DIR/identity.secret" && [ -s "$STATE_DIR/identity.secret" ] || return 1
    load_config
    # First rollout deliberately supports the existing standard app endpoint
    # only. Do not overwrite or silently reinterpret custom socket settings.
    [ "$APP_PACKAGE" = org.rusttier.android.ksu ] &&
        [ "$SOCKET_DIR" = /dev/rusttier-one ] &&
        [ "$SOCKET_PATH" = /dev/rusttier-one/rusttier.sock ] || return 1
    require_absent "$STATE_DIR/droidunit.generation" || return 1
    [ "$(getenforce)" = Enforcing ] || return 1
    tun=/dev/net/tun
    [ -c "$tun" ] && [ ! -L "$tun" ] || tun=/dev/tun
    [ -c "$tun" ] && [ ! -L "$tun" ] || return 1
    # Probe only open/close of the character device: no ioctl/TAP allocation.
    ( exec 9<>"$tun" ) || return 1
    # Never send a signal based on a pidfile; reject a surviving old daemon.
    for proc in /proc/[0-9]*/comm; do
        [ -r "$proc" ] || continue
        IFS= read -r comm < "$proc" || continue
        [ "$comm" != rusttier-one ] && [ "$comm" != rusttierd ] || return 1
    done
    require_absent "$SOCKET_PATH" && require_absent "$SOCKET_DIR/du-ready/ready.sock"
}
strict_prepare_socket_dirs() {
    uid=$(resolve_app_uid || true)
    case "$uid" in ''|*[!0-9]*) uid=0;; esac
    [ ! -L "$SOCKET_DIR" ] && [ ! -L "$SOCKET_DIR/du-ready" ] || return 1
    mkdir -p "$SOCKET_DIR/du-ready" || return 1
    [ -d "$SOCKET_DIR" ] && [ -d "$SOCKET_DIR/du-ready" ] || return 1
    # Existing RT directory is root-owned; only adjust app group when no daemon
    # or endpoint exists (strict_rt_config checked immediately beforehand).
    [ "$(stat -c '%u' "$SOCKET_DIR")" = 0 ] && [ "$(stat -c '%u' "$SOCKET_DIR/du-ready")" = 0 ] || return 1
    chown "0:$uid" "$SOCKET_DIR" && chmod 0750 "$SOCKET_DIR" || return 1
    chown 0:0 "$SOCKET_DIR/du-ready" && chmod 0700 "$SOCKET_DIR/du-ready" || return 1
    chcon "$SELINUX_SOCK_CTX" "$SOCKET_DIR" && chcon "$SELINUX_SOCK_CTX" "$SOCKET_DIR/du-ready" || return 1
    [ "$(selinux_path_label "$SOCKET_DIR")" = "$SELINUX_SOCK_CTX" ] &&
      [ "$(selinux_path_label "$SOCKET_DIR/du-ready")" = "$SELINUX_SOCK_CTX" ] &&
      [ "$(stat -c '%u:%g:%a' "$SOCKET_DIR")" = "0:$uid:750" ] &&
      require_private_dir "$SOCKET_DIR/du-ready" || return 1
    APP_UID=$uid
}
