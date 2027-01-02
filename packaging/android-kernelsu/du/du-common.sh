#!/system/bin/sh
# Shared strict substrate verification. Source only from fixed native path or
# the supervisor-verified signed revision; ordinary KSU scripts are unchanged.
require_private_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%g:%a' "$1")" = 0:0:700 ]
}
# Only DU's shared traversal anchors may be 0711. Keep all native state,
# readiness and revision-private paths under their existing strict checks.
require_du_traversal_root() {
    [ -d "$1" ] && [ ! -L "$1" ] || return 1
    case "$(stat -c '%u:%g:%a' "$1")" in
        "${2:-0}:${3:-0}:700"|"${2:-0}:${3:-0}:711") return 0 ;;
        *) return 1 ;;
    esac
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
    # Standalone is optional. If it exists (even an unexpected symlink), we
    # require a complete, explicitly disabled module. Pending old install or
    # removal never authorizes a managed spawn.
    require_absent "$pending/rusttier-one" && require_absent "$pending/rusttier-one-du-substrate" || return 1
    if ! require_absent "$old"; then
        [ -d "$old" ] && [ ! -L "$old" ] && [ "$(stat -c '%u' "$old")" = 0 ] || return 1
        [ -f "$old/module.prop" ] && [ ! -L "$old/module.prop" ] &&
            [ "$(stat -c '%u' "$old/module.prop")" = 0 ] || return 1
        grep -qx 'id=rusttier-one' "$old/module.prop" || return 1
        if grep -qx 'duManaged=1' "$old/module.prop"; then return 1; fi
        [ -f "$old/bin/rusttier-one" ] && [ ! -L "$old/bin/rusttier-one" ] &&
            [ -x "$old/bin/rusttier-one" ] && [ "$(stat -c '%u' "$old/bin/rusttier-one")" = 0 ] || return 1
        [ -f "$old/disable" ] && [ ! -L "$old/disable" ] && [ "$(stat -c '%u' "$old/disable")" = 0 ] || return 1
        require_absent "$old/remove" && require_absent "$old/update" || return 1
    fi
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
# First identity provisioning is authorized only for a native-created, pristine
# private directory. An interrupted or partial preexisting directory is not fresh.
strict_private_state() {
    require_private_dir "$STATE_DIR" && require_private_file "$CONF_FILE" || return 1
    require_absent "$STATE_DIR/droidunit.generation" || return 1
    if ! require_absent "$STATE_DIR/droidunit.fresh"; then
        require_private_file "$STATE_DIR/droidunit.fresh" || return 1
        [ "$(cat "$STATE_DIR/droidunit.fresh")" = rusttier-one-du-fresh-v1 ] || return 1
        # Enumerate all entries including dotfiles; only config and fresh permit.
        for entry in "$STATE_DIR"/* "$STATE_DIR"/.[!.]* "$STATE_DIR"/..?*; do
            [ -e "$entry" ] || [ -L "$entry" ] || continue
            case "$entry" in "$CONF_FILE"|"$STATE_DIR/droidunit.fresh") ;; *) return 1;; esac
        done
    else
        # Only existence and metadata, never display or copy credentials.
        require_private_file "$STATE_DIR/identity.secret" && [ -s "$STATE_DIR/identity.secret" ] &&
            require_private_file "$STATE_DIR/identity.public" && [ -s "$STATE_DIR/identity.public" ] || return 1
    fi
}
strict_no_legacy_process() {
    for proc in /proc/[0-9]*/comm; do
        [ -r "$proc" ] || continue
        IFS= read -r comm < "$proc" || continue
        [ "$comm" != rusttier-one ] && [ "$comm" != rusttierd ] || return 1
    done
    return 0
}
strict_native_owner() {
    [ "$(id -u)" = 0 ] && [ "$(id -g)" = 0 ] || return 1
    [ -f "$MODDIR/module.prop" ] && [ ! -L "$MODDIR/module.prop" ] || return 1
    grep -qx 'id=rusttier-one-du-substrate' "$MODDIR/module.prop" && grep -qx 'duManaged=1' "$MODDIR/module.prop" || return 1
    require_absent "$MODDIR/disable" && require_absent "$MODDIR/remove" && require_absent "$MODDIR/update" || return 1
    require_fallback_disabled && strict_no_legacy_process || return 1
}
require_state_record() {
    require_private_file "$STATE_RECORD" && [ "$(cat "$STATE_RECORD")" = rusttier-one-du-state-v1 ]
}
create_state_record() {
    # Durable sibling survives loss of the node directory. Only a native
    # provider with a verified existing/pristine state may establish it.
    ( umask 077; set -C; printf '%s\n' rusttier-one-du-state-v1 > "$STATE_RECORD" ) || return 1
    require_state_record || return 1
    sync -f "$STATE_RECORD" 2>/dev/null || sync || return 1
    sync -f "$(dirname "$STATE_RECORD")" 2>/dev/null || sync || return 1
}
prepare_fresh_state() {
    # Provider-only. An absent state directory after any prior provisioning is
    # ambiguous data loss, never permission to generate another identity.
    strict_native_owner && [ "$(getenforce)" = Enforcing ] || return 1
    if ! require_absent "$STATE_DIR"; then
        strict_private_state || return 1
        if require_absent "$STATE_RECORD"; then create_state_record; else require_state_record; fi
        return $?
    fi
    require_absent "$LEGACY_STATE_DIR" && require_absent "$STATE_RECORD" || return 1
    # Write durable external record first. If boot is interrupted before mkdir,
    # the next boot refuses automatic provisioning rather than resetting.
    create_state_record || return 1
    mkdir -m 0700 "$STATE_DIR" || return 1
    require_private_dir "$STATE_DIR" || return 1
    ( umask 077; set -C; cat > "$CONF_FILE" <<'CONFIG'
APP_PACKAGE=org.rusttier.android.ksu
SOCKET_DIR=/dev/rusttier-one
SOCKET_PATH=/dev/rusttier-one/rusttier.sock
ROUTE_TABLE=250
ROUTE_RULE_PRIORITY=9500
CONFIG
    ) || return 1
    ( umask 077; set -C; printf '%s\n' rusttier-one-du-fresh-v1 > "$STATE_DIR/droidunit.fresh" ) || return 1
    strict_private_state
}
strict_rt_config() {
    strict_native_owner && strict_private_state && require_state_record || return 1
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
    strict_no_legacy_process || return 1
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
