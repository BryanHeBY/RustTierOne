#!/bin/sh
# Shared POSIX helpers for the RustTierOne KernelSU module.

MODDIR=${MODDIR:-/data/adb/modules/rusttier-one}
LIVE_MODDIR=${LIVE_MODDIR:-/data/adb/modules/rusttier-one}
STATE_DIR=${STATE_DIR:-/data/local/rusttier-one}
LEGACY_STATE_DIR=${LEGACY_STATE_DIR:-/data/adb/rusttier-one}
CONF_FILE=${CONF_FILE:-$STATE_DIR/ksu.conf}
PACKAGES_LIST=${PACKAGES_LIST:-/data/system/packages.list}
DAEMON_BIN=${DAEMON_BIN:-$MODDIR/bin/rusttier-one}
DAEMON_PID_FILE=${DAEMON_PID_FILE:-$STATE_DIR/rusttier-one.pid}
SUPERVISOR_PID_FILE=${SUPERVISOR_PID_FILE:-$STATE_DIR/ksu-supervisor.pid}
DAEMON_LOG=${DAEMON_LOG:-$STATE_DIR/ksu-daemon.log}

APP_PACKAGE=org.rusttier.android.ksu
SOCKET_DIR=/dev/rusttier-one
SOCKET_PATH=/dev/rusttier-one/rusttier.sock
SELINUX_SOCK_CTX=${SELINUX_SOCK_CTX:-u:object_r:rusttier_sock_file:s0}
ROUTE_TABLE=250
ROUTE_RULE_PRIORITY=9500

cleanup_legacy_system_wrapper() {
    target_moddir=${1:-$MODDIR}
    [ -n "$target_moddir" ] || return 0
    [ -d "$target_moddir" ] && [ ! -L "$target_moddir" ] || return 0
    legacy_sys="$target_moddir/system"
    legacy_bin="$legacy_sys/bin"
    legacy_cli="$legacy_bin/rusttier-cli"
    if [ -L "$legacy_sys" ] || [ -L "$legacy_bin" ]; then
        return 0
    fi
    if [ -f "$legacy_cli" ] || [ -L "$legacy_cli" ]; then
        rm -f "$legacy_cli"
    fi
    if [ -d "$legacy_bin" ]; then
        rmdir "$legacy_bin" 2>/dev/null || true
    fi
    if [ -d "$legacy_sys" ]; then
        rmdir "$legacy_sys" 2>/dev/null || true
    fi
}

migrate_legacy_state_dir() {
    if [ -L "$STATE_DIR" ] || [ -L "$LEGACY_STATE_DIR" ]; then
        printf 'rusttier-one: refusing symlink state directory (%s -> %s)\n' "$LEGACY_STATE_DIR" "$STATE_DIR" >&2
        return 1
    fi
    if [ "$STATE_DIR" = "$LEGACY_STATE_DIR" ] || [ ! -d "$LEGACY_STATE_DIR" ] || [ -e "$STATE_DIR" ]; then
        return 0
    fi
    parent_dir=$(dirname "$STATE_DIR")
    mkdir -p "$parent_dir"
    mv "$LEGACY_STATE_DIR" "$STATE_DIR"
    if [ "$(id -u)" = "0" ]; then
        chown 0:0 "$STATE_DIR"
    fi
    chmod 0700 "$STATE_DIR"
    if [ -f "$STATE_DIR/ksu.conf" ]; then
        chmod 0600 "$STATE_DIR/ksu.conf"
    fi
}

load_config() {
    [ -f "$CONF_FILE" ] || return 0
    while IFS='=' read -r raw_key raw_val || [ -n "$raw_key" ]; do
        key=$(printf '%s' "$raw_key" | tr -d ' \t\r')
        val=$(printf '%s' "$raw_val" | tr -d '\r')
        case "$key" in
            ''|'#'*) continue ;;
            APP_PACKAGE)
                case "$val" in
                    *[!A-Za-z0-9._]*|'') ;;
                    *) APP_PACKAGE=$val ;;
                esac
                ;;
            SOCKET_DIR)
                case "$val" in
                    /*) SOCKET_DIR=$val ;;
                esac
                ;;
            SOCKET_PATH)
                case "$val" in
                    /*) SOCKET_PATH=$val ;;
                esac
                ;;
            ROUTE_TABLE)
                case "$val" in
                    *[!0-9]*|'') ;;
                    *)
                        if [ "$val" -ge 1 ] && [ "$val" -le 252 ]; then
                            ROUTE_TABLE=$val
                        fi
                        ;;
                esac
                ;;
            ROUTE_RULE_PRIORITY)
                case "$val" in
                    *[!0-9]*|'') ;;
                    *)
                        if [ "$val" -ge 1 ] && [ "$val" -le 32765 ]; then
                            ROUTE_RULE_PRIORITY=$val
                        fi
                        ;;
                esac
                ;;
        esac
    done < "$CONF_FILE"
}

resolve_app_uid() {
    [ -r "$PACKAGES_LIST" ] || return 1
    uid=$(awk -v pkg="$APP_PACKAGE" '$1 == pkg { print $2; exit }' "$PACKAGES_LIST")
    case "$uid" in
        ''|*[!0-9]*) return 1 ;;
    esac
    if [ "$uid" -lt 10000 ]; then
        return 1
    fi
    printf '%s\n' "$uid"
}

apply_selinux_label() {
    target=$1
    command -v chcon >/dev/null 2>&1 || return 0
    rc=0
    chcon "$SELINUX_SOCK_CTX" "$target" >/dev/null 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf unknown)
        printf '%s rusttier-one: chcon %s %s failed (exit %s)\n' "$ts" "$SELINUX_SOCK_CTX" "$target" "$rc" >&2
        return "$rc"
    fi
    return 0
}

prepare_socket_dir() {
    app_uid=$1
    if [ -L "$SOCKET_DIR" ]; then
        printf 'rusttier-one: refusing symlink socket directory %s\n' "$SOCKET_DIR" >&2
        return 1
    fi
    mkdir -p "$SOCKET_DIR"
    if [ -n "$app_uid" ]; then
        chown "0:$app_uid" "$SOCKET_DIR"
        chmod 0750 "$SOCKET_DIR"
    else
        chown 0:0 "$SOCKET_DIR"
        chmod 0700 "$SOCKET_DIR"
    fi
    apply_selinux_label "$SOCKET_DIR" || true
}

wait_and_label_socket() {
    daemon_pid=$1
    tries=0
    while [ "$tries" -lt 50 ]; do
        kill -0 "$daemon_pid" >/dev/null 2>&1 || return 1
        if [ -S "$SOCKET_PATH" ]; then
            apply_selinux_label "$SOCKET_PATH" || true
            return 0
        fi
        sleep 0.1 2>/dev/null || sleep 1
        tries=$((tries + 1))
    done
    ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf unknown)
    printf '%s rusttier-one: socket %s not observed for PID %s within timeout\n' "$ts" "$SOCKET_PATH" "$daemon_pid" >&2
    return 0
}

selinux_path_label() {
    path=$1
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        printf 'missing'
        return 0
    fi
    if [ -d "$path" ]; then
        label=$(ls -Zd "$path" 2>/dev/null | awk '{ print $1; exit }')
    else
        label=$(ls -Z "$path" 2>/dev/null | awk '{ print $1; exit }')
    fi
    if [ -n "$label" ]; then
        printf '%s' "$label"
    else
        printf 'unknown'
    fi
}

log_selinux_status() {
    ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf unknown)
    mode=$(getenforce 2>/dev/null || printf unknown)
    domain=$(id -Z 2>/dev/null || printf unknown)
    dir_ctx=$(selinux_path_label "$SOCKET_DIR")
    sock_ctx=$(selinux_path_label "$SOCKET_PATH")
    printf '%s rusttier-one selinux: mode=%s domain=%s dir=%s sock=%s\n' \
        "$ts" "$mode" "$domain" "$dir_ctx" "$sock_ctx"
}

stop_pid_file() {
    pidfile=$1
    [ -r "$pidfile" ] || return 0
    pid=$(tr -d ' \t\r\n' < "$pidfile")
    case "$pid" in
        ''|*[!0-9]*) return 0 ;;
    esac
    kill "$pid" >/dev/null 2>&1 || return 0
    tries=0
    while kill -0 "$pid" >/dev/null 2>&1 && [ "$tries" -lt 25 ]; do
        sleep 0.2
        tries=$((tries + 1))
    done
}

stop_daemon() {
    stop_pid_file "$DAEMON_PID_FILE"
    rm -f "$SOCKET_PATH"
}
