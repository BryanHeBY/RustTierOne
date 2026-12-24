#!/bin/sh
# Shared POSIX helpers for the RustTierOne KernelSU module.

MODDIR=${MODDIR:-/data/adb/modules/rusttier-one}
STATE_DIR=${STATE_DIR:-/data/adb/rusttier-one}
CONF_FILE=${CONF_FILE:-$STATE_DIR/ksu.conf}
PACKAGES_LIST=${PACKAGES_LIST:-/data/system/packages.list}
DAEMON_BIN=${DAEMON_BIN:-$MODDIR/bin/rusttier-one}
DAEMON_PID_FILE=${DAEMON_PID_FILE:-$STATE_DIR/rusttier-one.pid}
SUPERVISOR_PID_FILE=${SUPERVISOR_PID_FILE:-$STATE_DIR/ksu-supervisor.pid}
DAEMON_LOG=${DAEMON_LOG:-$STATE_DIR/ksu-daemon.log}

APP_PACKAGE=org.rusttier.android.ksu
SOCKET_DIR=/dev/rusttier-one
SOCKET_PATH=/dev/rusttier-one/rusttier.sock
ROUTE_TABLE=250
ROUTE_RULE_PRIORITY=9500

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

prepare_socket_dir() {
    app_uid=$1
    mkdir -p "$SOCKET_DIR"
    if [ -n "$app_uid" ]; then
        chown "0:$app_uid" "$SOCKET_DIR"
        chmod 0750 "$SOCKET_DIR"
    else
        chown 0:0 "$SOCKET_DIR"
        chmod 0700 "$SOCKET_DIR"
    fi
    if command -v chcon >/dev/null 2>&1; then
        chcon u:object_r:rusttier_sock_file:s0 "$SOCKET_DIR" >/dev/null 2>&1 || true
    fi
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
