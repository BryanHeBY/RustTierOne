#!/bin/sh
# Boot-time supervisor for the RustTierOne Android Bionic daemon under KernelSU.

MODDIR=${0%/*}
. "$MODDIR/common.sh"

while [ "$(getprop sys.boot_completed)" != "1" ]; do
    sleep 2
done

migrate_legacy_state_dir || true
cleanup_legacy_system_wrapper "$MODDIR"
load_config
mkdir -p "$STATE_DIR"
chown 0:0 "$STATE_DIR"
chmod 0700 "$STATE_DIR"

printf '%s\n' "$$" > "$SUPERVISOR_PID_FILE"
trap 'stop_daemon; rm -f "$SUPERVISOR_PID_FILE"; exit 0' INT TERM

backoff=5
while [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; do
    app_uid=$(resolve_app_uid || true)
    prepare_socket_dir "$app_uid"
    if [ -n "$app_uid" ]; then
        set -- --management-socket-group "$app_uid" --management-allow-peer-uid 0 --management-allow-peer-uid "$app_uid"
    else
        set -- --management-allow-peer-uid 0
    fi
    SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts \
        "$DAEMON_BIN" -U -D "$STATE_DIR" \
        --management-socket "$SOCKET_PATH" \
        "$@" \
        --route-table "$ROUTE_TABLE" \
        --route-rule-priority "$ROUTE_RULE_PRIORITY" \
        >>"$DAEMON_LOG" 2>&1 &
    daemon_pid=$!
    printf '%s\n' "$daemon_pid" > "$DAEMON_PID_FILE"
    wait_and_label_socket "$daemon_pid" >>"$DAEMON_LOG" 2>&1 || true
    log_selinux_status >>"$DAEMON_LOG" 2>&1 || true
    started_at=$(date +%s)
    wait "$daemon_pid"
    status=$?
    ended_at=$(date +%s)
    if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
        break
    fi
    if [ $((ended_at - started_at)) -ge 60 ]; then
        backoff=5
    fi
    echo "$(date '+%Y-%m-%d %H:%M:%S') rusttier-one exited ($status); restarting in ${backoff}s" >>"$DAEMON_LOG"
    sleep "$backoff"
    if [ "$backoff" -lt 60 ]; then
        backoff=$((backoff * 2))
        if [ "$backoff" -gt 60 ]; then
            backoff=60
        fi
    fi
done

rm -f "$SUPERVISOR_PID_FILE"
