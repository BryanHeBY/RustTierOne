#!/bin/sh
# KernelSU Manager action: refresh app UID allowlist and restart the daemon.

MODDIR=${0%/*}
. "$MODDIR/common.sh"

load_config
app_uid=$(resolve_app_uid || true)
if [ -n "$app_uid" ]; then
    echo "Resolved $APP_PACKAGE UID: $app_uid"
else
    echo "Warning: $APP_PACKAGE is not installed; allowing root UID 0 only"
fi

stop_daemon
prepare_socket_dir "$app_uid"

if [ -r "$SUPERVISOR_PID_FILE" ]; then
    sup_pid=$(tr -d ' \t\r\n' < "$SUPERVISOR_PID_FILE")
    if [ -n "$sup_pid" ] && kill -0 "$sup_pid" >/dev/null 2>&1; then
        echo "Signaled supervisor PID $sup_pid to relaunch rusttier-one"
        sleep 2
        if [ -r "$DAEMON_PID_FILE" ]; then
            dpid=$(tr -d ' \t\r\n' < "$DAEMON_PID_FILE")
            if kill -0 "$dpid" >/dev/null 2>&1; then
                echo "rusttier-one running (PID $dpid) at $SOCKET_PATH"
                log_selinux_status
                exit 0
            fi
        fi
    fi
fi

sh "$MODDIR/service.sh" >/dev/null 2>&1 &
sleep 2
if [ -r "$DAEMON_PID_FILE" ] && kill -0 "$(tr -d ' \t\r\n' < "$DAEMON_PID_FILE")" >/dev/null 2>&1; then
    echo "rusttier-one started at $SOCKET_PATH"
    log_selinux_status
else
    echo "Failed to confirm rusttier-one startup; check $DAEMON_LOG"
    exit 1
fi
