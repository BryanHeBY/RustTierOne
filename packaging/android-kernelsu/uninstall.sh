#!/bin/sh
# Stop the daemon and remove its runtime socket directory while preserving node state.

MODDIR=${0%/*}
. "$MODDIR/common.sh"

load_config
stop_pid_file "$SUPERVISOR_PID_FILE"
stop_daemon
rm -rf "$SOCKET_DIR"
rm -f "$SUPERVISOR_PID_FILE"
