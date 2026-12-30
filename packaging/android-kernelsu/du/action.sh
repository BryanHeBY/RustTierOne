#!/system/bin/sh
# Explicit user action: refresh APK UID by restarting the DU-owned foreground node.
# The old native action likewise restarted RT. Do not launch or kill independently.
printf '%s\n' 'RustTierOne: restarting the DU network daemon; overlay traffic may briefly disconnect.'
exec /data/adb/modules/droidunit/bin/ductl --socket /dev/droidunit/control.sock service restart rusttier-one-du/daemon
