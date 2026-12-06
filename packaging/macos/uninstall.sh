#!/bin/sh
# Remove the macOS program files and service while preserving node state.
set -eu

if [ "$(/usr/bin/id -u)" -ne 0 ]; then
    printf '%s\n' 'Run this uninstaller with sudo.' >&2
    exit 1
fi

label=system/org.rusttier.one
if /bin/launchctl print "$label" >/dev/null 2>&1; then
    /bin/launchctl bootout "$label"
fi
/bin/rm -f /Library/LaunchDaemons/org.rusttier.one.plist \
    /Library/PrivilegedHelperTools/org.rusttier.one.plist \
    /Library/PrivilegedHelperTools/org.rusttier.one \
    /Library/PrivilegedHelperTools/org.rusttier.one.uninstall \
    /usr/local/bin/rusttier-cli /usr/local/bin/rusttier-idtool
/bin/rm -rf /Applications/RustTierOne.app
if /usr/sbin/pkgutil --pkg-info org.rusttier.one >/dev/null 2>&1; then
    /usr/sbin/pkgutil --forget org.rusttier.one
fi
if /usr/sbin/pkgutil --pkg-info org.rusttier.one.manual >/dev/null 2>&1; then
    /usr/sbin/pkgutil --forget org.rusttier.one.manual
fi
