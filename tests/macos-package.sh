#!/bin/sh
# Exercise the real launchd job and preserve the installed identity across upgrades.
set -eu

bin=$1
work=$(mktemp -d)
cli=/usr/local/bin/rusttier-cli
uninstall=/Library/PrivilegedHelperTools/org.rusttier.one.uninstall
state='/Library/Application Support/RustTierOne'
cleanup() {
    if [ -x "$uninstall" ]; then
        sudo -n /bin/launchctl enable system/org.rusttier.one || true
        sudo -n "$uninstall" || true
    fi
    rm -rf -- "$work"
}

# This test is only run on a disposable macOS CI worker.
test ! -e "$cli"
test ! -e "$uninstall"
test ! -e "$state"
test ! -e /Applications/RustTierOne.app
trap cleanup EXIT

await_node() {
    attempts=0
    until sudo -n "$cli" --json status >"$work/status.json"; do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 30 ]; then
            sudo -n /bin/launchctl print system/org.rusttier.one >&2 || true
            return 1
        fi
        sleep 1
    done
    jq -er '.address | select(test("^[0-9a-f]{10}$"))' "$work/status.json"
}

await_interface() {
    attempts=0
    until interface=$(sudo -n "$cli" --json network "$network" |
        jq -er 'select(.status == "OK") | .portDeviceName | select(test("^utun[0-9]+$"))'); do
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 30 ]; then
            sudo -n "$cli" --json network "$network" >&2 || true
            /sbin/ifconfig >&2
            return 1
        fi
        sleep 1
    done
    printf '%s\n' "$interface"
}

sh packaging/macos/build.sh "$bin" 0.1.0 "$work/first.pkg"
sh packaging/macos/build.sh "$bin" 0.1.1 "$work/upgrade.pkg"
sh packaging/macos/build.sh "$bin" 0.1.2 "$work/stopped-upgrade.pkg"
sh packaging/macos/build.sh "$bin" 0.1.3 "$work/disabled-upgrade.pkg"
sh packaging/macos/build.sh "$bin" 0.1.4 "$work/manual-boot.pkg"
sudo -n /usr/sbin/installer -pkg "$work/first.pkg" -target /
/usr/bin/codesign --verify /Applications/RustTierOne.app
test -x /Applications/RustTierOne.app/Contents/MacOS/RustTierOne
/usr/bin/plutil -lint /Applications/RustTierOne.app/Contents/Library/LaunchAgents/org.rusttier.desktop.login.plist
node=$(await_node)
network=ff5f645f65000000
sudo -n "$cli" join "$network"
/sbin/ifconfig "$(await_interface)" | grep -F 'inet6 fc'
curl -fsS --unix-socket /var/run/rusttier-one/management.sock http://localhost/status |
    jq -e --arg address "$node" '.address == $address'
sudo -n "$cli" --json service status | jq -e '.status == "running" and .startup == "automatic"'
sudo -n "$cli" service restart
test "$(await_node)" = "$node"
sudo -n /usr/sbin/installer -pkg "$work/upgrade.pkg" -target /
test "$(await_node)" = "$node"
/sbin/ifconfig "$(await_interface)" | grep -F 'inet6 fc'
sudo -n "$cli" leave "$network"
/usr/sbin/pkgutil --pkg-info-plist org.rusttier.one |
    /usr/bin/plutil -extract pkg-version raw - | /usr/bin/grep -Fx '0.1.1'
sudo -n "$cli" service stop
sudo -n "$cli" --json service status | jq -e '.status == "stopped" and .startup == "automatic"'
sudo -n /usr/sbin/installer -pkg "$work/stopped-upgrade.pkg" -target /
sudo -n "$cli" --json service status | jq -e '.status == "stopped" and .startup == "automatic"'
sudo -n /bin/launchctl disable system/org.rusttier.one
sudo -n /usr/sbin/installer -pkg "$work/disabled-upgrade.pkg" -target /
sudo -n "$cli" --json service status | jq -e '.status == "stopped" and .startup == "disabled"'
sudo -n /bin/launchctl enable system/org.rusttier.one
sudo -n "$cli" service start
test "$(await_node)" = "$node"
cat >"$work/manual-choice.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array><dict>
    <key>choiceIdentifier</key><string>manual</string>
    <key>choiceAttribute</key><string>selected</string>
    <key>attributeSetting</key><integer>1</integer>
</dict></array></plist>
EOF
sudo -n /usr/sbin/installer -pkg "$work/manual-boot.pkg" -target / -applyChoiceChangesXML "$work/manual-choice.plist"
sudo -n "$cli" --json service status | jq -e '.status == "running" and .startup == "manual"'
sudo -n "$cli" service stop
sudo -n "$cli" service start
test "$(await_node)" = "$node"
sudo -n "$cli" service enable
sudo -n "$cli" --json service status | jq -e '.status == "running" and .startup == "automatic"'
sudo -n "$uninstall"
test ! -e "$cli"
test ! -e "$uninstall"
test ! -e /Applications/RustTierOne.app
sudo -n test -s "$state/identity.secret"
if /usr/sbin/pkgutil --pkg-info org.rusttier.one; then
    printf '%s\n' 'Uninstall left the package receipt registered.' >&2
    exit 1
fi
if /bin/launchctl print system/org.rusttier.one; then
    printf '%s\n' 'Uninstall left the LaunchDaemon registered.' >&2
    exit 1
fi
