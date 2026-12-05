#!/usr/bin/env bash
# Inspect all package formats and verify systemd lifecycle on a disposable runner.
set -euo pipefail

packages=$1
upgrade=$2
deb=("$packages"/rusttier-one_*.deb)
deb_desktop=("$packages"/rusttier-desktop_*.deb)
rpm=("$packages"/*/rusttier-one-*.rpm)
rpm_desktop=("$packages"/*/rusttier-desktop-*.rpm)
arch=("$packages"/rusttier-one-*.pkg.tar.zst)
arch_desktop=("$packages"/rusttier-desktop-*.pkg.tar.zst)
deb_upgrade=("$upgrade"/rusttier-one_*.deb)
for artifact in "${deb[0]}" "${deb_desktop[0]}" "${rpm[0]}" "${rpm_desktop[0]}" \
    "${arch[0]}" "${arch_desktop[0]}" "${deb_upgrade[0]}"; do
    test -f "$artifact"
done

case $(uname -m) in
    x86_64) deb_arch=amd64 ;;
    aarch64) deb_arch=arm64 ;;
    *) exit 1 ;;
esac
for i in 0 1; do
    if [[ $i = 0 ]]; then
        deb_package=${deb[0]} rpm_package=${rpm[0]} arch_package=${arch[0]}
    else
        deb_package=${deb_desktop[0]} rpm_package=${rpm_desktop[0]} arch_package=${arch_desktop[0]}
    fi
    test "$(dpkg-deb -f "$deb_package" Architecture)" = "$deb_arch"
    test "$(rpm -qp --queryformat '%{ARCH}' "$rpm_package")" = "$(uname -m)"
    test "$(bsdtar -xOf "$arch_package" .PKGINFO | sed -n 's/^arch = //p')" = "$(uname -m)"
    contents[$i]=$(dpkg-deb --fsys-tarfile "$deb_package" | bsdtar -tf - | sed 's|^\./||; s|^lib/systemd/|usr/lib/systemd/|')
    rpm_contents[$i]=$(rpm -qpl "$rpm_package" | sed 's|^/||')
    arch_contents[$i]=$(bsdtar -tf "$arch_package" | sed 's|^\./||')
done
base_version=$(dpkg-deb -f "${deb[0]}" Version)
dpkg-deb -f "${deb_desktop[0]}" Depends | grep -F "rusttier-one (= $base_version)"
rpm_version=$(rpm -qp --queryformat '%{VERSION}-%{RELEASE}' "${rpm[0]}")
rpm -qpR "${rpm_desktop[0]}" | awk -v version="$rpm_version" \
    '$1 ~ /^rusttier-one(\(|$)/ && $2 == "=" && $3 == version { found=1 } END { exit !found }'
arch_version=$(bsdtar -xOf "${arch[0]}" .PKGINFO | sed -n 's/^pkgver = //p')
bsdtar -xOf "${arch_desktop[0]}" .PKGINFO | grep -Fx "depend = rusttier-one=$arch_version"

assert_owner() {
    local path=$1 owner=$2 other=$((1 - $2))
    for files in "${contents[$owner]}" "${rpm_contents[$owner]}" "${arch_contents[$owner]}"; do
        grep -Fxq "$path" <<<"$files"
    done
    for files in "${contents[$other]}" "${rpm_contents[$other]}" "${arch_contents[$other]}"; do
        if grep -Fxq "$path" <<<"$files"; then
            printf 'Unexpected duplicate ownership for %s\n' "$path" >&2
            return 1
        fi
    done
}
for path in usr/bin/{rusttier-one,rusttier-cli,rusttier-idtool} usr/lib/systemd/system/rusttier-one.service usr/lib/sysusers.d/rusttier-one.conf; do
    assert_owner "$path" 0
done
for path in usr/bin/rusttier-desktop-ui usr/lib/rusttier/{grant-desktop-access,desktop-install-note} \
    usr/share/polkit-1/actions/org.rusttier.one.desktop-access.policy \
    usr/share/applications/org.rusttier.desktop.desktop usr/share/icons/hicolor/scalable/apps/org.rusttier.desktop.svg; do
    assert_owner "$path" 1
done
bsdtar -xOf "${arch_desktop[0]}" .INSTALL | grep -F '/usr/lib/rusttier/desktop-install-note'
rpm -qp --scripts "${rpm_desktop[0]}" | grep -F '/usr/lib/rusttier/desktop-install-note'

test ! -e /usr/bin/rusttier-one
test ! -e /var/lib/rusttier-one
desktop_test_user=
cleanup() {
    sudo -n systemctl unmask rusttier-one.service >/dev/null 2>&1 || true
    sudo -n dpkg --purge rusttier-desktop rusttier-one >/dev/null 2>&1 || true
    if [[ -n $desktop_test_user ]]; then
        sudo -n userdel "$desktop_test_user" || true
    fi
}
trap cleanup EXIT
if [[ ! -c /dev/net/tun ]]; then
    sudo -n modprobe tun
fi
sudo -n dpkg -i "${deb[0]}"
test ! -e /usr/bin/rusttier-desktop-ui
systemctl is-enabled --quiet rusttier-one.service
systemctl is-active --quiet rusttier-one.service
await_node() {
    local status
    for _ in {1..30}; do
        if status=$(sudo -n rusttier-cli --json status); then
            jq -er '.address | select(test("^[0-9a-f]{10}$"))' <<<"$status"
            return
        fi
        sleep 1
    done
    sudo -n journalctl -u rusttier-one --no-pager -n 50 >&2
    return 1
}
address=$(await_node)
pid=$(systemctl show -p MainPID --value rusttier-one.service)
sudo -n env LC_ALL=C dpkg -i "${deb_desktop[0]}" | grep -F 'Sign out of the desktop session and back in'
test -x /usr/bin/rusttier-desktop-ui
test "$(systemctl show -p MainPID --value rusttier-one.service)" = "$pid"
sudo -n runuser -u nobody -g rusttier -- curl -fsS --unix-socket /run/rusttier-one/management.sock \
    http://localhost/status | jq -e --arg address "$address" '.address == $address'
if sudo -n runuser -u nobody -g nogroup -- curl -fsS --unix-socket /run/rusttier-one/management.sock \
    http://localhost/status; then
    printf '%s\n' 'A user outside the rusttier group connected to management.' >&2
    exit 1
fi
fixture=rusttier-package-test
sudo -n useradd --system --no-create-home "$fixture"
desktop_test_user=$fixture
desktop_test_uid=$(id -u "$desktop_test_user")
helper=/usr/lib/rusttier/grant-desktop-access
if sudo -n runuser -u "$desktop_test_user" -- env "PKEXEC_UID=$desktop_test_uid" "$helper" ||
    sudo -n env "PKEXEC_UID=$desktop_test_uid" "$helper" unused-argument; then
    printf '%s\n' 'The desktop grant helper accepted an unauthorized invocation.' >&2
    exit 1
fi
(
    coproc OLD_DESKTOP {
        sudo -n runuser -u "$desktop_test_user" -- bash -c '
            printf "ready\n"
            read -rt 15 signal && [ "$signal" = check ] || exit 1
            ! curl -fsS --unix-socket /run/rusttier-one/management.sock http://localhost/status
        '
    }
    stale_pid=$OLD_DESKTOP_PID
    read -rt 5 -u "${OLD_DESKTOP[0]}" ready
    test "$ready" = ready
    sudo -n env "PKEXEC_UID=$desktop_test_uid" "$helper"
    sudo -n runuser -u "$desktop_test_user" -- curl -fsS --unix-socket /run/rusttier-one/management.sock \
        http://localhost/status | jq -e --arg address "$address" '.address == $address'
    printf 'check\n' >&"${OLD_DESKTOP[1]}"
    wait "$stale_pid"
)
rusttier-cli --json service status | jq -e '.status == "running" and .startup == "automatic"'
sudo -n rusttier-cli --json service disable | jq -e '.status == "running" and .startup == "manual"'
test "$(systemctl show -p MainPID --value rusttier-one.service)" = "$pid"
sudo -n rusttier-cli --json service enable | jq -e '.status == "running" and .startup == "automatic"'
sudo -n dpkg --remove rusttier-desktop
test ! -e /usr/bin/rusttier-desktop-ui
test "$(systemctl show -p MainPID --value rusttier-one.service)" = "$pid"
sudo -n rusttier-cli service restart
test "$(await_node)" = "$address"
sudo -n rusttier-cli service stop
sudo -n rusttier-cli --json service disable | jq -e '.status == "stopped" and .startup == "manual"'
sudo -n dpkg -i "${deb_upgrade[0]}"
test "$(dpkg-query -W -f='${Version}' rusttier-one)" = "$(dpkg-deb -f "${deb_upgrade[0]}" Version)"
rusttier-cli --json service status | jq -e '.status == "stopped" and .startup == "manual"'
sudo -n systemctl mask rusttier-one.service
rusttier-cli --json service status | jq -e '.status == "stopped" and .startup == "disabled"'
if sudo -n rusttier-cli service enable; then
    printf '%s\n' 'Enabling automatic startup overrode a systemd mask.' >&2
    exit 1
fi
sudo -n systemctl unmask rusttier-one.service
sudo -n rusttier-cli service start
test "$(await_node)" = "$address"
pid=$(systemctl show -p MainPID --value rusttier-one.service)
sudo -n dpkg -i "${deb_upgrade[0]}"
test "$(await_node)" = "$address"
test "$(systemctl show -p MainPID --value rusttier-one.service)" != "$pid"
rusttier-cli --json service status | jq -e '.status == "running" and .startup == "manual"'
sudo -n dpkg --remove rusttier-one
test ! -e /usr/bin/rusttier-one
if systemctl is-active --quiet rusttier-one.service; then
    printf '%s\n' 'Removing the base package left the system service running.' >&2
    exit 1
fi
sudo -n test -s /var/lib/rusttier-one/identity.secret
