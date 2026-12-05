#!/usr/bin/env bash
# Inspect all package formats and verify systemd lifecycle on a disposable runner.
set -euo pipefail

packages=$1
deb=("$packages"/rusttier-one_*.deb)
rpm=("$packages"/*/rusttier-one-*.rpm)
arch=("$packages"/rusttier-one-*.pkg.tar.zst)
test -f "${deb[0]}"
test -f "${rpm[0]}"
test -f "${arch[0]}"

case $(uname -m) in
    x86_64) deb_arch=amd64 ;;
    aarch64) deb_arch=arm64 ;;
    *) exit 1 ;;
esac
test "$(dpkg-deb -f "${deb[0]}" Architecture)" = "$deb_arch"
test "$(rpm -qp --queryformat '%{ARCH}' "${rpm[0]}")" = "$(uname -m)"
test "$(bsdtar -xOf "${arch[0]}" .PKGINFO | sed -n 's/^arch = //p')" = "$(uname -m)"
deb_files=$(dpkg-deb -c "${deb[0]}")
rpm_files=$(rpm -qpl "${rpm[0]}")
arch_files=$(bsdtar -tf "${arch[0]}" | sed 's|^\./||')
for path in usr/bin/{rusttier-one,rusttier-cli,rusttier-idtool,rusttier-desktop-ui} usr/lib/systemd/system/rusttier-one.service usr/share/applications/org.rusttier.desktop.desktop; do
    grep -Fq "$path" <<<"$deb_files"
    grep -Fxq "/$path" <<<"$rpm_files"
    grep -Fxq "$path" <<<"$arch_files"
done

test ! -e /usr/bin/rusttier-one
test ! -e /var/lib/rusttier-one
trap 'sudo -n dpkg --remove rusttier-one >/dev/null 2>&1 || true' EXIT
if [[ ! -c /dev/net/tun ]]; then
    sudo -n modprobe tun
fi
sudo -n dpkg -i "${deb[0]}"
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
sudo -n rusttier-cli service start
address=$(await_node)
sudo -n runuser -u nobody -g rusttier -- curl -fsS --unix-socket /run/rusttier-one/management.sock \
    http://localhost/status | jq -e --arg address "$address" '.address == $address'
if sudo -n runuser -u nobody -g nogroup -- curl -fsS --unix-socket /run/rusttier-one/management.sock \
    http://localhost/status; then
    printf '%s\n' 'A user outside the rusttier group connected to management.' >&2
    exit 1
fi
sudo -n rusttier-cli --json service status | jq -e '.status == "running"'
sudo -n rusttier-cli service restart
test "$(await_node)" = "$address"
sudo -n rusttier-cli service stop
sudo -n rusttier-cli --json service status | jq -e '.status == "stopped"'
sudo -n dpkg --remove rusttier-one
test ! -e /usr/bin/rusttier-one
sudo -n test -s /var/lib/rusttier-one/identity.secret
trap - EXIT
