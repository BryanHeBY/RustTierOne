#!/usr/bin/env bash
# Install the same service and desktop debs in several Linux environments.
set -euo pipefail

retry() {
    for _ in {1..60}; do
        if "$@"; then
            return 0
        fi
        sleep .2
    done
    return 1
}

node_id() {
    rusttier-cli --json status 2>/dev/null | jq -er '.address | select(test("^[0-9a-f]{10}$"))'
}

tap_ready() {
    local device
    device=$(rusttier-cli network "$1" 2>/dev/null |
        jq -er 'select(.status == "OK" and .enabled == true) | .portDeviceName | select(. != "-")') || return
    ip link show dev "$device" >/dev/null 2>&1
}

test_installed_service() {
    trap 'result=$?; printf "%s\n" "$result" > /var/tmp/rusttier-test-result; if ((result)); then journalctl -u rusttier-one --no-pager -n 40 || true; fi' EXIT
    export DEBIAN_FRONTEND=noninteractive
    cd /opt/rusttier-test
    sha256sum --check SHA256SUMS
    ip link set lo up
    rm -f /usr/sbin/policy-rc.d
    dpkg -i rusttier-one.deb rusttier-desktop.deb
    dpkg-query -W rusttier-one rusttier-desktop libc6 libstdc++6 systemd
    systemctl is-enabled --quiet rusttier-one.service
    systemctl is-active --quiet rusttier-one.service
    rusttier-idtool --version
    identity=$(retry node_id)
    socket=/run/rusttier-one/management.sock
    runuser -u nobody -g rusttier -- curl -fsS --unix-socket "$socket" http://localhost/status |
        jq -e --arg expected "$identity" '.address == $expected' >/dev/null
    if runuser -u nobody -g nogroup -- curl -fsS --unix-socket "$socket" http://localhost/status >/dev/null 2>&1; then
        printf '%s\n' 'A nonmember could access the management socket' >&2
        return 1
    fi
    runuser -u nobody -g rusttier -- xvfb-run -a dbus-run-session -- bash /opt/rusttier-test/desktop-smoke.sh /usr/bin --installed
    network=ff5f645f65000000
    rusttier-cli join "$network"
    retry tap_ready "$network"
    rusttier-cli disable "$network"
    rusttier-cli service restart
    test "$(retry node_id)" = "$identity"
    rusttier-cli network "$network" | jq -e '.enabled == false' >/dev/null
    rusttier-cli enable "$network"
    retry tap_ready "$network"
    rusttier-cli --json service disable | jq -e '.status == "running" and .startup == "manual"' >/dev/null
    rusttier-cli --json service enable | jq -e '.status == "running" and .startup == "automatic"' >/dev/null
    rusttier-cli service stop
    ! systemctl is-active --quiet rusttier-one.service || return 1
    rusttier-cli service start
    test "$(retry node_id)" = "$identity"
    dpkg --remove rusttier-desktop rusttier-one
    ! systemctl is-active --quiet rusttier-one.service || return 1
    test -s /var/lib/rusttier-one/identity.secret
}

if [[ ${1:-} == --booted ]]; then
    test_installed_service
    exit
fi
if (( $# < 2 )); then
    printf '%s\n' 'Usage: bash tests/linux-deb-compat.sh SERVICE.deb DESKTOP.deb [IMAGE ...]' >&2
    exit 2
fi
deb=$(realpath -e -- "$1")
desktop=$(realpath -e -- "$2")
shift 2
if (( $# == 0 )); then
    set -- debian:bullseye-slim debian:bookworm-slim debian:trixie-slim \
        ubuntu:20.04 ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 ubuntu:26.10
fi
if [[ ! -c /dev/net/tun ]]; then
    sudo -n modprobe tun
fi
test -c /dev/net/tun

work=$(mktemp -d)
container=
cleanup() {
    if [[ -n $container ]]; then docker rm "$container" >/dev/null; fi
    sudo -n rm -rf --one-file-system -- "$work"
}
trap cleanup EXIT
mkdir "$work/input"
cp "$deb" "$work/input/rusttier-one.deb"
cp "$desktop" "$work/input/rusttier-desktop.deb"
cp "$(realpath -e -- "$0")" "$work/input/test.sh"
cp "$(dirname -- "$(realpath -e -- "$0")")/desktop-smoke.sh" "$work/input/"
(cd "$work/input" && sha256sum rusttier-one.deb rusttier-desktop.deb > SHA256SUMS)
cat > "$work/test.service" <<'UNIT'
[Unit]
Description=RustTier Debian compatibility test
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/bin/bash /opt/rusttier-test/test.sh --booted
ExecStopPost=-/bin/systemctl --no-block poweroff
TimeoutStartSec=100s
StandardOutput=append:/var/tmp/rusttier-test.log
StandardError=inherit
UNIT

for image do
    printf 'Testing %s\n' "$image"
    root="$work/root"
    sudo -n install -d -m 0755 -o root -g root "$root"
    container=$(docker create --pull=always "$image")
    docker export "$container" | sudo -n tar --numeric-owner -xf - -C "$root"
    docker rm "$container" >/dev/null
    container=
    nspawn=(sudo -n systemd-nspawn --quiet --settings=no --register=no --link-journal=no
        --console=pipe --directory="$root" --machine="rusttier-deb-test-$$")
    "${nspawn[@]}" --resolv-conf=copy-host /bin/sh -ec '
        export DEBIAN_FRONTEND=noninteractive
        printf "#!/bin/sh\nexit 101\n" > /usr/sbin/policy-rc.d
        chmod 755 /usr/sbin/policy-rc.d
        . /etc/os-release
        if [ "$VERSION_CODENAME" = bullseye ]; then
            # Bullseye security packages have moved off the active mirror.
            sed -i "/bullseye-security/d" /etc/apt/sources.list
            apt-get update -qq
            version=$(apt-cache policy systemd | awk "/Candidate:/{print \$2}")
            apt-get install -y --no-install-recommends --allow-downgrades "systemd=$version" "libsystemd0=$version" \
                systemd-sysv iproute2 libstdc++6 curl jq
        else
            apt-get update -qq
            apt-get install -y --no-install-recommends systemd systemd-sysv iproute2 libstdc++6 curl jq
        fi
        if apt-cache show pkexec 2>/dev/null | grep -qx "Package: pkexec"; then
            policykit=pkexec
        else
            policykit=policykit-1
        fi
        apt-get install -y --no-install-recommends "$policykit" dbus fontconfig fonts-dejavu-core \
            libxcb1 libxkbcommon0 libxkbcommon-x11-0 mesa-vulkan-drivers weston xauth xvfb
    '
    sudo -n install -Dm644 "$work/test.service" "$root/etc/systemd/system/rusttier-test.service"
    sudo -n mkdir -p "$root/etc/systemd/system/multi-user.target.wants"
    sudo -n ln -s ../rusttier-test.service "$root/etc/systemd/system/multi-user.target.wants/rusttier-test.service"
    boot_result=0
    timeout --signal=INT --kill-after=10s 120 "${nspawn[@]}" --boot --private-network --capability=CAP_NET_ADMIN \
        --property='DeviceAllow=/dev/net/tun rw' --bind=/dev/net/tun \
        --bind-ro="$work/input:/opt/rusttier-test" || boot_result=$?
    sudo -n cat "$root/var/tmp/rusttier-test.log"
    test "$boot_result" = 0
    test "$(sudo -n cat "$root/var/tmp/rusttier-test-result")" = 0
    sudo -n rm -rf --one-file-system -- "$root"
done
