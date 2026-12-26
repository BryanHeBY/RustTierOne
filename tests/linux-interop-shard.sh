#!/usr/bin/env bash
# Use only prebuilt clients and test assets on a disposable Linux runner.
set -euo pipefail
if (( $# < 1 || $# > 2 )); then
    echo "Usage: bash tests/linux-interop-shard.sh INDEX/TOTAL [JOBS]" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
assets=${RUNNER_TEMP:?set RUNNER_TEMP to the fixture directory}
archive="$assets/zerotier-one.tar.gz"
stock="$assets/stock-zerotier/usr/sbin/zerotier-one"
controller="$assets/private-controller"

python3 -B -m unittest discover -s tests -p test_client_suite.py
for tool in ip tc ping nft ss sysctl taskset setpriv unshare nsenter mount umount mountpoint \
            openssl busctl dbus-daemon getsubids newuidmap newgidmap; do
    command -v "$tool" >/dev/null || { echo "Missing interop tool: $tool" >&2; exit 1; }
done
test -x "${SYSTEMD_RESOLVED_BIN:-/usr/lib/systemd/systemd-resolved}" || { echo 'Install systemd-resolved' >&2; exit 1; }
test -c /dev/net/tun || { echo 'Missing /dev/net/tun' >&2; exit 1; }

# Mirror the range mappings used by linux-interop.py for daemon-user and signed DNS.
# Validate both UID and GID delegation before queuing other, longer scenarios.
if (( EUID == 0 )); then
    echo 'Run this CI suite as the unprivileged runner with subordinate IDs' >&2
    exit 1
fi
runner=$(id -un)
users=$(getsubids "$runner" | awk 'NR == 1 {print "1:" $3 ":" $4}')
groups=$(getsubids -g "$runner" | awk 'NR == 1 {print "1:" $3 ":" $4}')
if [[ ! $users || ! $groups ]] || (( ${users##*:} < $(id -u nobody) || ${groups##*:} < $(id -g nobody) )); then
    echo "Need subordinate UID and GID ranges for $runner covering the nobody account" >&2
    exit 1
fi
unshare --net --map-root-user "--map-users=$users" "--map-groups=$groups" sh -eu -c '
    ip link set lo up
    ip link add rto-ci-1 type veth peer name rto-ci-2
    tc qdisc add dev rto-ci-1 root netem delay 1ms
    setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups true
'

# The pinned proxy build uses ../node and ../ext from the same upstream tree.
printf '%s  %s\n' 5f48e6a9492cc2a31f28f9f15e7fad5e1b4a82e95fe451464ff2b32d6bed9fa4 "$archive" | sha256sum --check
work=$(mktemp -d "$assets/interop-proxy.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
tar -xzf "$archive" -C "$work" --strip-components=1
make -C "$work/tcp-proxy"

# Keep the delegated CLI's private fixture accessible through /tmp even when
# the runner home and RUNNER_TEMP are not traversable by the mapped account.
TMPDIR=/tmp python3 -B tests/client-suite.py --interop-shard "$1" --jobs "${2:-2}" \
    --upstream "$stock" --source-archive "$archive" --tcp-proxy "$work/tcp-proxy/tcp-proxy" \
    --daemon-user nobody --controller "$controller"
