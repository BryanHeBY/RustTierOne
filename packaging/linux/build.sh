#!/bin/sh
# Build a native Linux package from binaries for the current host architecture.
set -eu

if [ "$#" -ne 4 ]; then
    printf '%s\n' 'Usage: sh packaging/linux/build.sh deb|rpm|pacman BINARY_DIR VERSION OUTPUT_DIR' >&2
    exit 2
fi
format=$1
bin=$2
version=$3
case "$version" in
    ''|*[!0-9.]*)
        printf '%s\n' 'The package version must be numeric.' >&2
        exit 2
        ;;
esac
case "$(uname -m)" in
    x86_64) machine='Advanced Micro Devices X86-64' ;;
    aarch64) machine='AArch64' ;;
    *) printf '%s\n' 'The Linux package targets are x86_64 and aarch64.' >&2; exit 2 ;;
esac
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$4"
out=$(CDPATH='' cd -- "$4" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
payload=$work/tree/payload
mkdir -p "$payload/usr/bin" "$payload/usr/lib/systemd/system" "$payload/usr/share/licenses/rusttier-one"
mkdir -p "$payload/usr/lib/sysusers.d"
for program in rusttier-one rusttier-cli rusttier-idtool rusttier-desktop-ui; do
    if ! LC_ALL=C readelf -h "$bin/$program" | grep -q "Machine:.*$machine"; then
        printf '%s\n' "$program must be a Linux binary for $(uname -m)." >&2
        exit 1
    fi
    test -x "$bin/$program"
    install -m 755 "$bin/$program" "$payload/usr/bin/"
done
install -m 644 "$here/rusttier-one.service" "$payload/usr/lib/systemd/system/"
install -m 644 "$here/rusttier-one.conf" "$payload/usr/lib/sysusers.d/"
install -Dm644 "$here/org.rusttier.desktop.desktop" "$payload/usr/share/applications/org.rusttier.desktop.desktop"
install -Dm644 "$here/../../docs/assets/rusttierone.svg" \
    "$payload/usr/share/icons/hicolor/scalable/apps/org.rusttier.desktop.svg"
install -m 644 "$here/../../LICENSE" "$here/../../vendor/zerotier-one/LICENSE-MPL.txt" \
    "$payload/usr/share/licenses/rusttier-one/"

case "$format" in
    deb)
        cd "$work/tree"
        cp -R "$here/debian" debian
        chmod 755 debian/rules debian/postinst
        printf '%s\n' "rusttier-one ($version-1) unstable; urgency=medium" \
            '' '  * Package RustTier One binaries and systemd service.' '' \
            " -- RustTierOne contributors <BryanHeBY@users.noreply.github.com>  $(date -R)" \
            >debian/changelog
        cp "$payload/usr/share/licenses/rusttier-one/LICENSE" debian/copyright
        dpkg-buildpackage --build=binary --no-sign
        cp "$work"/*.deb "$out/"
        ;;
    rpm)
        rpmbuild -bb \
            --define "_topdir $work/rpm" --define "_rpmdir $out" \
            --define "rusttier_version $version" --define "rusttier_payload $payload" \
            "$here/rusttier-one.spec"
        ;;
    pacman)
        cd "$work/tree"
        cp "$here/PKGBUILD" "$here/rusttier-one.install" .
        RUSTTIER_PKG_VERSION="$version" PKGDEST="$out" PKGEXT=.pkg.tar.zst makepkg --nodeps --nosign
        ;;
    *)
        printf '%s\n' "Unknown package format $format" >&2
        exit 2
        ;;
esac
