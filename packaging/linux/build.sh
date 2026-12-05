#!/bin/sh
# Build matching native service and desktop packages for the host architecture.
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
base=$payload/one
desktop=$payload/desktop
for program in rusttier-one rusttier-cli rusttier-idtool rusttier-desktop-ui; do
    if ! LC_ALL=C readelf -h "$bin/$program" | grep -q "Machine:.*$machine"; then
        printf '%s\n' "$program must be a Linux binary for $(uname -m)." >&2
        exit 1
    fi
    test -x "$bin/$program"
    destination=$base
    if [ "$program" = rusttier-desktop-ui ]; then
        destination=$desktop
    fi
    install -Dm755 "$bin/$program" "$destination/usr/bin/$program"
done
install -Dm644 "$here/rusttier-one.service" "$base/usr/lib/systemd/system/rusttier-one.service"
install -Dm644 "$here/rusttier-one.conf" "$base/usr/lib/sysusers.d/rusttier-one.conf"
install -Dm644 "$here/org.rusttier.desktop.desktop" "$desktop/usr/share/applications/org.rusttier.desktop.desktop"
for program in grant-desktop-access desktop-install-note; do
    install -Dm755 "$here/$program" "$desktop/usr/lib/rusttier/$program"
done
install -Dm644 "$here/org.rusttier.one.desktop-access.policy" \
    "$desktop/usr/share/polkit-1/actions/org.rusttier.one.desktop-access.policy"
install -Dm644 "$here/../../docs/assets/rusttierone.svg" \
    "$desktop/usr/share/icons/hicolor/scalable/apps/org.rusttier.desktop.svg"
for component in one desktop; do
    licenses=$payload/$component/usr/share/licenses/rusttier-$component
    install -Dm644 "$here/../../LICENSE" "$licenses/LICENSE"
done
install -m 644 "$here/../../vendor/zerotier-one/LICENSE-MPL.txt" "$base/usr/share/licenses/rusttier-one/"

case "$format" in
    deb)
        cd "$work/tree"
        cp -R "$here/debian" debian
        mv "$base/usr/lib/systemd/system/rusttier-one.service" debian/rusttier-one.service
        chmod 755 debian/rules debian/rusttier-one.postinst debian/rusttier-one.prerm debian/rusttier-desktop.postinst
        printf '%s\n' "rusttier-one ($version-3) unstable; urgency=medium" \
            '' '  * Package the RustTier service and desktop client separately.' '' \
            " -- RustTierOne contributors <BryanHeBY@users.noreply.github.com>  $(date -R)" \
            >debian/changelog
        cp "$base/usr/share/licenses/rusttier-one/LICENSE" debian/copyright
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
        cp "$here/PKGBUILD" "$here/rusttier-one.install" "$here/rusttier-desktop.install" .
        RUSTTIER_PKG_VERSION="$version" PKGDEST="$out" PKGEXT=.pkg.tar.zst makepkg --nodeps --nosign
        ;;
    *)
        printf '%s\n' "Unknown package format $format" >&2
        exit 2
        ;;
esac
