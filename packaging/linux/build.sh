#!/bin/sh
# Build matching native service and desktop packages for the host architecture.
set -eu

if [ "$#" -ne 4 ]; then
    printf '%s\n' 'Usage: sh packaging/linux/build.sh deb|deb-service|deb-desktop|rpm|pacman BINARY_DIR VERSION OUTPUT_DIR' >&2
    exit 2
fi
format=$1
bin=$2
version=$3
case "$format" in
    deb-service) components=one ;;
    deb-desktop) components=desktop ;;
    deb|rpm|pacman) components='one desktop' ;;
    *) printf '%s\n' "Unknown package format $format" >&2; exit 2 ;;
esac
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
for component in $components; do
    destination=$payload/$component
    case "$component" in
        one) programs='rusttier-one rusttier-cli rusttier-idtool' ;;
        desktop) programs=rusttier-desktop-ui ;;
    esac
    for program in $programs; do
        if ! LC_ALL=C readelf -h "$bin/$program" | grep -q "Machine:.*$machine"; then
            printf '%s\n' "$program must be a Linux binary for $(uname -m)." >&2
            exit 1
        fi
        test -x "$bin/$program"
        install -Dm755 "$bin/$program" "$destination/usr/bin/$program"
    done
    install -Dm644 "$here/../../LICENSE" "$destination/usr/share/licenses/rusttier-$component/LICENSE"
    case "$component" in
        one)
            install -Dm644 "$here/rusttier-one.service" "$destination/usr/lib/systemd/system/rusttier-one.service"
            install -Dm644 "$here/rusttier-one.conf" "$destination/usr/lib/sysusers.d/rusttier-one.conf"
            install -m644 "$here/../../crates/rusttier-sys/vendor/zerotier-one/LICENSE-MPL.txt" "$destination/usr/share/licenses/rusttier-one/"
            ;;
        desktop)
            install -Dm644 "$here/org.rusttier.desktop.desktop" "$destination/usr/share/applications/org.rusttier.desktop.desktop"
            for program in grant-desktop-access desktop-install-note; do
                install -Dm755 "$here/$program" "$destination/usr/lib/rusttier/$program"
            done
            install -Dm644 "$here/org.rusttier.one.desktop-access.policy" \
                "$destination/usr/share/polkit-1/actions/org.rusttier.one.desktop-access.policy"
            install -Dm644 "$here/../../docs/assets/rusttierone.svg" \
                "$destination/usr/share/icons/hicolor/scalable/apps/org.rusttier.desktop.svg"
            ;;
    esac
done

case "$format" in
    deb|deb-service|deb-desktop)
        cd "$work/tree"
        cp -R "$here/debian" debian
        if [ "$format" != deb ]; then
            # Keep the source stanza and the one binary stanza built in this environment.
            awk -v package="rusttier-$components" '
                /^Package: / { include = ($2 == package); in_binary = 1 }
                !in_binary || include
            ' "$here/debian/control" > debian/control
        fi
        if [ "$format" != deb-desktop ]; then
            mv "$payload/one/usr/lib/systemd/system/rusttier-one.service" debian/rusttier-one.service
        fi
        chmod 755 debian/rules debian/rusttier-one.postinst debian/rusttier-one.prerm debian/rusttier-desktop.postinst
        printf '%s\n' "rusttier-one ($version-4) unstable; urgency=medium" \
            '' '  * Package the RustTier service and desktop client separately.' '' \
            " -- RustTierOne contributors <BryanHeBY@users.noreply.github.com>  $(date -R)" \
            >debian/changelog
        cp "$here/../../LICENSE" debian/copyright
        DEB_BUILD_OPTIONS="${DEB_BUILD_OPTIONS:-} noautodbgsym" dpkg-buildpackage --build=binary --no-sign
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
esac
