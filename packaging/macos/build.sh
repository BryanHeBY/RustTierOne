#!/bin/sh
# Make an ARM64 macOS development package from release build outputs.
set -eu

if [ "$#" -ne 3 ]; then
    printf '%s\n' 'Usage: sh packaging/macos/build.sh BINARY_DIR VERSION OUTPUT.pkg' >&2
    exit 2
fi
bin=$1
version=$2
output=$3
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
case $version in
    ''|*[!0-9.]*)
        printf '%s\n' 'The package version must be numeric.' >&2
        exit 2
        ;;
esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root=$work/payload
mkdir -p "$root/Library/PrivilegedHelperTools" \
    "$root/usr/local/bin" "$work/scripts" "$(dirname -- "$output")"

for tool in rusttier-one rusttier-cli rusttier-idtool rusttier-desktop-ui; do
    /usr/bin/lipo "$bin/$tool" -verify_arch arm64
done
install -m 755 "$bin/rusttier-one" "$root/Library/PrivilegedHelperTools/org.rusttier.one"
install -m 755 "$bin/rusttier-cli" "$root/usr/local/bin/"
install -m 755 "$bin/rusttier-idtool" "$root/usr/local/bin/"
install -m 755 "$here/uninstall.sh" "$root/Library/PrivilegedHelperTools/org.rusttier.one.uninstall"
install -m 644 "$here/org.rusttier.one.plist" "$root/Library/PrivilegedHelperTools/"
install -m 755 "$here/preinstall" "$here/postinstall" "$work/scripts/"
/usr/bin/plutil -lint "$root/Library/PrivilegedHelperTools/org.rusttier.one.plist"

app="$root/Applications/RustTierOne.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" \
    "$app/Contents/Library/LaunchAgents" "$work/RustTierOne.iconset"
install -m 644 "$here/org.rusttier.desktop.login.plist" "$app/Contents/Library/LaunchAgents/"
/usr/bin/plutil -lint "$app/Contents/Library/LaunchAgents/org.rusttier.desktop.login.plist"
install -m 755 "$bin/rusttier-desktop-ui" "$app/Contents/MacOS/RustTierOne"
install -m 644 "$here/Info.plist" "$app/Contents/Info.plist"
/usr/bin/plutil -insert CFBundleVersion -string "$version" "$app/Contents/Info.plist"
/usr/bin/plutil -insert CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
for size in 16 32 128 256 512; do
    double=$((size * 2))
    source="$here/../../crates/rusttier-desktop-ui/assets/rusttier-1024.png"
    /usr/bin/sips -z "$size" "$size" "$source" --out "$work/RustTierOne.iconset/icon_${size}x${size}.png" >/dev/null
    /usr/bin/sips -z "$double" "$double" "$source" --out "$work/RustTierOne.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
/usr/bin/iconutil --convert icns --output "$app/Contents/Resources/RustTierOne.icns" "$work/RustTierOne.iconset"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/pkgbuild --root "$root" --analyze "$work/components.plist"
/usr/bin/plutil -replace 0.BundleIsRelocatable -bool NO "$work/components.plist"
/usr/bin/pkgbuild --root "$root" --scripts "$work/scripts" --install-location / \
    --component-plist "$work/components.plist" \
    --identifier org.rusttier.one --version "$version" --ownership recommended "$work/client.pkg"
mkdir -p "$work/manual"
install -m 755 "$here/manual-service-postinstall" "$work/manual/postinstall"
/usr/bin/pkgbuild --nopayload --scripts "$work/manual" --identifier org.rusttier.one.manual \
    --version "$version" "$work/manual.pkg"
sed "s/@VERSION@/$version/g" "$here/Distribution.xml" >"$work/Distribution.xml"
/usr/bin/productbuild --distribution "$work/Distribution.xml" --package-path "$work" \
    --resources "$here/resources" "$output"
