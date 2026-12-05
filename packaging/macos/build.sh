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
mkdir -p "$root/Library/PrivilegedHelperTools" "$root/Library/LaunchDaemons" \
    "$root/usr/local/bin" "$work/scripts" "$(dirname -- "$output")"

for tool in rusttier-one rusttier-cli rusttier-idtool; do
    /usr/bin/lipo -verify_arch arm64 "$bin/$tool"
done
install -m 755 "$bin/rusttier-one" "$root/Library/PrivilegedHelperTools/org.rusttier.one"
install -m 755 "$bin/rusttier-cli" "$root/usr/local/bin/"
install -m 755 "$bin/rusttier-idtool" "$root/usr/local/bin/"
install -m 755 "$here/uninstall.sh" "$root/Library/PrivilegedHelperTools/org.rusttier.one.uninstall"
install -m 644 "$here/org.rusttier.one.plist" "$root/Library/LaunchDaemons/"
install -m 755 "$here/postinstall" "$work/scripts/"
/usr/bin/plutil -lint "$root/Library/LaunchDaemons/org.rusttier.one.plist"

/usr/bin/pkgbuild --root "$root" --scripts "$work/scripts" --install-location / \
    --identifier org.rusttier.one --version "$version" --ownership recommended "$output"
