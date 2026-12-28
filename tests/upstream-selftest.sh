#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <pinned ZeroTier One source archive>" >&2
    exit 2
fi

archive=$1
commit=fc5c3ec22090b5b2a0f274e863651fe9ca489bf4
expected_sha256=5f48e6a9492cc2a31f28f9f15e7fad5e1b4a82e95fe451464ff2b32d6bed9fa4
archive_sha256=$(sha256sum < "$archive")
if [ "${archive_sha256%% *}" != "$expected_sha256" ]; then
    echo "expected the source archive for ZeroTier One commit $commit" >&2
    exit 1
fi

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
cp -R "$repo_root/crates/rusttier-sys/vendor/zerotier-one/." "$build_dir"

# The default self-test includes these support headers but does not use the
# daemon objects that the upstream make target normally links.
source_dir="ZeroTierOne-$commit"
tar -xzf "$archive" -C "$build_dir" --strip-components=1 \
    "$source_dir/selftest.cpp" "$source_dir/osdep/PortMapper.hpp" "$source_dir/osdep/Thread.hpp"
cp "$repo_root/tests/native-node.cpp" "$build_dir/"
# Build the internal C++ fixture with the core's C++ flags so types from
# native headers have identical layouts, including CPU-specific fields.
cat > "$build_dir/rusttier-native-test.mk" <<'MAKE'
rusttier-native-node: native-node.cpp libzerotiercore.a
	$(CXX) $(CXXFLAGS) -UNDEBUG -g1 $(LDFLAGS) -o $@ $< libzerotiercore.a $(LDLIBS)
MAKE
make -C "$build_dir" -f Makefile -f rusttier-native-test.mk \
    ZT_NONFREE=0 ZT_CONTROLLER=0 ZT_SSO_SUPPORTED=0 ONE_OBJS= core selftest rusttier-native-node

run_test() {
    echo "Running $(basename -- "$1")"
    if "$1"; then
        return
    else
        status=$?
    fi
    if command -v gdb >/dev/null 2>&1; then
        gdb -batch -ex run -ex 'thread apply all backtrace' --args "$1" || true
    fi
    return "$status"
}

run_test "$build_dir/zerotier-selftest"
run_test "$build_dir/rusttier-native-node"
