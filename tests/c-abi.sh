#!/bin/sh
# Compile and run the C consumer against a staged Linux or macOS SDK.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
sdk=$(CDPATH='' cd -- "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case "$(uname -s)" in
    Darwin) export DYLD_LIBRARY_PATH="$sdk/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}" ;;
    *) export LD_LIBRARY_PATH="$sdk/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ;;
esac
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -fsyntax-only -x c++ "$sdk/include/RustTierOne.h"
"${CC:-cc}" -std=c17 -Wall -Wextra -Werror -pthread -I"$sdk/include" "$root/tests/c-abi.c" \
    -L"$sdk/lib" -lrusttierone -o "$work/c-abi"
"$work/c-abi"
if [ "$(uname -s)" = Linux ]; then
    "${CC:-cc}" -std=c17 -Wall -Wextra -Werror -pthread -I"$sdk/include" "$root/tests/c-runtime.c" \
        -L"$sdk/lib" -lrusttierone -o "$work/c-runtime"
    TMPDIR="$work" "$work/c-runtime"
fi
