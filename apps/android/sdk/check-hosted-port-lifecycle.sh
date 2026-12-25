#!/usr/bin/env bash
set -Eeuo pipefail
sdk=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
android_root=$(cd -- "$sdk/.." && pwd -P)
exec "$android_root/gradlew" -p "$android_root" :sdk:testDebugUnitTest "$@"
