#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
sdk=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
kit=${RUSTTIER_ANDROID_TOOLCHAIN:-/data/dev4/dev4-retained/Toolchains/android-toolchain}
compiler="$kit/gradle-9.4.1/lib"
cache="${GRADLE_USER_HOME:-$HOME/.gradle}/caches/modules-2/files-2.1"
annotations=$(find "$cache/androidx.annotation/annotation-jvm/1.9.1" -name 'annotation-jvm-1.9.1.jar' -print -quit)
classpath="$kit/sdk/platforms/android-36/android.jar:$annotations:$compiler/kotlin-stdlib-2.3.0.jar:$compiler/kotlinx-coroutines-core-jvm-1.10.2.jar"
# This check runs without Gradle, so a fresh checkout has no build directory.
mkdir -p -- "$sdk/build"
work=$(mktemp -d "$sdk/build/hosted-port-check.XXXXXXXX")
trap 'rm -r -- "$work"' EXIT
# The fixture may be installed elsewhere. Keep its integrity check mandatory.
guard=${RUSTTIER_NO_NETWORK_SOURCE:-/data/dev4/rusttier/deliveries/rto-hosted-moon-diagnostics-1dd491e1-20261213/no-network.c}
printf '%s  %s\n' affc483dfb7e7cab8d5c3c880bb10c2aa223d354c770316c4934035023638741 "$guard" |
    sha256sum --strict -c -
TMPDIR="$work" cc -O2 "$guard" -o "$work/no-socket"
mapfile -t sources < <(find "$sdk/src/main/java" "$sdk/src/test/java" -type f -name '*.kt' | LC_ALL=C sort)
in_private_network() {
    unshare -Urn bash -c '
        set -Eeuo pipefail
        [[ $(ip -o link show | wc -l) == 1 && -z $(ip -4 route show default) && -z $(ip -6 route show default) ]]
        exec "$@"
    ' bash "$@"
}
in_private_network java -XX:+DisableAttachMechanism -Xmx640m -Djava.io.tmpdir="$work" -cp "$compiler/*" \
    org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect -jvm-target 17 -classpath "$classpath" \
    -d "$work/classes" "${sources[@]}"
"$work/no-socket" java -XX:+DisableAttachMechanism -Djava.io.tmpdir="$work" \
    -cp "$work/classes:$classpath" org.rusttier.android.HostedPortLifecycleCheckKt
"$work/no-socket" java -XX:+DisableAttachMechanism -Djava.io.tmpdir="$work" \
    -cp "$work/classes:$classpath" org.rusttier.android.HostedIcmpEchoRepliesCheckKt
mkdir "$work/drafts"
"$work/no-socket" java -XX:+DisableAttachMechanism -Djava.io.tmpdir="$work" \
    -cp "$work/classes:$classpath" org.rusttier.android.PortSourceSubnetsCheckKt "$work/drafts"
"$work/no-socket" java -XX:+DisableAttachMechanism -Djava.io.tmpdir="$work" \
    -cp "$work/classes:$classpath" org.rusttier.android.HostedRelayRegressionCheckKt
mkdir "$work/preference" "$work/persistent-runtime"
# The JVM file channel initializes a local socket pair before acquiring file locks.
in_private_network java -XX:+DisableAttachMechanism -Djava.io.tmpdir="$work" \
    -cp "$work/classes:$classpath" org.rusttier.android.HostedPortPreferenceCheckKt "$work/preference"
in_private_network java -XX:+DisableAttachMechanism -Djava.io.tmpdir="$work" \
    -cp "$work/classes:$classpath" org.rusttier.android.HostedPortPersistentRuntimeCheckKt "$work/persistent-runtime"
