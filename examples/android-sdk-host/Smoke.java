// Minimal consumer for the two libraries staged by build.sh.
package org.rusttier.sdk;

public final class Smoke {
    static {
        System.loadLibrary("rusttier_sdk_host");
    }

    private Smoke() {}

    // Call from a worker with an app-private directory. Zero means failure.
    public static native long nodeId(String path);
}
