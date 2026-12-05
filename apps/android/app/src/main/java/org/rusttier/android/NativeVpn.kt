// Keep the JNI contract small and hand packet processing off to the Rust SDK.
package org.rusttier.android

import androidx.annotation.Keep

@Keep
internal object NativeVpn {
    init {
        System.loadLibrary("rusttier_android")
    }

    external fun create(): Long
    external fun run(session: Long, host: TunnelHost, directory: String, network: String, flags: Int): String?
    external fun refresh(session: Long)
    external fun observePeers(session: Long, enabled: Boolean)
    external fun stop(session: Long)
}
