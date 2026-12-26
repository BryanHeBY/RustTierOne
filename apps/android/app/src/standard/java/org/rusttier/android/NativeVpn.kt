// Keep the JNI contract small and hand packet processing off to the Rust SDK.
package org.rusttier.android

import androidx.annotation.Keep

@Keep
internal object NativeVpn {
    init {
        System.loadLibrary("RustTierOneJNI")
    }

    external fun create(respondToPeerSpeedTests: Boolean): Long
    external fun run(session: Long, host: TunnelHost, directory: String): String?
    external fun refresh(session: Long)
    external fun observePeers(session: Long, enabled: Boolean)
    external fun requestPeerIps(session: Long, peer: Long, network: Long): Boolean
    external fun inspectMoon(definition: ByteArray): String?
    external fun updateProfiles(session: Long, profiles: String)
    external fun updatePeerNames(session: Long, settings: String)
    external fun updateMoons(session: Long, edits: String)
    external fun updateMoonPreferences(session: Long, choices: String)
    external fun probeMoon(session: Long, world: String)
    external fun testPeerSpeed(session: Long, request: String)
    external fun setPeerSpeedResponder(session: Long, enabled: Boolean)
    external fun checkPeerSpeedSupport(session: Long, request: String)
    external fun stop(session: Long)
}
