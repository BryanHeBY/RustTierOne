package org.rusttier.example

import android.content.Context
import android.content.Intent
import android.net.VpnService
import org.rusttier.android.HostedOpen
import org.rusttier.android.HostedRuntimeCallbacks
import org.rusttier.android.RustTierHostedSession

// The caller can show the system consent screen and try again on resume.
// Opening a session exercises JNI without starting run(), creating a TUN or joining a network.
internal fun Context.checkHostedSdk(): Intent? {
    VpnService.prepare(this)?.let { return it }
    val callbacks = ProbeCallbacks()
    val opened = RustTierHostedSession.open(this, callbacks, currentInstallation = { null })
    check(opened is HostedOpen.Ready) { "Cannot open the Hosted SDK on this device" }
    opened.session.use { session ->
        val unsupported = session.replaceProfiles("""{"generation":1,"profiles":[]}""")
        check(unsupported != null && unsupported.isEmpty())
        check(callbacks.changed) { "The native callback did not reach the host" }
    }
    return null
}

// No transport is installed. Reject all sockets and writes.
private class ProbeCallbacks : HostedRuntimeCallbacks {
    var changed = false
    override fun hostedChanged() { changed = true }
    override fun protectSocket(fd: Int, binding: Long): String? = null
    override fun protectMoonSocket(fd: Int, binding: Long) = false
    override fun resolveMoonHost(name: String, binding: Long): String? = null
    override fun writeHostedPacket(packet: ByteArray) = -1
    override fun publishStatus(encoded: String) {}
    override fun publishMoons(encoded: String) {}
    override fun publishMoonProbe(encoded: String) {}
    override fun publishPeerSpeed(encoded: String) {}
}
