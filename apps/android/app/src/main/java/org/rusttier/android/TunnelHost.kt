// Apply Rust's installed-address plan using Android's platform-owned VpnService.
package org.rusttier.android

import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.annotation.Keep
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONArray
import org.json.JSONObject

@Keep
internal class TunnelHost(
    private val service: RustTierVpnService,
    private val profile: Profile,
    private val onStatus: (ConnectionState) -> Unit,
) {
    private val permitted = AtomicBoolean(true)

    fun revoke() {
        permitted.set(false)
    }

    fun protectSocket(fd: Int): String? {
        if (!permitted.get()) return null
        return runCatching {
            if (!service.protect(fd)) return null
            val candidates = service.underlays
            val bound = candidates.firstOrNull { network ->
                ParcelFileDescriptor.fromFd(fd).use { copy ->
                    runCatching { network.bindSocket(copy.fileDescriptor) }.isSuccess
                }
            }
            if (candidates.isNotEmpty() && bound == null) return null
            JSONArray(service.socketBound(bound)).toString()
        }.getOrNull()
    }

    fun establishTunnel(encoded: String): Int {
        if (!permitted.get() || VpnService.prepare(service) != null) return -1
        val plan = JSONObject(encoded)
        val addresses = plan.getJSONArray("addresses").strings()
        val routes = plan.getJSONArray("routes").strings()
        val builder = service.Builder()
            .setSession(profile.title.ifBlank { profile.id })
            .setMtu(plan.getInt("mtu"))
            .setBlocking(false)
        service.underlying?.let { builder.setUnderlyingNetworks(arrayOf(it)) }
        for (address in addresses) {
            builder.addAddress(address.substringBefore('/'), address.substringAfter('/').toInt())
        }
        for (route in routes) {
            builder.addRoute(route.substringBefore('/'), route.substringAfter('/').toInt())
        }
        // Allow the physical network to carry a family for which the overlay
        // has no address. Otherwise Android blocks that family by default.
        builder.allowFamily(OsConstants.AF_INET)
        builder.allowFamily(OsConstants.AF_INET6)
        plan.optJSONObject("dns")?.let { dns ->
            dns.getJSONArray("servers").strings().forEach { builder.addDnsServer(it) }
            builder.addSearchDomain(dns.getString("domain"))
        }
        val tunnel = builder.establish() ?: return -1
        return tunnel.use { if (permitted.get()) it.detachFd() else -1 }
    }

    fun publishStatus(encoded: String) {
        if (!permitted.get()) return
        val status = JSONObject(encoded)
        onStatus(
            ConnectionState(
                profileId = profile.id,
                status = status.getString("state"),
                nodeId = status.getString("nodeId"),
                interfaceReady = status.optBoolean("hasInterface"),
                online = status.optBoolean("online"),
                networkName = status.text("name"),
                authUrl = status.text("authenticationUrl"),
                hostedOidcRequired = status.optBoolean("hostedOidcRequired"),
                error = status.text("error"),
                addresses = status.getJSONArray("addresses").strings(),
                peersObserved = status.optBoolean("peersObserved"),
                peers = status.getJSONArray("peers").let { peers ->
                    List(peers.length()) { index ->
                        val peer = peers.getJSONObject(index)
                        Peer(
                            peer.getString("id"),
                            peer.text("name"),
                            peer.getString("role"),
                            peer.getBoolean("direct"),
                            if (peer.isNull("latency")) null else peer.getInt("latency"),
                        )
                    }
                },
            ),
        )
    }
}

private fun JSONArray.strings(): List<String> = List(length(), ::getString)
private fun JSONObject.text(key: String): String? =
    if (isNull(key)) null else optString(key).takeIf(String::isNotBlank)
