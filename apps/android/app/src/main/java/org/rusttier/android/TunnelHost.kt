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
    private val onStatus: (ConnectionState) -> Unit,
    private val onMoons: (String) -> Unit,
    private val onMoonProbe: (String) -> Unit,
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
            .setSession(service.getString(R.string.app_name))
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
        val nodeId = status.getString("nodeId")
        val online = status.optBoolean("online")
        val profiles = status.getJSONArray("profiles").let { entries ->
            (0 until entries.length()).associate { index ->
                val network = entries.getJSONObject(index)
                val id = network.getString("id")
                val error = network.text("error")
                id to ConnectionState(
                    profileId = id,
                    status = network.getString("state"),
                    nodeId = nodeId,
                    interfaceReady = network.optBoolean("hasInterface"),
                    online = online,
                    networkName = network.text("name"),
                    authUrl = network.text("authenticationUrl"),
                    hostedOidcRequired = network.optBoolean("hostedOidcRequired"),
                    error = if (error == "ROUTE_CONFLICT") service.getString(R.string.vpn_route_conflict) else error,
                    addresses = network.getJSONArray("addresses").strings(),
                )
            }
        }
        val primary = profiles.values.firstOrNull { it.interfaceReady } ?: profiles.values.firstOrNull()
        onStatus(
            (primary ?: ConnectionState()).copy(
                nodeId = nodeId,
                interfaceReady = status.optBoolean("hasInterface"),
                online = online,
                addresses = profiles.values.flatMap { it.addresses },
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
                            peer.optJSONArray("networkIps")?.let { addresses ->
                                List(addresses.length()) { row ->
                                    val entry = addresses.getJSONObject(row)
                                    PeerIp(entry.getString("networkId"), entry.getString("address"))
                                }
                            }.orEmpty(),
                        )
                    }
                },
                selectedProfiles = profiles.keys,
                profiles = profiles,
            ),
        )
    }

    fun publishMoons(encoded: String) {
        if (permitted.get()) onMoons(encoded)
    }

    fun publishMoonProbe(encoded: String) {
        if (permitted.get()) onMoonProbe(encoded)
    }
}

private fun JSONArray.strings(): List<String> = List(length(), ::getString)
private fun JSONObject.text(key: String): String? =
    if (isNull(key)) null else optString(key).takeIf(String::isNotBlank)
