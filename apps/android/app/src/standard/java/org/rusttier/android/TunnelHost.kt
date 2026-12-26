// Apply Rust's installed-address plan using Android's platform-owned VpnService.
package org.rusttier.android

import android.net.VpnService
import android.net.Network
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.annotation.Keep
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONArray
import org.json.JSONObject
import org.rusttier.android.perapp.AtomicPerAppStore
import org.rusttier.android.perapp.PackageUidAudit
import org.rusttier.android.perapp.VpnBuilderPolicyHelper
import org.rusttier.android.ui.ConnectionState
import org.rusttier.android.ui.Peer
import org.rusttier.android.ui.PeerIp
import org.rusttier.android.ui.PeerObservation
import org.rusttier.android.ui.PeerObservationStatus

@Keep
internal class TunnelHost(
    private val service: RustTierVpnService,
    private val onStatus: (ConnectionState) -> Unit,
    private val onMoons: (String) -> Unit,
    private val onMoonProbe: (String) -> Unit,
    private val onPeerSpeed: (String) -> Unit,
) {
    private val permitted = AtomicBoolean(true)
    private val wire = WireGeneration<Network?>()

    @Volatile private var activeApps: PackageUidAudit? = null
    @Volatile private var pendingApps: PackageUidAudit? = null

    fun packageChanged(name: String?, uid: Int): Boolean =
        activeApps?.affectedBy(name, uid) == true || pendingApps?.affectedBy(name, uid) == true

    fun revoke() {
        permitted.set(false)
        wire.revoke()
    }

    // Legacy JNI callers do not have a separate commit callback.
    fun protectSocket(fd: Int, id: Long): String? =
        prepareSocket(fd, id)?.takeIf { finishSocket(id, true) }

    fun prepareSocket(fd: Int, id: Long): String? {
        if (!permitted.get()) return null
        return runCatching {
            if (!service.protect(fd)) return null
            val candidates = service.underlays
            val bound = candidates.firstOrNull { network -> runCatching { bind(fd, network) }.isSuccess }
            if (candidates.isNotEmpty() && bound == null) return null
            val addresses = JSONArray(service.socketAddresses(bound)).toString()
            addresses.takeIf { permitted.get() && wire.prepare(id, bound) }
        }.getOrNull()
    }

    fun finishSocket(id: Long, commit: Boolean): Boolean = wire.finish(id, commit) { network ->
        permitted.get() && service.socketBound(this, network)
    }

    private fun bind(fd: Int, network: Network) {
        ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }
    }

    fun protectMoonSocket(fd: Int, id: Long): Boolean {
        val current = wire.get()?.takeIf { it.id == id } ?: return false
        val network = current.network ?: return false
        return permitted.get() && service.protect(fd) &&
            runCatching { bind(fd, network) }.isSuccess && wire.get() === current
    }

    fun resolveMoonHost(host: String, id: Long): String? {
        val current = wire.get()?.takeIf { it.id == id } ?: return null
        val network = current.network ?: return null
        if (!permitted.get()) return null
        val addresses = runCatching { network.getAllByName(host) }.getOrNull() ?: return null
        if (!permitted.get() || wire.get() !== current) return null
        return JSONArray(addresses.mapNotNull { it.hostAddress?.substringBefore('%') }).toString()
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
        // Leave the current descriptor alone until a replacement plan has passed all checks.
        return try {
            val policy = AtomicPerAppStore.default(service).load()
            val checked = PackageUidAudit.inspect(policy, service.packageManager).requireVerified()
            pendingApps = checked
            val outcome = VpnBuilderPolicyHelper.applyToVpnBuilder(builder, policy)
            check(outcome.missingPackages.isEmpty())
            check(checked == PackageUidAudit.inspect(policy, service.packageManager))
            if (!permitted.get()) return -1
            val tunnel = builder.establish() ?: return -1
            activeApps = checked
            tunnel.use { if (permitted.get()) it.detachFd() else -1 }
        } catch (_: Exception) {
            -1
        } finally {
            pendingApps = null
        }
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
                selectionGeneration = status.optLong("selectionGeneration"),
                addresses = profiles.values.flatMap { it.addresses },
                peersObserved = status.optBoolean("peersObserved") && !status.optBoolean("peersFailed"),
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
                            peer.optJSONArray("speedTestNetworks")?.strings().orEmpty(),
                        )
                    }
                },
                selectedProfiles = profiles.keys,
                profiles = profiles,
            ).let { state ->
                state.copy(peerObservation = when {
                    status.optBoolean("peersFailed") -> PeerObservation(PeerObservationStatus.Failed)
                    state.peersObserved -> PeerObservation.success(state.peers)
                    else -> PeerObservation(PeerObservationStatus.Loading)
                })
            },
        )
    }

    fun publishMoons(encoded: String) {
        if (permitted.get()) onMoons(encoded)
    }

    fun publishMoonProbe(encoded: String) {
        if (permitted.get()) onMoonProbe(encoded)
    }

    fun publishPeerSpeed(encoded: String) {
        if (permitted.get()) onPeerSpeed(encoded)
    }
}

private fun JSONArray.strings(): List<String> = List(length(), ::getString)
private fun JSONObject.text(key: String): String? =
    if (isNull(key)) null else optString(key).takeIf(String::isNotBlank)
