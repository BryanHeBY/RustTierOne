package org.rusttier.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.RouteInfo
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.annotation.Keep
import androidx.annotation.RequiresApi
import androidx.annotation.WorkerThread
import org.json.JSONObject
import java.io.Closeable
import java.net.Inet4Address
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Official hosted single-TUN SDK callbacks. The host owns its existing Android VPN
 * and its real nonblocking packet writer. There is no method to borrow or consume a TUN
 * descriptor. Socket-protection hooks below own only their existing borrow.
 */
interface HostedRuntimeCallbacks {
    fun protectSocket(fd: Int, binding: Long): String?
    fun protectMoonSocket(fd: Int, binding: Long): Boolean
    fun resolveMoonHost(name: String, binding: Long): String?
    fun publishStatus(encoded: String)
    fun publishMoons(encoded: String)
    fun publishManagement(encoded: String) {}
    fun publishMoonProbe(encoded: String)
    fun publishPeerSpeed(encoded: String)

    /** Only schedule host work; this is not notification of route acceptance. */
    fun hostedChanged()

    /**
     * Write this copied packet immediately, once, to the owner's existing TUN.
     * No scheduling/deferred writes, Binder, waiting, or RustTier reentry.
     * Return the exact length on success; any other result drops the packet.
     */
    fun writeHostedPacket(packet: ByteArray): Int
}

@Keep
internal class HostedCallbackBridge(
    private val host: HostedRuntimeCallbacks,
    private val moonRequests: HostedMoonRequests? = null,
    private val monotonicMs: () -> Long = SystemClock::elapsedRealtime,
) {
    fun protectSocket(fd: Int, binding: Long): String? = host.protectSocket(fd, binding)
    fun protectMoonSocket(fd: Int, binding: Long): Boolean = host.protectMoonSocket(fd, binding)
    fun protectMoonSocketWithReceipt(fd: Int, binding: Long): Int =
        HostedMoonSocketStages.observe { host.protectMoonSocket(fd, binding) }
    fun resolveMoonHost(name: String, binding: Long): String? = host.resolveMoonHost(name, binding)
    fun publishStatus(encoded: String) = host.publishStatus(encoded)
    fun publishMoons(encoded: String) = host.publishMoons(encoded)
    fun publishManagement(encoded: String) {
        moonRequests?.publish(encoded, monotonicMs())
        host.publishManagement(encoded)
    }
    fun publishMoonProbe(encoded: String) = host.publishMoonProbe(encoded)
    fun publishPeerSpeed(encoded: String) = host.publishPeerSpeed(encoded)
    fun hostedChanged() = host.hostedChanged()

    fun writeHostedPacket(packet: ByteArray): Int = HostedFinalWrite.guarded { host.writeHostedPacket(packet) }
}

/** An exact endpoint from the currently learned, signed Moon definition. */
data class HostedMoonTarget(
    val world: String,
    val revision: String,
    val root: String,
    val endpoint: String,
    val network: String,
) {
    internal fun json(): JSONObject = JSONObject().put("world", world).put("revision", revision)
        .put("root", root).put("endpoint", endpoint).put("network", network)
}

internal fun validPeerTarget(peer: String, network: String): Boolean {
    fun hexId(value: String, width: Int) = value.length == width &&
        value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' } && value.any { it != '0' }
    return hexId(peer, 10) && hexId(network, 16)
}

enum class HostedMoonMeasurementMode(internal val wire: String) {
    Upload("upload"), Download("download"), Both("both"),
}

internal fun encodeTrackedMoonRequest(
    target: HostedMoonTarget, request: HostedMoonTerminals.Request, leg: HostedMoonTerminals.Leg,
    qualification: Long?, liveProgress: Boolean,
): JSONObject? {
    val encoded = JSONObject().put("kind", leg.kind).put("target", target.json())
    if (leg != HostedMoonTerminals.Leg.Measurement) return encoded
    if (qualification == null || qualification <= 0) return null
    val mode = when (request.action) {
        HostedMoonTerminals.Action.Upload -> HostedMoonMeasurementMode.Upload
        HostedMoonTerminals.Action.Download -> HostedMoonMeasurementMode.Download
        HostedMoonTerminals.Action.Both -> HostedMoonMeasurementMode.Both
        HostedMoonTerminals.Action.Probe -> return null
    }
    encoded.put("qualification", qualification.toString()).put("durationMs", request.durationMs).put("mode", mode.wire)
    if (liveProgress) encoded.put("liveProgress", 1)
    return encoded
}

@Keep
private object RustTierHostedNative {
    init {
        System.loadLibrary("RustTierOneJNI")
    }
    external fun inspectMoon(definition: ByteArray): String?
    external fun create(owner: HostedCallbackBridge, responder: Boolean): Long
    external fun run(session: Long, directory: String): String?
    external fun replaceProfiles(session: Long, encoded: String): String?
    external fun routeProposal(session: Long): String?
    external fun managementEpoch(session: Long): Long
    external fun requestManagement(session: Long, epoch: Long, encoded: String): Long
    external fun cancelManagement(session: Long, epoch: Long, token: Long): Boolean
    external fun acknowledge(session: Long, route: Long, selection: Long, physical: Long, verdict: Int): Boolean
    external fun acknowledgeTransport(session: Long, route: Long, selection: Long, physical: Long, local: Int): Boolean
    external fun privatePeerCredential(session: Long, route: Long, network: Long, member: Long): String?
    external fun serviceEvidenceScope(session: Long, route: Long, network: Long, entrance: Int,
        tun: Int, interfaceName: String): Int
    external fun serviceEvidenceBinding(fd: Int, address: Int, protocol: Int, port: Int): Boolean
    external fun submit(session: Long, route: Long, packet: ByteArray): Int
    external fun writeNext(session: Long, route: Long): Int
    external fun refresh(session: Long): Boolean
    external fun revoke(session: Long, route: Long): Boolean
    external fun stop(session: Long)
}

/** A record from the actual Android owner, taken after installing this specific offer. */
data class HostedAndroidInstallation(
    val key: HostedRouteKey,
    val network: Network,
    val interfaceName: String,
    val physicalLan: HostedPhysicalLan = HostedPhysicalLan(),
)

class HostedRouteOffer internal constructor(
    val key: HostedRouteKey,
    val plan: HostedRoutePlan,
    val advertisedAddresses: List<String>,
    val advertisedRoutes: List<String>,
    val signedNetworks: List<HostedSignedNetwork>,
    internal val owner: Any,
) {
    companion object {
        fun decode(encoded: String, owner: Any): HostedRouteOffer? = runCatching {
            require(encoded.length <= 65536)
            val wire = JSONObject(encoded)
            val key = HostedRouteKey(
                wire.getLong("routeHandle"), wire.getLong("selection"), wire.getLong("physicalNetwork"),
            )
            val plan = wire.getJSONObject("plan")
            fun entries(name: String): List<String> {
                val values = plan.getJSONArray(name)
                require(values.length() in 1..1024)
                return List(values.length(), values::getString)
            }
            val addresses = entries("addresses")
            val routes = entries("routes")
            val parsed = HostedRoutePlan.parse(plan.getInt("mtu"), addresses, routes, !plan.isNull("dns"))
                ?: return null
            val networks = plan.optJSONArray("signedNetworks")
            val signed = if (networks == null) emptyList() else List(networks.length()) { i ->
                val entry = networks.getJSONObject(i)
                val managed = entry.getJSONArray("managed")
                val assigned = entry.getJSONArray("assigned")
                HostedSignedNetwork(
                    entry.getString("network").toULong(16),
                    entry.getString("revision").toULong(),
                    List(assigned.length(), assigned::getString),
                    List(managed.length()) { j ->
                        val route = managed.getJSONObject(j)
                        HostedManagedRoute(route.getString("destination"), route.optString("via").takeUnless { route.isNull("via") })
                    },
                )
            }
            HostedRouteOffer(key, parsed, addresses, routes, signed, owner)
        }.getOrNull()
    }
}

data class HostedManagedRoute(val destination: String, val via: String?)
data class HostedSignedNetwork(
    val network: ULong,
    val revision: ULong,
    val assigned: List<String>,
    val managed: List<HostedManagedRoute>,
)

/** Validate the actual signed or installed prefix, including point-to-point links. */
internal fun Inet4Address.isServiceHost(width: Int, privateOnly: Boolean): Boolean {
    if (width !in 1..32 || (privateOnly && !isSiteLocalAddress)) return false
    val mask = (1L shl (32 - width)) - 1
    val host = java.nio.ByteBuffer.wrap(address).int.toLong() and mask
    return width >= 31 || (host != 0L && host != mask)
}

internal fun HostedSignedNetwork.hasServiceHost(address: Inet4Address, privateOnly: Boolean): Boolean {
    val assignedAddress = assigned.singleOrNull { it.substringBefore('/') == address.hostAddress }
        ?: return false
    val width = assignedAddress.substringAfter('/', "").toIntOrNull() ?: return false
    return address.isServiceHost(width, privateOnly)
}

data class HostedUnsupportedProfile(
    val network: String,
    val global: Boolean,
    val defaultRoute: Boolean,
    val dns: Boolean,
)

sealed interface HostedManagement {
    class Ready internal constructor(val epoch: Long, internal val owner: Any) : HostedManagement
    data object Unsupported : HostedManagement
    data object Unavailable : HostedManagement
}

enum class HostedSubmit { Accepted, Full, Detached, Invalid }
sealed interface HostedWrite {
    data class Written(val bytes: Int) : HostedWrite
    data object NoPacket : HostedWrite
    data object Detached : HostedWrite
    data object Dropped : HostedWrite
}
sealed interface HostedOpen {
    data class Ready(val session: RustTierHostedSession) : HostedOpen
    data object NotAvailable : HostedOpen
    data object VpnConsentRequired : HostedOpen
}

/** Collect normalized route prefixes of [type] belonging to this [LinkProperties] interface. */
@RequiresApi(33)
fun LinkProperties.hostedRoutePrefixes(type: Int): Set<HostedPrefix> {
    val iface = interfaceName
    return routes.mapNotNull { entry ->
        if (entry.type != type) return@mapNotNull null
        val matchesInterface = when (type) {
            RouteInfo.RTN_THROW -> entry.`interface` == null || (iface != null && entry.`interface` == iface)
            else -> iface != null && entry.`interface` == iface
        }
        if (!matchesInterface) return@mapNotNull null
        HostedPrefix.fromAddress(entry.destination.address.address, entry.destination.prefixLength)?.network()
    }.toSet()
}

/** Android evidence is always observed outside the native packet lock. */
@RequiresApi(33)
private class AndroidHostedProof(
    private val context: Context,
    private val currentInstallation: () -> HostedAndroidInstallation?,
) {
    fun hasConsent(): Boolean = VpnService.prepare(context) == null

    fun installation(key: HostedRouteKey): HostedAndroidInstallation? =
        currentInstallation()?.takeIf { it.key == key && it.interfaceName.isNotBlank() }

    fun installedInterface(key: HostedRouteKey): String? = installation(key)?.interfaceName

    fun observe(key: HostedRouteKey, expected: HostedAndroidInstallation? = null): HostedInstalledEvidence? {
        if (!hasConsent()) {
            return HostedInstalledEvidence(key, false, false, 0, emptySet(), emptySet())
        }
        val installed = installation(key) ?: return null
        if (expected != null && expected != installed) return null
        val connections = context.getSystemService(ConnectivityManager::class.java) ?: return null
        fun isOwnVpn() = connections.getNetworkCapabilities(installed.network)?.let { capabilities ->
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                capabilities.ownerUid == Process.myUid()
        } == true
        if (!isOwnVpn()) return null
        val properties = connections.getLinkProperties(installed.network) ?: return null
        if (properties.interfaceName != installed.interfaceName) return null
        val addresses = properties.linkAddresses.mapNotNull { entry ->
            HostedPrefix.fromAddress(entry.address.address, entry.prefixLength)
        }.toSet()
        val routes = properties.hostedRoutePrefixes(RouteInfo.RTN_UNICAST)
        val excludedRoutes = properties.hostedRoutePrefixes(RouteInfo.RTN_THROW)

        // Fail if the Android owner changed the precise installation during the
        // (out-of-lock) system reads. The native commit additionally fences a
        // selection change, underlay change or revoke after this observation.
        val sameOwner = currentInstallation() == installed && isOwnVpn()
        val stillConsented = VpnService.prepare(context) == null
        return HostedInstalledEvidence(
            key = key,
            consentGranted = stillConsented,
            ownedVpn = sameOwner,
            mtu = properties.mtu,
            addresses = addresses,
            routes = routes,
            excludedRoutes = excludedRoutes,
            physicalLan = installed.physicalLan,
        )
    }
}

/**
 * Official hosted single-TUN session API. The standalone NativeVpn entry point does not use this class.
 * The outer Android owner must withdraw the route before removing or changing
 * its installation and call refresh before replacing the protected underlay.
 */
@RequiresApi(33)
class RustTierHostedSession private constructor(
    private val id: Long,
    private val proof: AndroidHostedProof,
    private val identity: Any,
    private val moonRequests: HostedMoonRequests,
) : Closeable, HostedServiceForwardingSession {
    private val closed = AtomicBoolean(false)
    private var forwardingHost: HostedServiceForwardingHost? = null

    internal fun serviceForwardingOwnerIdentity(): Any = identity

    /** For a private native C adapter in the same owner. Check optional SDK exports first. */
    fun privateSdkOwnerId(): Long = if (closed.get()) 0 else id

    companion object {
        /** Safe to query before VPN consent. Older JNI builds lack the offline inspector. */
        val supportsMoonFileImport: Boolean
            get() {
                HostedFinalWrite.requireOutside()
                return try {
                    // An empty definition resolves the JNI method without decoding a world.
                    RustTierHostedNative.inspectMoon(ByteArray(0))
                    true
                } catch (_: LinkageError) {
                    false
                }
            }

        /**
         * Check a binary .moon definition and its public roots offline. Returns the
         * 16-digit world ID or null for invalid data or an unavailable inspector.
         * Opening a session and installing the file are separate operations. Ask
         * the user to trust the source before passing these same bytes to [applyMoon].
         */
        fun inspectMoon(bytes: ByteArray): String? {
            HostedFinalWrite.requireOutside()
            return try {
                RustTierHostedNative.inspectMoon(bytes)
            } catch (_: LinkageError) {
                null
            }
        }

        fun open(
            context: Context,
            host: HostedRuntimeCallbacks,
            currentInstallation: () -> HostedAndroidInstallation?,
            respondToPeerSpeedTests: Boolean = false,
        ): HostedOpen {
            HostedFinalWrite.requireOutside()
            if (Build.VERSION.SDK_INT < 33) return HostedOpen.NotAvailable
            val app = context.applicationContext
            if (VpnService.prepare(app) != null) return HostedOpen.VpnConsentRequired
            val identity = Any()
            val proof = AndroidHostedProof(app, currentInstallation)
            val moonRequests = HostedMoonRequests(identity)
            val id = try {
                val bridge = HostedCallbackBridge(host, moonRequests)
                RustTierHostedNative.create(bridge, respondToPeerSpeedTests)
            } catch (_: LinkageError) {
                return HostedOpen.NotAvailable // Feature-off libraries do not export this JNI.
            }
            if (id <= 0) {
                return HostedOpen.NotAvailable
            }
            return HostedOpen.Ready(RustTierHostedSession(id, proof, identity, moonRequests))
        }
    }

    /** One blocking run on the owner's worker; close may be called independently. */
    @WorkerThread
    fun run(directory: String): String? {
        HostedFinalWrite.requireOutside()
        if (closed.get()) return "hosted session is closed"
        return RustTierHostedNative.run(id, directory)
    }

    fun replaceProfiles(encoded: String): List<HostedUnsupportedProfile>? {
        HostedFinalWrite.requireOutside()
        if (closed.get() || encoded.length > 65536) return null
        val response = RustTierHostedNative.replaceProfiles(id, encoded) ?: return null
        moonRequests.retire(SystemClock.elapsedRealtime())
        return runCatching {
            val invalid = JSONObject(response).getJSONArray("unsupported")
            List(invalid.length()) { index ->
                val item = invalid.getJSONObject(index)
                HostedUnsupportedProfile(
                    item.getString("network"),
                    item.getBoolean("global"),
                    item.getBoolean("defaultRoute"),
                    item.getBoolean("dns"),
                )
            }
        }.getOrNull()
    }

    fun routeProposal(): HostedRouteOffer? {
        HostedFinalWrite.requireOutside()
        if (closed.get()) return null
        return RustTierHostedNative.routeProposal(id)?.let { HostedRouteOffer.decode(it, identity) }
    }

    /** A scope belongs to this owner and its currently protected generation. */
    @WorkerThread
    fun management(): HostedManagement {
        HostedFinalWrite.requireOutside()
        if (closed.get() || !runCatching { proof.hasConsent() }.getOrDefault(false)) {
            return HostedManagement.Unavailable
        }
        val epoch = try {
            RustTierHostedNative.managementEpoch(id)
        } catch (_: LinkageError) {
            return HostedManagement.Unsupported
        }
        return if (epoch > 0 && !closed.get()) HostedManagement.Ready(epoch, identity)
        else HostedManagement.Unavailable
    }

    /**
     * Versioned operations supported by this runtime. A token only confirms
     * admission. Match publishManagement replies by session, epoch and token.
     */
    @WorkerThread
    fun capabilities(scope: HostedManagement.Ready): Long? =
        requestManagement(scope, JSONObject().put("kind", "capabilities"))

    /** Requests signed credentials. Read a later observation to obtain confirmed addresses. */
    @WorkerThread
    fun requestPeerIps(scope: HostedManagement.Ready, peer: String, network: String): Long? =
        peerCommand(scope, "request_peer_ips", peer, network)

    @WorkerThread
    fun qualifyPeerSpeed(scope: HostedManagement.Ready, peer: String, network: String): Long? =
        peerCommand(scope, "qualify_peer_speed", peer, network)

    /** Measure the active overlay path. A fixed Moon path uses [measureMoonSpeed]. */
    @WorkerThread
    fun measurePeerSpeed(
        scope: HostedManagement.Ready, peer: String, network: String, durationMs: Int,
        mode: HostedMoonMeasurementMode = HostedMoonMeasurementMode.Both, liveProgress: Boolean = false,
    ): Long? {
        if (durationMs !in 250..10_000) return null
        return peerCommand(scope, "measure_peer_speed", peer, network) {
            put("durationMs", durationMs).put("mode", mode.wire).put("liveProgress", if (liveProgress) 1 else 0)
        }
    }

    private fun peerCommand(
        scope: HostedManagement.Ready, kind: String, peer: String, network: String,
        configure: JSONObject.() -> Unit = {},
    ): Long? {
        if (!validPeerTarget(peer, network)) return null
        return requestManagement(scope, JSONObject().put("kind", kind)
            .put("peer", peer).put("network", network).apply(configure))
    }

    /** One observation. Repeat while the Peers view is active to refresh its snapshot. */
    @WorkerThread
    fun observePeers(scope: HostedManagement.Ready): Long? =
        requestManagement(scope, JSONObject().put("kind", "peers"))

    @WorkerThread
    fun readMoons(scope: HostedManagement.Ready): Long? =
        (submitReadMoons(scope) as? HostedMoonAdmission.Accepted)?.token

    /** A readback has its own token, independent of the edit it confirms. */
    @WorkerThread
    fun submitReadMoons(scope: HostedManagement.Ready): HostedMoonAdmission =
        submitMoon(scope, JSONObject().put("kind", "moons"))

    /** definitionHex may be supplied only for a signed file the user chose to trust. */
    @WorkerThread
    fun applyMoon(
        scope: HostedManagement.Ready, world: String, seed: String?, name: String?, definitionHex: String?,
    ): Long? = (submitApplyMoon(scope, world, seed, name, definitionHex) as? HostedMoonAdmission.Accepted)?.token

    /** Like [applyMoon], only pass a user-confirmed signed file. Admission does not confirm the edit. */
    @WorkerThread
    fun submitApplyMoon(
        scope: HostedManagement.Ready, world: String, seed: String?, name: String?, definitionHex: String?,
    ): HostedMoonAdmission = submitMoon(scope, JSONObject().put("kind", "apply").put("world", world)
        .put("seed", seed).put("name", name).put("definition", definitionHex))

    @WorkerThread
    fun deorbit(scope: HostedManagement.Ready, world: String): Long? =
        (submitDeorbit(scope, world) as? HostedMoonAdmission.Accepted)?.token

    @WorkerThread
    fun submitDeorbit(scope: HostedManagement.Ready, world: String): HostedMoonAdmission =
        submitMoon(scope, JSONObject().put("kind", "deorbit").put("world", world))

    private fun submitMoon(scope: HostedManagement.Ready, request: JSONObject): HostedMoonAdmission =
        moonAdmission(scope, request, managementCode(scope, request))

    /** Query locally before enabling the optional diagnostics; this sends no network traffic. */
    @WorkerThread
    fun moonDiagnostics(scope: HostedManagement.Ready): Long? =
        requestManagement(scope, JSONObject().put("kind", "moon_diagnostics"))

    @WorkerThread
    fun probeMoon(scope: HostedManagement.Ready, target: HostedMoonTarget): Long? =
        requestManagement(scope, JSONObject().put("kind", "probe_moon").put("target", target.json()))

    /**
     * Compatibility entry for owners advertising probeReceipts version 1 in [moonDiagnostics].
     * At version 0 use [probeMoon]. A terminalReceipt does not imply TCP stage timings.
     */
    @WorkerThread
    fun probeMoonWithReceipt(scope: HostedManagement.Ready, target: HostedMoonTarget): Long? =
        requestManagement(scope, JSONObject().put("kind", "probe_moon").put("target", target.json())
            .put("probeReceipt", 1))

    /** A confirmed result authorizes only this target, scope and a short-lived measurement request. */
    @WorkerThread
    fun qualifyMoonSpeed(scope: HostedManagement.Ready, target: HostedMoonTarget): Long? =
        requestManagement(scope, JSONObject().put("kind", "qualify_moon_speed").put("target", target.json()))

    @WorkerThread
    fun measureMoonSpeed(
        scope: HostedManagement.Ready, target: HostedMoonTarget, qualification: Long,
        durationMs: Int, mode: HostedMoonMeasurementMode,
    ): Long? = requestManagement(scope, JSONObject().put("kind", "measure_moon_speed")
        .put("target", target.json()).put("qualification", qualification.toString())
        .put("durationMs", durationMs).put("mode", mode.wire))

    /**
     * Compatibility entry for owners advertising phaseReceipts version 1 in [moonDiagnostics].
     * At version 0 use [qualifyMoonSpeed], which can still return a terminalReceipt.
     */
    @WorkerThread
    fun qualifyMoonSpeedWithPhaseReceipt(scope: HostedManagement.Ready, target: HostedMoonTarget): Long? =
        requestManagement(scope, JSONObject().put("kind", "qualify_moon_speed")
            .put("target", target.json()).put("phaseReceipts", 1))

    /**
     * Compatibility entry for owners advertising phaseReceipts version 1 in [moonDiagnostics].
     * At version 0 use [measureMoonSpeed]. A terminalReceipt does not imply per-phase timings.
     */
    @WorkerThread
    fun measureMoonSpeedWithPhaseReceipt(
        scope: HostedManagement.Ready, target: HostedMoonTarget, qualification: Long,
        durationMs: Int, mode: HostedMoonMeasurementMode,
    ): Long? = requestManagement(scope, JSONObject().put("kind", "measure_moon_speed")
        .put("target", target.json()).put("qualification", qualification.toString())
        .put("durationMs", durationMs).put("mode", mode.wire).put("phaseReceipts", 1))

    /** Create a diagnostics reducer scoped to this RT owner and installed physical binding. */
    fun moonTerminals(scope: HostedManagement.Ready, target: HostedMoonTarget, binding: Long): HostedMoonTerminals? =
        if (!closed.get() && scope.owner === identity && binding > 0) HostedMoonTerminals(target, scope.epoch, binding, identity)
        else null

    /**
     * Attach to owner-collected diagnostics for the current signed target. Reattaching returns the
     * same reducer for the current installation. The owner collects native callbacks without a UI.
     * Use [submitTrackedMoonRequest] and [cancelTrackedMoonRequest] for this reducer.
     */
    @WorkerThread
    fun trackedMoonTerminals(
        scope: HostedManagement.Ready, target: HostedMoonTarget, binding: Long,
    ): HostedMoonTerminals? {
        HostedFinalWrite.requireOutside()
        if (closed.get() || scope.owner !== identity || binding <= 0) return null
        val generation = moonRequests.generation()
        val current = management() as? HostedManagement.Ready ?: return null
        if (scope.epoch != current.epoch || routeProposal()?.key?.physicalNetwork != binding) return null
        return moonRequests.current(target, scope.epoch, binding, generation, SystemClock.elapsedRealtime())
    }

    /**
     * Submit one leg of an owner-collected Moon request. A measurement uses the qualification
     * captured from the same request. Tracking consumes ordinary terminals without requesting
     * probe or phase receipts. Set [liveProgress] only on an advertised capable owner.
     */
    @WorkerThread
    fun submitTrackedMoonRequest(
        scope: HostedManagement.Ready, target: HostedMoonTarget, binding: Long,
        request: HostedMoonTerminals.Request, leg: HostedMoonTerminals.Leg,
        liveProgress: Boolean = false,
    ): Long? {
        HostedFinalWrite.requireOutside()
        if (closed.get() || scope.owner !== identity || !runCatching { proof.hasConsent() }.getOrDefault(false)) return null
        return moonRequests.submit(target, scope.epoch, binding, request, leg) { qualification ->
            val encoded = encodeTrackedMoonRequest(target, request, leg, qualification, liveProgress) ?: return@submit null
            if (closed.get()) null else enqueueManagement(scope, encoded).takeIf { it > 0 }
        }
    }

    /** Record a local cancellation and cancel only this request's registered native token. */
    @WorkerThread
    fun cancelTrackedMoonRequest(
        scope: HostedManagement.Ready, target: HostedMoonTarget, binding: Long,
        request: HostedMoonTerminals.Request, source: HostedMoonTerminals.Cancellation,
    ): HostedMoonTerminals.Terminal? {
        HostedFinalWrite.requireOutside()
        if (closed.get() || scope.owner !== identity) return null
        return moonRequests.cancel(target, scope.epoch, binding, request, source, SystemClock.elapsedRealtime()) { token ->
            cancelManagement(scope, token)
        }
    }

    /** Request RT-owned progress only after the current owner advertised liveProgress version 1. */
    @WorkerThread
    fun measureMoonSpeedWithProgress(
        scope: HostedManagement.Ready, target: HostedMoonTarget, qualification: Long,
        durationMs: Int, mode: HostedMoonMeasurementMode = HostedMoonMeasurementMode.Both,
    ): Long? = requestManagement(scope, JSONObject().put("kind", "measure_moon_speed")
        .put("target", target.json()).put("qualification", qualification.toString())
        .put("durationMs", durationMs).put("mode", mode.wire).put("liveProgress", 1))

    fun cancelManagement(scope: HostedManagement.Ready, token: Long): Boolean {
        HostedFinalWrite.requireOutside()
        return !closed.get() && scope.owner === identity && runCatching {
            RustTierHostedNative.cancelManagement(id, scope.epoch, token)
        }.getOrDefault(false)
    }

    private fun requestManagement(scope: HostedManagement.Ready, request: JSONObject): Long? =
        managementCode(scope, request).takeIf { it > 0 }

    private fun managementCode(scope: HostedManagement.Ready, request: JSONObject): Long {
        HostedFinalWrite.requireOutside()
        if (closed.get() || scope.owner !== identity) return MANAGEMENT_REVOKED
        val consent = runCatching { proof.hasConsent() }.getOrNull() ?: return 0
        if (!consent || closed.get()) return MANAGEMENT_REVOKED
        return enqueueManagement(scope, request)
    }

    private fun enqueueManagement(scope: HostedManagement.Ready, request: JSONObject): Long = runCatching {
        RustTierHostedNative.requestManagement(id, scope.epoch, request.toString())
    }.getOrDefault(0L)

    fun acknowledge(offer: HostedRouteOffer): Boolean {
        HostedFinalWrite.requireOutside()
        if (!owns(offer)) return false
        // Verify the descriptor received from this native session, not a
        // forged/narrowed JVM object carrying a coincidentally live token.
        val current = routeProposal()?.takeIf { it.key == offer.key } ?: return false
        val evidence = runCatching { proof.observe(current.key) }.getOrNull()
        val verdict = HostedRouteAdmission.check(current.key, current.plan, evidence)
        if (!owns(current)) return false
        return RustTierHostedNative.acknowledge(
            id, current.key.token, current.key.selection, current.key.physicalNetwork, verdict.code,
        )
    }

    /** Bind only the transport actually observed on the installed host VPN. */
    fun acknowledgeTransport(offer: HostedRouteOffer, local: java.net.Inet4Address, width: Int): Boolean {
        HostedFinalWrite.requireOutside()
        if (!owns(offer)) return false
        val current = routeProposal()?.takeIf { it.key == offer.key } ?: return false
        val evidence = runCatching { proof.observe(current.key) }.getOrNull() ?: return false
        val prefix = HostedPrefix.fromAddress(local.address, width) ?: return false
        if (HostedRouteAdmission.check(current.key, current.plan, evidence) != HostedRouteVerdict.Installed ||
            !evidence.addresses.contains(prefix) || !owns(current)
        ) return false
        val encoded = java.nio.ByteBuffer.wrap(local.address).int
        return runCatching {
            RustTierHostedNative.acknowledgeTransport(id, current.key.token, current.key.selection, current.key.physicalNetwork, encoded)
        }.getOrDefault(false)
    }

    /**
     * Open a read-only evidence view for the current packet actor installation.
     * The actor must publish a new generation even when the TUN address is unchanged.
     * No rule, FD, listener or packet is installed by this view.
     */
    @WorkerThread
    internal fun servicePortEvidence(
        offer: HostedRouteOffer, network: ULong, entrance: Inet4Address,
        local: Inet4Address, prefixLength: Int, installedTun: () -> HostedServiceTun?,
    ): HostedServicePortEvidence<ParcelFileDescriptor>? {
        HostedFinalWrite.requireOutside()
        if (!owns(offer) || network == 0uL) return null
        val signed = offer.signedNetworks.singleOrNull { it.network == network } ?: return null
        if (!signed.hasServiceHost(entrance, privateOnly = true) ||
            !local.isServiceHost(prefixLength, privateOnly = true)
        ) return null
        val initial = installedTun()?.takeIf { it.generation > 0 && it.fd >= 0 && it.key == offer.key }
            ?: return null
        val prefix = HostedPrefix.fromAddress(local.address, prefixLength) ?: return null
        val localWord = java.nio.ByteBuffer.wrap(local.address).int
        val entranceWord = java.nio.ByteBuffer.wrap(entrance.address).int
        val reader = HostedServiceEvidenceOwnerRead { owns(offer) && installedTun() == initial }
        fun scope(): HostedServiceScope {
            HostedFinalWrite.requireOutside()
            if (!reader.ownerCurrent()) return HostedServiceScope.Unverified
            val current = routeProposal()?.takeIf { it.key == offer.key } ?: return HostedServiceScope.Unverified
            val interfaceName = proof.installedInterface(current.key) ?: return HostedServiceScope.Unverified
            val evidence = runCatching { proof.observe(current.key) }.getOrNull() ?: return HostedServiceScope.Unverified
            if (HostedRouteAdmission.check(current.key, current.plan, evidence) != HostedRouteVerdict.Installed ||
                !evidence.addresses.contains(prefix)
            ) return HostedServiceScope.Unverified
            val observed = reader.scope {
                RustTierHostedNative.serviceEvidenceScope(id, offer.key.token, network.toLong(),
                    entranceWord, initial.fd, interfaceName)
            }
            return if (proof.installedInterface(current.key) == interfaceName) observed else HostedServiceScope.Unverified
        }
        return HostedServicePortEvidence(
            initial.generation,
            ::scope,
            verifiedPeer = { member ->
                reader.read {
                    RustTierHostedNative.privatePeerCredential(id, offer.key.token, network.toLong(), member)
                }?.let { encoded ->
                    runCatching {
                        val wire = JSONObject(encoded)
                        val source = wire.getString("ipv4")
                        wire.getLong("generation") == offer.key.token &&
                            wire.getLong("selection") == offer.key.selection &&
                            wire.getLong("physicalNetwork") == offer.key.physicalNetwork &&
                            wire.getString("network").toULong(16) == network &&
                            wire.getString("member").toLong(16) == member &&
                            source != entrance.hostAddress && source != local.hostAddress
                    }.getOrDefault(false)
                } == true
            },
            bound = { descriptor, protocol, port ->
                reader.read {
                    if (!descriptor.fileDescriptor.valid()) null
                    else RustTierHostedNative.serviceEvidenceBinding(descriptor.fd, localWord, protocol.ipProtocol, port)
                        .takeIf { descriptor.fileDescriptor.valid() }
                }
            },
        )
    }

    internal fun networkPortScope(
        offer: HostedRouteOffer,
        installation: HostedServiceForwardingInstallation,
        permanent: () -> Boolean,
        matchesVpn: (Network, String) -> Boolean,
    ): HostedServiceScope {
        HostedFinalWrite.requireOutside()
        val reader = HostedServiceEvidenceOwnerRead { owns(offer) && permanent() }
        if (!reader.ownerCurrent()) return HostedServiceScope.Unverified
        val current = routeProposal()?.takeIf { it.key == offer.key } ?: return HostedServiceScope.Unverified
        val signed = current.signedNetworks.singleOrNull()?.takeIf {
            it.network == installation.signedNetwork.toULong() && it.revision.toLong() == installation.authorizationGeneration
        } ?: return HostedServiceScope.Unverified
        if (!signed.hasServiceHost(installation.entrance, privateOnly = false) ||
            !installation.local.isServiceHost(installation.prefixLength, privateOnly = false)
        ) return HostedServiceScope.Unverified
        val entranceWord = java.nio.ByteBuffer.wrap(installation.entrance.address).int
        val vpn = proof.installation(current.key)?.takeIf { matchesVpn(it.network, it.interfaceName) }
            ?: return HostedServiceScope.Unverified
        val evidence = runCatching { proof.observe(current.key, vpn) }.getOrNull() ?: return HostedServiceScope.Unverified
        val local = HostedPrefix.fromAddress(installation.local.address, installation.prefixLength)
            ?: return HostedServiceScope.Unverified
        if (HostedRouteAdmission.check(current.key, current.plan, evidence) != HostedRouteVerdict.Installed ||
            !evidence.addresses.contains(local)
        ) return HostedServiceScope.Unverified
        val result = reader.networkMappingScope {
            RustTierHostedNative.serviceEvidenceScope(id, offer.key.token, installation.signedNetwork,
                entranceWord, installation.tunFd, vpn.interfaceName)
        }
        return if (proof.installation(current.key) == vpn) result else HostedServiceScope.Unverified
    }

    @Synchronized
    override fun openServiceForwarding(
        installation: HostedServiceForwardingInstallation,
        current: () -> HostedServiceForwardingInstallation?,
        enabled: () -> Boolean,
    ): HostedServiceForwardingOpen {
        HostedFinalWrite.requireOutside()
        if (!runCatching(enabled).getOrDefault(false)) return HostedServiceForwardingOpen.Disabled
        if (forwardingHost?.replacementAllowed() == false) return HostedServiceForwardingOpen.PreviousPending
        val installed = runCatching(current).getOrNull()
        val offer = routeProposal()
        if (installed !== installation || offer == null || installation.tunFd < 0 ||
            installation.installationGeneration <= 0 || installation.configurationGeneration <= 0 ||
            installation.authorizationGeneration <= 0 || installation.signedNetwork == 0L ||
            installation.prefixLength !in 1..32) return HostedServiceForwardingOpen.InstallationUnverified
        val local = java.nio.ByteBuffer.wrap(installation.local.address).int
        val entrance = java.nio.ByteBuffer.wrap(installation.entrance.address).int
        if (local == 0 || entrance == 0) return HostedServiceForwardingOpen.InstallationUnverified
        val tun = HostedServiceTun(installation.installationGeneration, installation.tunFd, offer.key)
        val scope = HostedServiceApplicationScope(identity, offer.key, installation.installationGeneration,
            installation.authorizationGeneration, installation.configurationGeneration, installation)
        val native = HostedServiceNativeInstall(scope, tun, installation.signedNetwork.toULong(), entrance, local)
        val live = { if (runCatching(current).getOrNull() === installation) native else null }
        val authority = Any()
        val owner = serviceForwardingOwner(offer, native, live, { live()?.tun }, authority,
            installation.prefixLength, enabled) ?: return HostedServiceForwardingOpen.InstallationUnverified
        if (!owner.nativeAvailable()) return HostedServiceForwardingOpen.SdkUnavailable
        val host = HostedServiceForwardingHost(owner, authority)
        forwardingHost = host
        return HostedServiceForwardingOpen.Ready(host)
    }

    /**
     * Mint the adapter owner on this same session after the original transport ACK.
     * The current callbacks return local owner snapshots and must never wait for Binder.
     */
    @WorkerThread
    internal fun serviceForwardingOwner(
        offer: HostedRouteOffer,
        installation: HostedServiceNativeInstall,
        current: () -> HostedServiceNativeInstall?,
        installedTun: () -> HostedServiceTun?,
        authority: Any,
        prefixLength: Int,
        enabled: () -> Boolean = { false },
    ): HostedServiceForwardingOwner<ParcelFileDescriptor>? {
        HostedFinalWrite.requireOutside()
        if (!owns(offer) || installation.scope.owner !== identity || installation.scope.route != offer.key ||
            !installation.matches(current()) || installation.tun != installedTun()
        ) return null
        fun address(word: Int): Inet4Address = java.net.InetAddress.getByAddress(
            java.nio.ByteBuffer.allocate(4).putInt(word).array(),
        ) as Inet4Address
        val evidence = servicePortEvidence(offer, installation.signedNetwork, address(installation.entranceIpv4),
            address(installation.localIpv4), prefixLength, installedTun) ?: return null
        fun peerAddress(member: Long): Long? {
            if (!owns(offer) || !installation.matches(current()) || installedTun() != installation.tun) return null
            val wire = RustTierHostedNative.privatePeerCredential(id, offer.key.token, installation.signedNetwork.toLong(), member)
                ?: return null
            return runCatching {
                val row = JSONObject(wire)
                if (row.getLong("generation") != offer.key.token || row.getLong("selection") != offer.key.selection ||
                    row.getLong("physicalNetwork") != offer.key.physicalNetwork ||
                    row.getString("network").toULong(16) != installation.signedNetwork ||
                    row.getString("member").toLong(16) != member
                ) return null
                val fields = row.getString("ipv4").split('.')
                if (fields.size != 4) return null
                val ipv4 = fields.fold(0L) { value, octet ->
                    val byte = octet.toIntOrNull()?.takeIf { it in 0..255 && it.toString() == octet } ?: return null
                    (value shl 8) or byte.toLong()
                }
                ipv4.takeIf { it.toInt() != installation.entranceIpv4 && it.toInt() != installation.localIpv4 &&
                    owns(offer) && installation.matches(current()) && installedTun() == installation.tun }
            }.getOrNull()
        }
        return HostedServiceForwardingOwner(installation, {
            if (owns(offer) && installedTun() == installation.tun) current() else null
        }, evidence, authority, enabled) { HostedServiceForwardingJni(id, ::peerAddress) }
    }

    fun submit(offer: HostedRouteOffer, packet: ByteArray): HostedSubmit {
        HostedFinalWrite.requireOutside()
        if (!owns(offer)) return HostedSubmit.Detached
        if (packet.size !in 20..offer.plan.mtu) return HostedSubmit.Invalid
        return when (RustTierHostedNative.submit(id, offer.key.token, packet)) {
            1 -> HostedSubmit.Accepted
            0 -> HostedSubmit.Full
            -1 -> HostedSubmit.Detached
            else -> HostedSubmit.Invalid
        }
    }

    fun writeNext(offer: HostedRouteOffer): HostedWrite {
        HostedFinalWrite.requireOutside()
        if (!owns(offer)) return HostedWrite.Detached
        return when (val bytes = RustTierHostedNative.writeNext(id, offer.key.token)) {
            0 -> HostedWrite.NoPacket
            -1 -> HostedWrite.Detached
            -2 -> HostedWrite.Dropped
            else -> HostedWrite.Written(bytes)
        }
    }

    fun refresh(): Boolean {
        HostedFinalWrite.requireOutside()
        val refreshed = !closed.get() && RustTierHostedNative.refresh(id)
        if (refreshed) {
            moonRequests.retire(SystemClock.elapsedRealtime())
        }
        return refreshed
    }

    fun revoke(offer: HostedRouteOffer): Boolean {
        HostedFinalWrite.requireOutside()
        val revoked = owns(offer) && RustTierHostedNative.revoke(id, offer.key.token)
        if (revoked) {
            moonRequests.retire(SystemClock.elapsedRealtime())
        }
        return revoked
    }

    @Synchronized
    override fun close() {
        HostedFinalWrite.requireOutside()
        forwardingHost?.close()
        if (closed.compareAndSet(false, true)) {
            moonRequests.close(SystemClock.elapsedRealtime())
            RustTierHostedNative.stop(id)
        }
    }

    private fun owns(offer: HostedRouteOffer): Boolean = !closed.get() && offer.owner === identity
}
