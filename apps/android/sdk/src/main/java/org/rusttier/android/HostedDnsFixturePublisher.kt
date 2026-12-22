package org.rusttier.android

import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Process
import androidx.annotation.RequiresApi
import org.json.JSONObject
import java.io.Closeable
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * The sole dispatcher publication proof belongs to the disposable SDK test
 * app, not every host of the AAR. It reserves an actual overlay-only local UDP
 * endpoint without sending or consulting Android's global DNS configuration.
 */
@RequiresApi(33)
internal class HostedDnsFixturePublisher(
    private val context: Context,
    private val nativeOwner: Any,
    private val currentInstallation: () -> HostedAndroidInstallation?,
    private val observeRoute: (HostedRouteKey) -> HostedInstalledEvidence?,
) : Closeable {
    private data class Request(val wire: JSONObject, val offer: HostedRouteOffer, val port: Int, val source: InetAddress)
    private data class Publication(
        val encoded: String,
        val request: Request,
        val installed: HostedAndroidInstallation,
        val ownerUid: Int,
        val handle: Long,
        val reservation: DatagramSocket,
    )

    private var published: Publication? = null
    private var closed = false

    companion object {
        fun permitted(context: Context): Boolean =
            context.packageName == "org.rusttier.android.fixture" &&
                (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0 &&
                Build.VERSION.SDK_INT == 35 && Build.HARDWARE in setOf("ranchu", "goldfish")
    }

    private fun decode(encoded: String): Request? = runCatching {
        require(encoded.length <= 65536)
        val offer = requireNotNull(HostedRouteOffer.decode(encoded, nativeOwner))
        val wire = JSONObject(encoded)
        val nonce = wire.getString("nonce")
        require(nonce.length == 32 && nonce.any { it != '0' } && nonce.all { it in "0123456789abcdef" })
        val network = wire.getString("networkId")
        require(network.length == 16 && network.endsWith("000005") && network.all { it in "0123456789abcdef" })
        require(wire.getLong("controllerRevision") > 0 && wire.getLong("ownershipRevision") == offer.key.selection)
        require(wire.getString("suffix") == "dns.rusttier.test" && wire.getString("source") == "fd28:5::2")
        require(wire.getString("server") == "fd28:5::1")
        val port = wire.getInt("port").also { require(it in 49152..65535) }
        // This hardcoded numeric address is not resolved by the physical or public DNS.
        val source = InetAddress.getByAddress(byteArrayOf(0xfd.toByte(), 0x28, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2))
        require(HostedPrefix.fromAddress(source.address, 64) in offer.plan.addresses)
        Request(wire, offer, port, source)
    }.getOrNull()

    private fun observeOs(request: Request): Pair<HostedAndroidInstallation, Int>? {
        if (closed || !permitted(context) || VpnService.prepare(context) != null) return null
        val installed = currentInstallation()?.takeIf { it.key == request.offer.key } ?: return null
        val evidence = observeRoute(request.offer.key)
        if (HostedRouteAdmission.check(request.offer.key, request.offer.plan, evidence) != HostedRouteVerdict.Installed) {
            return null
        }
        val connections = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val caps = connections.getNetworkCapabilities(installed.network) ?: return null
        val actual = connections.getLinkProperties(installed.network) ?: return null
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || caps.ownerUid != Process.myUid() ||
            actual.interfaceName != installed.interfaceName || installed.network.networkHandle <= 0 ||
            VpnService.prepare(context) != null || currentInstallation() != installed
        ) return null
        return installed to caps.ownerUid
    }

    @Synchronized
    fun publish(encoded: String): String? {
        if (closed) return null
        val request = decode(encoded) ?: return null
        val (installed, uid) = observeOs(request) ?: return null
        published?.let { prior ->
            if (prior.encoded == encoded) return observe(encoded)
            if (prior.installed == installed) return null
            // Native supplied a different current challenge and Android
            // has independently corroborated a different installation.
            retire(prior.request.offer.key)
        }
        val socket = runCatching { DatagramSocket(null) }.getOrNull() ?: return null
        try {
            installed.network.bindSocket(socket)
            socket.bind(InetSocketAddress(request.source, request.port))
            if (observeOs(request) != (installed to uid) || !matchesSocket(socket, request)) {
                socket.close()
                return null
            }
            val ready = Publication(encoded, request, installed, uid, installed.network.networkHandle, socket)
            published = ready
            return encode(ready)
        } catch (_: Exception) {
            socket.close()
            return null
        }
    }

    @Synchronized
    fun observe(encoded: String): String? {
        val ready = published?.takeIf { it.encoded == encoded } ?: return null
        if (observeOs(ready.request) != (ready.installed to ready.ownerUid) ||
            ready.installed.network.networkHandle != ready.handle || !matchesSocket(ready.reservation, ready.request)
        ) return null
        return encode(ready)
    }

    private fun matchesSocket(socket: DatagramSocket, request: Request): Boolean =
        !socket.isClosed && socket.isBound && socket.localPort == request.port && socket.localAddress == request.source

    private fun encode(value: Publication): String = JSONObject()
        .put("challenge", value.request.wire)
        .put("ownerUid", value.ownerUid)
        .put("networkHandle", value.handle)
        .put("interface", value.installed.interfaceName)
        .toString()

    @Synchronized
    fun abort(encoded: String) {
        // A withheld/stale native commit cannot close a newer publication.
        val ready = published?.takeIf { it.encoded == encoded } ?: return
        published = null
        ready.reservation.close()
    }

    @Synchronized
    fun retire(key: HostedRouteKey) {
        val ready = published?.takeIf { it.request.offer.key == key } ?: return
        abort(ready.encoded)
    }

    @Synchronized
    fun currentKey(): HostedRouteKey? = published?.request?.offer?.key

    @Synchronized
    override fun close() {
        closed = true
        published?.let { abort(it.encoded) }
    }
}
