// Own the foreground VPN session and reconcile its selected network profiles.
package org.rusttier.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.io.File
import java.util.concurrent.Executors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

internal data class ConnectionState(
    val profileId: String? = null,
    val status: String = "DISCONNECTED",
    val nodeId: String? = null,
    val interfaceReady: Boolean = false,
    val online: Boolean = false,
    val networkName: String? = null,
    val authUrl: String? = null,
    val hostedOidcRequired: Boolean = false,
    val error: String? = null,
    val addresses: List<String> = emptyList(),
    val peersObserved: Boolean = false,
    val peers: List<Peer> = emptyList(),
    val selectedProfiles: Set<String> = emptySet(),
    val profiles: Map<String, ConnectionState> = emptyMap(),
)

internal data class PeerIp(val networkId: String, val address: String)

internal data class Peer(
    val id: String, val name: String?, val role: String, val direct: Boolean, val latency: Int?,
    val networkIps: List<PeerIp>,
)

class RustTierVpnService : VpnService() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val available = LinkedHashMap<Network, Int>()
    private var observerRegistered = false
    private var pending: List<Profile>? = null
    private var running: Running? = null
    private var destroyed = false

    @Volatile
    internal var underlays: List<Network> = emptyList()
        private set

    @Volatile
    internal var underlying: Network? = null
        private set

    private data class Running(val id: Long, var profiles: List<Profile>, val host: TunnelHost)

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            main.post {
                if (destroyed) return@post
                val transport = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 2
                    else -> 1
                }
                available[network] = underlayRank(
                    transport,
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
                )
                selectUnderlay()
            }
        }

        override fun onLinkPropertiesChanged(network: Network, properties: android.net.LinkProperties) {
            main.post {
                if (!destroyed && (underlying == network || underlays.firstOrNull() == network)) {
                    running?.let { NativeVpn.refresh(it.id) }
                }
            }
        }

        override fun onLost(network: Network) {
            main.post {
                available.remove(network)
                if (!destroyed) selectUnderlay()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        connectivity.registerNetworkCallback(request, callback)
        observerRegistered = true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == DISCONNECT) {
            disconnect()
            return START_NOT_STICKY
        }
        if (intent?.action != CONFIGURE) {
            if (running == null) stopSelf(startId)
            return START_NOT_STICKY
        }
        val saved = Profiles(this)
        val profiles = intent.getStringArrayListExtra(PROFILES).orEmpty().distinct().mapNotNull(saved::find)
        if (profiles.isEmpty() || prepare(this) != null) {
            disconnect()
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification(profiles))
        connect(profiles)
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        main.post { if (!destroyed) disconnect() }
    }

    override fun onDestroy() {
        destroyed = true
        pending = null
        running?.let {
            stop(it)
            currentState.value = ConnectionState(nodeId = currentState.value.nodeId)
        }
        running = null
        peerSession = null
        PeerSpeedTests.clear()
        PeerSpeedCapabilities.reset()
        MoonSettings.get(this).clearProbes()
        worker.shutdown()
        if (observerRegistered) connectivity.unregisterNetworkCallback(callback)
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private fun selectUnderlay() {
        val next = available.entries.sortedByDescending { it.value }.map { it.key }
        val previous = underlays
        if (previous == next) return
        underlays = next
        if (previous.firstOrNull() != next.firstOrNull() || underlying !in next) {
            running?.let { NativeVpn.refresh(it.id) }
        }
    }

    internal fun socketBound(network: Network?): List<String> {
        underlying = network
        main.post {
            if (!destroyed && running != null && underlying == network) {
                setUnderlyingNetworks(network?.let { arrayOf(it) })
            }
        }
        return network?.let(connectivity::getLinkProperties)?.linkAddresses.orEmpty()
            .mapNotNull { it.address.hostAddress?.substringBefore('%') }
    }

    private fun connect(profiles: List<Profile>) {
        val current = running
        if (current != null) {
            if (currentState.value.status == "DISCONNECTING") {
                pending = profiles
                return
            }
            current.profiles = profiles
            sendProfiles(current.id, profiles)
            return
        }
        val id = NativeVpn.create()
        val moons = MoonSettings.get(this)
        moons.clearProbes()
        val host = TunnelHost(this, onStatus = { state ->
            main.post {
                // Ignore results for an earlier selection and callbacks after revoke.
                if (running?.id == id && currentState.value.status != "DISCONNECTING" &&
                    state.selectedProfiles == currentState.value.selectedProfiles
                ) {
                    currentState.value = state
                }
            }
        }, onMoons = { status ->
            main.post {
                if (running?.id == id && moons.receive(status)) {
                    NativeVpn.updateMoons(id, moons.pendingJson())
                }
            }
        }, onMoonProbe = { status ->
            main.post { if (running?.id == id) moons.receiveProbe(status) }
        }, onPeerSpeed = { status ->
            main.post { if (running?.id == id) PeerSpeedTests.receive(status) }
        })
        running = Running(id, profiles, host)
        peerSession = id
        NativeVpn.observePeers(id, peersObserved)
        NativeVpn.updateMoons(id, moons.pendingJson())
        NativeVpn.updateMoonPreferences(id, moons.preferencesJson())
        NativeVpn.updatePeerNames(id, PeerNames.get(this).encoded())
        sendProfiles(id, profiles)
        worker.execute {
            val home = File(noBackupFilesDir, "node").absolutePath
            val error = runCatching {
                NativeVpn.run(id, host, home)
            }.getOrElse { it.message ?: it.javaClass.simpleName }
            main.post { finished(id, error) }
        }
    }

    private fun sendProfiles(id: Long, profiles: List<Profile>) {
        NativeVpn.updateProfiles(id, JSONArray(profiles.map { profile ->
            JSONObject().put("id", profile.id).put("flags", profile.flags)
        }).toString())
    }

    private fun stop(session: Running) {
        session.host.revoke()
        PeerSpeedTests.clear()
        PeerSpeedCapabilities.reset()
        NativeVpn.stop(session.id)
    }

    private fun disconnect() {
        pending = null
        val current = running
        if (current == null) {
            currentState.value = ConnectionState()
            stopSelf()
        } else {
            currentState.value = ConnectionState(status = "DISCONNECTING", nodeId = currentState.value.nodeId)
            stop(current)
        }
    }

    private fun finished(id: Long, error: String?) {
        val current = running?.takeIf { it.id == id } ?: return
        running = null
        peerSession = null
        PeerSpeedTests.clear()
        PeerSpeedCapabilities.reset()
        MoonSettings.get(this).clearProbes()
        val next = pending
        pending = null
        if (next != null) {
            connect(next)
            return
        }
        currentState.value = if (error == null || currentState.value.status == "DISCONNECTING") {
            ConnectionState(nodeId = currentState.value.nodeId)
        } else {
            ConnectionState(profileId = current.profiles.firstOrNull()?.id, status = "ERROR", error = error)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun notification(profiles: List<Profile>): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL, getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW),
            )
            Notification.Builder(this, CHANNEL)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, RustTierVpnService::class.java).setAction(DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val title = profiles.singleOrNull()?.let { it.title.ifBlank { it.id } }
            ?: resources.getQuantityString(R.plurals.vpn_network_count, profiles.size, profiles.size)
        return builder.setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.vpn_notification, title))
            .setSmallIcon(R.drawable.ic_notification)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, getString(R.string.disconnect), stop).build())
            .build()
    }

    companion object {
        private const val PROFILES = "profiles"
        private const val CONFIGURE = "org.rusttier.android.CONFIGURE"
        private const val DISCONNECT = "org.rusttier.android.DISCONNECT"
        private const val CHANNEL = "rusttier-vpn"
        private const val NOTIFICATION_ID = 42
        private val currentState = MutableStateFlow(ConnectionState())
        internal val connection = currentState.asStateFlow()
        private var peerSession: Long? = null
        private var peersObserved = false

        internal fun observePeers(enabled: Boolean) {
            peersObserved = enabled
            peerSession?.let { NativeVpn.observePeers(it, enabled) }
        }

        internal fun refreshPeers(): Boolean {
            val session = peerSession ?: return false
            if (!peersObserved) return false
            NativeVpn.observePeers(session, true)
            return true
        }

        internal fun updateMoons(edits: String) {
            peerSession?.let { NativeVpn.updateMoons(it, edits) }
        }

        internal fun updateMoonPreferences(choices: String) {
            peerSession?.let { NativeVpn.updateMoonPreferences(it, choices) }
        }

        internal fun updatePeerNames(settings: String) {
            peerSession?.let { NativeVpn.updatePeerNames(it, settings) }
        }

        internal fun probeMoon(world: String): Boolean {
            val session = peerSession ?: return false
            NativeVpn.probeMoon(session, world)
            return true
        }

        internal fun testPeerSpeed(request: String): Boolean {
            val session = peerSession ?: return false
            NativeVpn.testPeerSpeed(session, request)
            return true
        }

        internal fun checkPeerSpeedSupport(request: String): Boolean {
            val session = peerSession ?: return false
            NativeVpn.checkPeerSpeedSupport(session, request)
            return true
        }

        private fun publishSelection(ids: Set<String>) {
            val current = currentState.value
            val profiles = ids.associateWith { id ->
                current.profiles[id] ?: ConnectionState(id, "CONNECTING", nodeId = current.nodeId)
            }
            val primary = profiles.values.firstOrNull { it.interfaceReady } ?: profiles.values.firstOrNull()
            currentState.value = (primary ?: ConnectionState()).copy(
                nodeId = current.nodeId,
                selectedProfiles = ids,
                profiles = profiles,
                peersObserved = current.peersObserved,
                peers = current.peers,
                addresses = profiles.values.flatMap { it.addresses },
            )
        }

        internal fun configure(context: Context, ids: Set<String>) {
            val intent = Intent(context, RustTierVpnService::class.java)
            if (ids.isEmpty()) {
                currentState.value = ConnectionState(status = "DISCONNECTING", nodeId = currentState.value.nodeId)
                disconnect(context)
                return
            }
            // Reflect the requested state immediately so rapid changes to two
            // different switches build on the same selection.
            publishSelection(ids)
            intent.setAction(CONFIGURE).putStringArrayListExtra(PROFILES, ArrayList(ids))
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent)
            else context.startService(intent)
        }

        internal fun disconnect(context: Context) {
            context.startService(Intent(context, RustTierVpnService::class.java).setAction(DISCONNECT))
        }
    }
}

// Keep unvalidated LAN access available when no usable internet link is present.
internal fun underlayRank(transport: Int, validated: Boolean, captive: Boolean): Int =
    transport + when {
        captive -> -10
        validated -> 10
        else -> 0
    }
