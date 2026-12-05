// Own one foreground VPN session and serialize connect, switch, revoke and stop.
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

internal data class ConnectionState(
    val profileId: String? = null,
    val status: String = "DISCONNECTED",
    val nodeId: String? = null,
    val interfaceReady: Boolean = false,
    val online: Boolean = false,
    val networkName: String? = null,
    val authUrl: String? = null,
    val error: String? = null,
    val addresses: List<String> = emptyList(),
    val peers: List<Peer> = emptyList(),
)

internal data class Peer(val id: String, val name: String?, val role: String, val direct: Boolean, val latency: Int?)

class RustTierVpnService : VpnService() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val available = LinkedHashMap<Network, Int>()
    private var observerRegistered = false
    private var pending: Profile? = null
    private var running: Running? = null
    private var destroyed = false

    @Volatile
    internal var underlying: Network? = null
        private set

    private data class Running(val id: Long, val profile: Profile, val host: TunnelHost)

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            main.post {
                if (destroyed) return@post
                available[network] = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 2
                    else -> 1
                }
                selectUnderlay()
            }
        }

        override fun onLinkPropertiesChanged(network: Network, properties: android.net.LinkProperties) {
            main.post {
                if (!destroyed && underlying == network) running?.let { NativeVpn.refresh(it.id) }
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
        val profile = intent?.getStringExtra(PROFILE)?.let { Profiles(this).find(it) }
        if (profile == null || prepare(this) != null) {
            if (running == null) stopSelf(startId)
            return START_NOT_STICKY
        }
        startForeground(NOTIFICATION_ID, notification(profile))
        connect(profile)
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
        worker.shutdown()
        if (observerRegistered) connectivity.unregisterNetworkCallback(callback)
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private fun selectUnderlay() {
        val next = available.maxByOrNull { it.value }?.key
        if (underlying == next) return
        underlying = next
        setUnderlyingNetworks(next?.let { arrayOf(it) })
        running?.let { NativeVpn.refresh(it.id) }
    }

    private fun connect(profile: Profile) {
        val current = running
        if (current != null) {
            if (pending == null && current.profile.id == profile.id && current.profile.flags == profile.flags) {
                return
            }
            pending = profile
            currentState.value = ConnectionState(profile.id, "CONNECTING")
            stop(current)
            return
        }
        val id = NativeVpn.create()
        val host = TunnelHost(this, profile) { state ->
            main.post { if (running?.id == id && pending == null) currentState.value = state }
        }
        running = Running(id, profile, host)
        currentState.value = ConnectionState(profile.id, "CONNECTING")
        worker.execute {
            val home = File(noBackupFilesDir, "node").absolutePath
            val error = runCatching {
                NativeVpn.run(id, host, home, profile.id, profile.flags)
            }.getOrElse { it.message ?: it.javaClass.simpleName }
            main.post { finished(id, error) }
        }
    }

    private fun stop(session: Running) {
        session.host.revoke()
        NativeVpn.stop(session.id)
    }

    private fun disconnect() {
        pending = null
        val current = running
        if (current == null) {
            currentState.value = ConnectionState()
            stopSelf()
        } else {
            currentState.value = ConnectionState(current.profile.id, "DISCONNECTING")
            stop(current)
        }
    }

    private fun finished(id: Long, error: String?) {
        val current = running?.takeIf { it.id == id } ?: return
        running = null
        val next = pending
        pending = null
        if (next != null) {
            connect(next)
            return
        }
        currentState.value = if (error == null || currentState.value.status == "DISCONNECTING") {
            ConnectionState(nodeId = currentState.value.nodeId)
        } else {
            ConnectionState(profileId = current.profile.id, status = "ERROR", error = error)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun notification(profile: Profile): Notification {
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
        return builder.setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.vpn_notification, profile.title.ifBlank { profile.id }))
            .setSmallIcon(R.drawable.ic_notification)
            .setOngoing(true)
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, getString(R.string.disconnect), stop).build())
            .build()
    }

    companion object {
        private const val PROFILE = "profile"
        private const val DISCONNECT = "org.rusttier.android.DISCONNECT"
        private const val CHANNEL = "rusttier-vpn"
        private const val NOTIFICATION_ID = 42
        private val currentState = MutableStateFlow(ConnectionState())
        internal val connection = currentState.asStateFlow()

        internal fun start(context: Context, id: String) {
            val intent = Intent(context, RustTierVpnService::class.java).putExtra(PROFILE, id)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent)
            else context.startService(intent)
        }

        internal fun disconnect(context: Context) {
            context.startService(Intent(context, RustTierVpnService::class.java).setAction(DISCONNECT))
        }
    }
}
