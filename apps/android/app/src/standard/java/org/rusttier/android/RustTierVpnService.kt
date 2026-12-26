// Own the foreground VPN session and reconcile its selected network profiles.
package org.rusttier.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.io.File
import java.util.UUID
import java.util.concurrent.Executors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import org.rusttier.android.ui.ConnectionState
import org.rusttier.android.ui.LocalMoonStore
import org.rusttier.android.ui.LocalProfileStore
import org.rusttier.android.ui.MoonEditFailure
import org.rusttier.android.ui.Profile
import org.rusttier.android.ui.R as UiR
import org.rusttier.android.ui.acceptsLiveVpnCallback
import org.rusttier.android.ui.acceptsSnapshot
import org.rusttier.android.ui.underlayRank
import org.rusttier.android.ui.withConnectionHistory

class RustTierVpnService : VpnService() {
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val available = LinkedHashMap<Network, Int>()
    private val linkFingerprints = HashMap<Network, LinkPropertiesFingerprint>()
    private var observerRegistered = false
    private var pending: SelectionRequest? = null
    private var lastStartId = 0
    private var running: Running? = null
    private var destroyed = false

    @Volatile
    internal var underlays: List<Network> = emptyList()
        private set

    @Volatile
    internal var underlying: Network? = null
        private set

    private data class SelectionRequest(val generation: Long, val profiles: List<Profile>)

    private class PeerSession(val id: Long, val moons: LocalMoonStore) {
        var submitted: String? = null
    }

    private data class Running(
        val id: Long,
        var selection: SelectionRequest,
        val host: TunnelHost,
        var stopping: Boolean = false,
        var stopError: String? = null,
    )

    private fun acceptsLiveCallback(id: Long): Boolean {
        val session = running ?: return false
        return acceptsLiveVpnCallback(id, session.id, session.stopping)
    }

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
                val next = properties.toFingerprint()
                val previous = linkFingerprints.put(network, next)
                if (!destroyed &&
                    (underlying == network || underlays.firstOrNull() == network) &&
                    shouldRefreshForLinkProperties(previous, next)
                ) {
                    running?.let { NativeVpn.refresh(it.id) }
                }
            }
        }

        override fun onLost(network: Network) {
            main.post {
                available.remove(network)
                linkFingerprints.remove(network)
                if (!destroyed) selectUnderlay()
            }
        }
    }

    // Android may reuse a UID before a reconnect. Retire only a session using that package/UID.
    private val packageObserver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val current = running ?: return
            if (destroyed || current.stopping) return
            val name = intent.data?.schemeSpecificPart
            val uid = intent.getIntExtra(Intent.EXTRA_UID, -1)
            if (!current.host.packageChanged(name, uid)) return
            current.stopError = getString(org.rusttier.android.ui.R.string.rusttier_perapp_uid_changed)
            stop(current)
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
        val packages = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addAction(Intent.ACTION_PACKAGE_CHANGED)
            addDataScheme("package")
        }
        // These broadcasts are sent by Android. UID_REMOVED has no package URI.
        for (filter in listOf(packages, IntentFilter(Intent.ACTION_UID_REMOVED))) {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(packageObserver, filter, RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                registerReceiver(packageObserver, filter)
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        if (intent?.action == DISCONNECT) {
            val generation = intent.getLongExtra(GENERATION, 0).takeIf { it != 0L }
            if (generation == null || intent.getStringExtra(PROCESS) == processToken) {
                disconnect(generation ?: ++latestSelectionGeneration)
            } else if (running == null && pending == null) {
                stopSelfResult(startId)
            }
            return START_NOT_STICKY
        }
        if (intent?.action != CONFIGURE) {
            if (running == null) stopSelf(startId)
            return START_NOT_STICKY
        }
        val generation = intent.getLongExtra(GENERATION, 0)
        val ids = intent.getStringArrayListExtra(PROFILES).orEmpty().toSet()
        if (intent.getStringExtra(PROCESS) != processToken || generation != latestSelectionGeneration ||
            !currentState.value.acceptsVpnStart(generation, ids)
        ) {
            // An older or previous-process intent cannot change a newer selection.
            if (running == null && pending == null) stopSelfResult(startId)
            return START_NOT_STICKY
        }
        startSelection(generation, ids)
        return START_NOT_STICKY
    }

    private fun startSelection(generation: Long, ids: Set<String>) {
        try {
            val saved = LocalProfileStore(this)
            val profiles = ids.mapNotNull(saved::find)
            if (profiles.size != ids.size) {
                failSelection(generation, UiR.string.rusttier_consent_changed)
                return
            }
            if (prepare(this) != null) {
                failSelection(generation, UiR.string.rusttier_consent_revoked)
                return
            }
            startForeground(NOTIFICATION_ID, notification(profiles))
            connect(SelectionRequest(generation, profiles))
        } catch (_: Exception) {
            failSelection(generation, UiR.string.rusttier_consent_start_failed)
        } catch (_: LinkageError) {
            failSelection(generation, UiR.string.rusttier_consent_start_failed)
        }
    }

    private fun failSelection(generation: Long, reason: Int) {
        if (generation != latestSelectionGeneration) return
        val message = getString(reason)
        running?.stopError = message
        disconnect(generation)
        currentState.value = currentState.value.failedVpnStart(generation, message)
    }

    override fun onRevoke() {
        main.post { if (!destroyed) failSelection(++latestSelectionGeneration, UiR.string.rusttier_consent_revoked) }
    }

    override fun onDestroy() {
        destroyed = true
        pending = null
        running?.let {
            stop(it)
            val visible = currentState.value
            if (visible.status != "ERROR" &&
                (visible.selectionGeneration <= it.selection.generation || visible.selectedProfiles.isEmpty())
            ) {
                currentState.value = ConnectionState(
                    nodeId = visible.nodeId, selectionGeneration = visible.selectionGeneration,
                )
            }
        }
        running = null
        linkFingerprints.clear()
        AppBackend.speedControllerIfInitialized()?.reset()
        AppBackend.moonStore(this).clearProbes()
        worker.shutdown()
        if (observerRegistered) {
            connectivity.unregisterNetworkCallback(callback)
            unregisterReceiver(packageObserver)
        }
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

    internal fun socketAddresses(network: Network?): List<String> =
        network?.let(connectivity::getLinkProperties)?.linkAddresses.orEmpty()
            .mapNotNull { it.address.hostAddress?.substringBefore('%') }

    internal fun socketBound(owner: TunnelHost, network: Network?): Boolean {
        val previous = underlying
        underlying = network
        val queued = main.post {
            // The same Network object may be reused after stopping a session.
            val session = running
            if (!destroyed && session?.host === owner && !session.stopping && underlying == network) {
                network?.let(connectivity::getLinkProperties)?.let { properties ->
                    linkFingerprints[network] = properties.toFingerprint()
                }
                setUnderlyingNetworks(network?.let { arrayOf(it) })
            }
        }
        if (!queued) underlying = previous
        return queued
    }

    private fun connect(selection: SelectionRequest) {
        val current = running
        if (current != null) {
            // The Activity can already show the next selection while the native
            // session is stopping. Only the service owns the teardown state.
            if (current.stopping) {
                pending = selection
                return
            }
            current.selection = selection
            sendProfiles(current.id, selection)
            return
        }
        val id = NativeVpn.create(PeerSpeedResponderPreference.load(this))
        val moons = AppBackend.moonStore(this)
        val speeds = AppBackend.speedController(this)
        val names = AppBackend.peerNameStore(this)
        moons.clearProbes()
        val host = TunnelHost(this, onStatus = { state ->
            main.post {
                // Ignore results for an earlier selection and callbacks after revoke.
                val previous = currentState.value
                if (acceptsLiveCallback(id) &&
                    state.selectionGeneration == latestSelectionGeneration &&
                    previous.acceptsSnapshot(state)
                ) {
                    currentState.value = state.withVerifiedVpnInterface().withConnectionHistory(previous)
                }
            }
        }, onMoons = { status ->
            main.post {
                if (!acceptsLiveCallback(id)) return@post
                moons.receive(status)
                // Both confirmed and failed tokens leave the native work queue.
                updateMoons(moons.pendingJson())
            }
        }, onMoonProbe = { status ->
            main.post { if (acceptsLiveCallback(id)) moons.receiveProbe(status) }
        }, onPeerSpeed = { status ->
            main.post { if (running?.id == id) speeds.receive(status) }
        })
        running = Running(id, selection, host)
        NativeVpn.observePeers(id, peersObserved)
        activePeer = PeerSession(id, moons)
        updateMoons(moons.pendingJson())
        NativeVpn.updateMoonPreferences(id, moons.preferencesJson())
        NativeVpn.updatePeerNames(id, names.encoded())
        sendProfiles(id, selection)
        worker.execute {
            val home = File(noBackupFilesDir, "node").absolutePath
            val error = runCatching {
                NativeVpn.run(id, host, home)
            }.getOrElse { it.message ?: it.javaClass.simpleName }
            main.post { finished(id, error) }
        }
    }

    private fun sendProfiles(id: Long, selection: SelectionRequest) {
        val encoded = JSONObject()
            .put("generation", selection.generation)
            .put("profiles", JSONArray(selection.profiles.map { profile ->
                JSONObject().put("id", profile.id).put("flags", profile.flags)
            }))
        NativeVpn.updateProfiles(id, encoded.toString())
    }

    private fun stop(session: Running) {
        if (session.stopping) return
        session.stopping = true
        retirePeerSession(session.id, MoonEditFailure.Revoked)
        session.host.revoke()
        underlying = null
        AppBackend.speedControllerIfInitialized()?.reset()
        NativeVpn.stop(session.id)
    }

    private fun retirePeerSession(id: Long, reason: MoonEditFailure) {
        val current = activePeer?.takeIf { it.id == id } ?: return
        // Detach immediately. Edits made while the worker winds down belong
        // to the next session and must survive the old finished() callback.
        activePeer = null
        current.moons.markInterruptedEdits(reason)
    }

    private fun disconnect(generation: Long) {
        val current = running
        if (current != null && current.selection.generation > generation) return
        if (pending?.generation?.let { it <= generation } == true) pending = null
        val latest = generation == latestSelectionGeneration
        if (latest) {
            currentState.value = ConnectionState(
                status = if (current == null) "DISCONNECTED" else "DISCONNECTING",
                nodeId = currentState.value.nodeId,
                selectionGeneration = generation,
            )
        }
        if (current != null) {
            stop(current)
        } else if (latest) {
            stopSelfResult(lastStartId)
        }
    }

    private fun finished(id: Long, error: String?) {
        val current = running?.takeIf { it.id == id } ?: return
        current.host.revoke()
        underlying = null
        running = null
        linkFingerprints.clear()
        retirePeerSession(id, MoonEditFailure.Unconfirmed)
        AppBackend.speedControllerIfInitialized()?.reset()
        AppBackend.moonStore(this).clearProbes()
        val next = pending
        pending = null
        if (next?.generation == latestSelectionGeneration) {
            startSelection(next.generation, next.profiles.mapTo(linkedSetOf(), Profile::id))
            return
        }
        val visible = currentState.value
        if (visible.selectionGeneration <= current.selection.generation || visible.selectedProfiles.isEmpty()) {
            val terminalError = current.stopError ?: error?.takeUnless { current.stopping }
            currentState.value = if (terminalError == null) {
                ConnectionState(nodeId = visible.nodeId, selectionGeneration = visible.selectionGeneration)
            } else {
                ConnectionState(
                    profileId = current.selection.profiles.firstOrNull()?.id,
                    status = "ERROR", error = terminalError, selectionGeneration = visible.selectionGeneration,
                )
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelfResult(lastStartId)
        }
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
        private const val PROCESS = "process"
        private val processToken = UUID.randomUUID().toString()
        private const val PROFILES = "profiles"
        private const val GENERATION = "generation"
        private const val CONFIGURE = "org.rusttier.android.CONFIGURE"
        private const val DISCONNECT = "org.rusttier.android.DISCONNECT"
        private const val CHANNEL = "rusttier-vpn"
        private const val NOTIFICATION_ID = 42
        private val currentState = MutableStateFlow(ConnectionState())
        internal val connection = currentState.asStateFlow()
        private var activePeer: PeerSession? = null
        private val peerSession: Long? get() = activePeer?.id
        @get:androidx.annotation.VisibleForTesting
        internal val nativeSessionIdForTest: Long? get() = peerSession
        private var peersObserved = false
        private var latestSelectionGeneration = 0L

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

        internal fun requestPeerIps(peer: String, network: String): Boolean {
            val session = peerSession ?: return false
            val peerId = peer.toULongOrNull(16) ?: return false
            val networkId = network.toULongOrNull(16) ?: return false
            return NativeVpn.requestPeerIps(session, peerId.toLong(), networkId.toLong())
        }

        internal fun updateMoons(edits: String) {
            // Offline edits stay queued without a timeout until the next connect.
            val session = activePeer ?: return
            if (edits == session.submitted) return
            val pending = session.moons.markBatchSubmitted(edits) {
                // Startup may still be waiting for a transport when a token expires.
                if (activePeer === session) updateMoons(session.moons.pendingJson())
            }
            NativeVpn.updateMoons(session.id, pending)
            session.submitted = pending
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

        internal fun setPeerSpeedResponder(enabled: Boolean) {
            peerSession?.let { NativeVpn.setPeerSpeedResponder(it, enabled) }
        }

        internal fun checkPeerSpeedSupport(request: String): Boolean {
            val session = peerSession ?: return false
            NativeVpn.checkPeerSpeedSupport(session, request)
            return true
        }

        internal fun configure(context: Context, ids: Set<String>): Boolean {
            val generation = latestSelectionGeneration + 1
            val next = dispatchVpnSelection(
                currentState.value,
                ids,
                generation,
                context.getString(UiR.string.rusttier_consent_start_failed),
            ) {
                val intent = Intent(context, RustTierVpnService::class.java)
                    .putExtra(PROCESS, processToken)
                    .putExtra(GENERATION, generation)
                if (ids.isEmpty()) {
                    context.startService(intent.setAction(DISCONNECT)) != null
                } else {
                    intent.setAction(CONFIGURE).putStringArrayListExtra(PROFILES, ArrayList(ids))
                    if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent) != null
                    else context.startService(intent) != null
                }
            }
            val accepted = next.selectionGeneration == generation
            if (accepted) latestSelectionGeneration = generation
            currentState.value = next
            return accepted
        }

        internal fun disconnect(context: Context) {
            context.startService(Intent(context, RustTierVpnService::class.java).setAction(DISCONNECT))
        }
    }
}
