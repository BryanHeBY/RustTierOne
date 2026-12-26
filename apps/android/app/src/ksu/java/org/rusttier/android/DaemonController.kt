// Coordinate polling and typed management requests to the KernelSU Unix daemon.
package org.rusttier.android

import android.content.Context
import android.net.LocalSocket
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.ui.ConnectionState
import org.rusttier.android.ui.MoonEndpointRow
import org.rusttier.android.ui.PerAppRuntimeSummary
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardSummary
import org.rusttier.android.ui.Profile
import org.rusttier.android.ui.nodeId

internal data class DaemonLinkStatus(
    val connected: Boolean = false,
    val version: String? = null,
    val nodeId: String? = null,
    val peerUid: Int? = null,
    val error: String? = null,
    val testing: Boolean = false,
)

internal object DaemonController {
    private val main = Handler(Looper.getMainLooper())
    private val polls = CoalescingPoll(Executors.newSingleThreadExecutor())
    private val networkRevision = AtomicLong()
    private val pendingNetworks = AtomicReference<Set<String>?>(null)
    @Volatile private var networkError: String? = null
    private val actionExecutor = Executors.newSingleThreadExecutor()
    private val actionDispatcher = actionExecutor.asCoroutineDispatcher()
    private val speedExecutor = Executors.newSingleThreadExecutor()
    private val speedTasks = SpeedTaskCoordinator<LocalSocket>(speedExecutor)
    private val activeSupportToken = AtomicReference<String?>(null)
    private val portForwardingEtag = AtomicReference<String?>(null)

    private var appContext: Context? = null
    private var prefs: DaemonPrefs? = null
    private var visible = false
    @Volatile private var observePeers = false
    private var pollScheduled = false

    private val connectionState = MutableStateFlow(ConnectionState())
    val connection = connectionState.asStateFlow()

    private val profilesState = MutableStateFlow<List<Profile>>(emptyList())
    val profiles = profilesState.asStateFlow()

    private val responderState = MutableStateFlow(true)
    val responder = responderState.asStateFlow()

    private val linkState = MutableStateFlow(DaemonLinkStatus())
    val linkStatus = linkState.asStateFlow()

    private val perAppSummaryState = MutableStateFlow(
        PerAppRuntimeSummary(supported = false, liveAppliesImmediately = true),
    )
    val perAppSummary = perAppSummaryState.asStateFlow()

    private val portForwardingSummaryState = MutableStateFlow(
        PortForwardSummary(supported = false),
    )
    val portForwardingSummary = portForwardingSummaryState.asStateFlow()

    private val pollRunnable = object : Runnable {
        override fun run() {
            pollScheduled = false
            if (!visible) return
            pollOnce()
            scheduleNextPoll()
        }
    }

    fun init(context: Context) {
        if (appContext == null) {
            val app = context.applicationContext
            appContext = app
            prefs = DaemonPrefs(app)
        }
    }

    fun config(context: Context): DaemonConnectionConfig {
        init(context)
        return checkNotNull(prefs).load()
    }

    fun saveAndTest(context: Context, config: DaemonConnectionConfig) {
        init(context)
        val checked = runCatching { config.validate() }.getOrElse { error ->
            linkState.value = DaemonLinkStatus(error = error.message ?: error.javaClass.simpleName)
            return
        }
        checkNotNull(prefs).save(checked)
        linkState.value = linkState.value.copy(testing = true, error = null)
        actionExecutor.execute {
            val result = runCatching {
                val response = UnixDaemonClient.request(checked, "GET", "/status")
                check(response.statusCode == 200) { "HTTP ${response.statusCode}" }
                val json = JSONObject(response.body)
                DaemonLinkStatus(
                    connected = true,
                    version = json.optString("version").ifBlank { null },
                    nodeId = json.optString("address").ifBlank { null },
                    peerUid = response.peerUid,
                )
            }.getOrElse { error ->
                DaemonLinkStatus(error = error.message ?: error.javaClass.simpleName)
            }
            main.post {
                linkState.value = result
                if (result.connected && visible) pollOnce()
            }
        }
    }

    fun onForegroundChanged(context: Context, isVisible: Boolean, shouldObservePeers: Boolean) {
        init(context)
        val wasVisible = visible
        visible = isVisible
        observePeers = shouldObservePeers
        if (visible && !wasVisible) {
            pollOnce()
            scheduleNextPoll()
        } else if (visible && observePeers) {
            pollOnce()
        } else if (!visible) {
            main.removeCallbacks(pollRunnable)
            pollScheduled = false
        }
    }

    private fun scheduleNextPoll() {
        if (visible && !pollScheduled) {
            pollScheduled = true
            main.postDelayed(pollRunnable, POLL_INTERVAL_MS)
        }
    }

    fun pollOnce() {
        val context = appContext ?: return
        val store = prefs ?: return
        val cfg = store.load()
        val fetchPeers = observePeers
        polls.submit {
            val revision = networkRevision.get()
            try {
                val statusResp = UnixDaemonClient.request(cfg, "GET", "/status")
                check(statusResp.statusCode == 200) { "GET /status returned HTTP ${statusResp.statusCode}" }
                val statusJson = JSONObject(statusResp.body)

                val networksResp = UnixDaemonClient.request(cfg, "GET", "/network")
                check(networksResp.statusCode == 200) { "GET /network returned HTTP ${networksResp.statusCode}" }
                val networksJson = JSONArray(networksResp.body)

                val peersJson = if (fetchPeers) {
                    val peersResp = UnixDaemonClient.request(
                        cfg,
                        "GET",
                        "/peer?names=true&ips=true&speedTestNetworks=true",
                    )
                    if (peersResp.statusCode == 200) JSONArray(peersResp.body) else null
                } else null

                val moonsJson = if (fetchPeers) {
                    val moonsResp = UnixDaemonClient.request(cfg, "GET", "/moon/managed")
                    if (moonsResp.statusCode == 200) JSONArray(moonsResp.body) else null
                } else null

                val namesResp = UnixDaemonClient.request(cfg, "GET", "/config/peer-names")
                val namesJson = if (namesResp.statusCode == 200) JSONObject(namesResp.body) else null

                val responderResp = UnixDaemonClient.request(cfg, "GET", "/config/peer-speed-test-responder")
                val responderEnabled = if (responderResp.statusCode == 200) {
                    JSONObject(responderResp.body).optBoolean("enabled", true)
                } else null

                val capsResp = UnixDaemonClient.request(cfg, "GET", "/capabilities")
                val capsJson = if (capsResp.statusCode == 200) JSONObject(capsResp.body) else JSONObject()
                val perAppSupported = capsJson.optBoolean("perAppRouting", false)
                val perAppSummaryUpdate = if (perAppSupported) {
                    val perAppResp = UnixDaemonClient.request(cfg, "GET", "/config/per-app-routing")
                    if (perAppResp.statusCode == 200) {
                        DaemonMappers.mapPerAppStatus(JSONObject(perAppResp.body), supported = true)
                    } else {
                        PerAppRuntimeSummary(supported = false, liveAppliesImmediately = true)
                    }
                } else {
                    PerAppRuntimeSummary(supported = false, liveAppliesImmediately = true)
                }
                val portForwardSupported = capsJson.optBoolean("portForwarding", false)
                val portForwardSummaryUpdate = if (portForwardSupported) {
                    val pfResp = UnixDaemonClient.request(cfg, "GET", "/config/port-forwarding")
                    if (pfResp.statusCode == 200) {
                        DaemonMappers.mapPortForwardingStatus(JSONObject(pfResp.body), supported = true)
                    } else {
                        PortForwardSummary(supported = false)
                    }
                } else {
                    PortForwardSummary(supported = false)
                }

                val labels = store.loadLabels()
                main.post {
                    val (mappedProfiles, mappedState) = DaemonMappers.mapSnapshot(
                        statusJson, networksJson, peersJson, labels, connectionState.value,
                    )
                    if (revision == networkRevision.get() && pendingNetworks.get() == null) {
                        profilesState.value = mappedProfiles
                        connectionState.value = mappedState.copy(error = networkError)
                    }
                    linkState.value = DaemonLinkStatus(
                        connected = true,
                        version = statusJson.optString("version").ifBlank { null },
                        nodeId = statusJson.optString("address").ifBlank { null },
                        peerUid = statusResp.peerUid,
                    )
                    if (responderEnabled != null) responderState.value = responderEnabled
                    perAppSummaryState.value = perAppSummaryUpdate
                    portForwardingSummaryState.value = portForwardSummaryUpdate
                    if (moonsJson != null) {
                        val (moons, choices) = DaemonMappers.mapManagedMoons(moonsJson)
                        AppBackend.moonStore(context).applyDaemonSnapshot(moons, choices)
                    }
                    if (namesJson != null) {
                        AppBackend.peerNameStore(context).applyDaemonSnapshot(DaemonMappers.mapPeerNames(namesJson))
                    }
                }
            } catch (error: Exception) {
                val message = error.message ?: error.javaClass.simpleName
                main.post {
                    linkState.value = DaemonLinkStatus(error = message)
                    connectionState.value = connectionState.value.copy(error = message)
                }
            }
        }
    }

    private fun networkMutations(config: DaemonConnectionConfig) = NetworkMutations { method, path, body ->
        UnixDaemonClient.request(config, method, path, body)
    }

    fun configureNetworks(context: Context, ids: Set<String>) {
        init(context)
        val store = checkNotNull(prefs)
        val cfg = store.load()
        // Publish the requested selection now, so a second click builds on the first.
        val target = LinkedHashSet(ids)
        pendingNetworks.set(target)
        networkRevision.incrementAndGet()
        connectionState.value = connectionState.value.copy(selectedProfiles = target, error = null)
        actionExecutor.execute {
            val result = runCatching {
                networkMutations(cfg).configure(target) { pendingNetworks.get() === target && store.load() == cfg }
            }
            if (pendingNetworks.compareAndSet(target, null)) {
                networkError = result.exceptionOrNull()?.let { it.message ?: it.javaClass.simpleName }
                networkRevision.incrementAndGet()
                result.onFailure(::reportError)
                pollOnce()
            }
        }
    }

    fun saveProfile(context: Context, profile: Profile) {
        init(context)
        val store = checkNotNull(prefs)
        val cfg = store.load()
        val body = JSONObject()
            .put("allowManaged", profile.managed)
            .put("allowGlobal", profile.global)
            .put("allowDefault", profile.defaultRoute)
            .put("allowDNS", profile.dns)
            .toString()
        actionExecutor.execute {
            runCatching {
                val response = UnixDaemonClient.request(cfg, "POST", "/network/${profile.id}", body)
                check(response.statusCode in 200..299) { "POST /network/${profile.id} returned HTTP ${response.statusCode}" }
                store.saveLabel(profile.id, profile.title)
                networkRevision.incrementAndGet()
            }.onFailure { reportError(it) }
            pollOnce()
        }
    }

    suspend fun removeProfile(context: Context, id: String): Boolean {
        init(context)
        val store = checkNotNull(prefs)
        val cfg = store.load()
        return withContext(actionDispatcher) {
            val result = runCatching {
                check(store.load() == cfg) { "Daemon connection changed" }
                networkMutations(cfg).remove(id, store::removeLabel)
                networkRevision.incrementAndGet()
            }
            result.onFailure(::reportError)
            pollOnce()
            result.isSuccess
        }
    }

    fun addMoon(context: Context, id: String, seed: String?, name: String?, definition: String?) {
        init(context)
        val cfg = checkNotNull(prefs).load()
        val body = JSONObject().put("id", id)
        if (seed != null) body.put("seed", seed)
        if (!name.isNullOrBlank()) body.put("name", name)
        if (definition != null) body.put("definition", definition)
        actionExecutor.execute {
            runCatching {
                val response = UnixDaemonClient.request(cfg, "POST", "/moon/managed", body.toString())
                check(response.statusCode in 200..299) { "POST /moon/managed returned HTTP ${response.statusCode}" }
            }.onFailure { reportError(it) }
            pollOnce()
        }
    }

    fun removeMoon(context: Context, id: String) {
        init(context)
        val cfg = checkNotNull(prefs).load()
        actionExecutor.execute {
            runCatching {
                val response = UnixDaemonClient.request(cfg, "DELETE", "/moon/$id")
                check(response.statusCode in 200..299 || response.statusCode == 404) {
                    "DELETE /moon/$id returned HTTP ${response.statusCode}"
                }
            }.onFailure { reportError(it) }
            pollOnce()
        }
    }

    fun preferMoonEndpoint(context: Context, id: String, endpoint: MoonEndpointRow?) {
        init(context)
        val cfg = checkNotNull(prefs).load()
        actionExecutor.execute {
            runCatching {
                val response = if (endpoint == null) {
                    UnixDaemonClient.request(cfg, "DELETE", "/moon/$id/preference")
                } else {
                    val body = JSONObject()
                        .put("root", endpoint.root)
                        .put("endpoint", endpoint.url)
                        .toString()
                    UnixDaemonClient.request(cfg, "PUT", "/moon/$id/preference", body)
                }
                check(response.statusCode in 200..299) { "Moon preference update returned HTTP ${response.statusCode}" }
            }.onFailure { reportError(it) }
            pollOnce()
        }
    }

    fun probeMoon(context: Context, id: String, endpoint: MoonEndpointRow?): Boolean {
        init(context)
        val cfg = checkNotNull(prefs).load()
        val revision = AppBackend.moonStore(context).view.value.find { it.id == id }?.revision
        val body = JSONObject().apply {
            if (endpoint != null) {
                put("root", endpoint.root)
                put("endpoint", endpoint.url)
            }
        }.toString()
        actionExecutor.execute {
            val mapped = runCatching {
                val response = UnixDaemonClient.request(cfg, "POST", "/moon/$id/probe", body, timeoutMs = 15_000)
                check(response.statusCode in 200..299) { "HTTP ${response.statusCode}" }
                DaemonMappers.mapMoonProbeResponse(id, revision, JSONArray(response.body))
            }.getOrElse {
                JSONObject().put("id", id).put("revision", revision ?: JSONObject.NULL)
                    .put("unavailable", true).put("results", JSONArray()).toString()
            }
            main.post { AppBackend.moonStore(context).receiveProbe(mapped) }
        }
        return true
    }

    fun requestPeerIps(context: Context, peer: String, network: String) {
        init(context)
        val peerId = nodeId(peer) ?: return
        val networkId = network.trim().lowercase().takeIf(Profile::validId) ?: return
        val cfg = checkNotNull(prefs).load()
        actionExecutor.execute {
            runCatching {
                val body = JSONObject().put("networkId", networkId).toString()
                val response = UnixDaemonClient.request(cfg, "POST", "/peer/$peerId/network-ips", body)
                if (response.statusCode !in 200..299 && response.statusCode != 404 && response.statusCode != 405) {
                    error("POST /peer/$peerId/network-ips returned HTTP ${response.statusCode}")
                }
            }.onFailure { reportError(it) }
            pollOnce()
            main.postDelayed({
                if (visible && observePeers) pollOnce()
            }, 400L)
        }
    }

    fun savePeerName(context: Context, peer: String?, name: String?) {
        init(context)
        val cfg = checkNotNull(prefs).load()
        val body = if (peer == null) {
            JSONObject().put("kind", "displayName").put("name", name ?: JSONObject.NULL)
        } else {
            JSONObject().put("kind", "peerAlias").put("id", peer).put("name", name ?: JSONObject.NULL)
        }.toString()
        actionExecutor.execute {
            runCatching {
                val response = UnixDaemonClient.request(cfg, "PATCH", "/config/peer-names", body)
                check(response.statusCode in 200..299) { "PATCH /config/peer-names returned HTTP ${response.statusCode}" }
            }.onFailure { reportError(it) }
            pollOnce()
        }
    }

    fun setPeerSpeedResponder(context: Context, enabled: Boolean) {
        init(context)
        val cfg = checkNotNull(prefs).load()
        responderState.value = enabled
        actionExecutor.execute {
            runCatching {
                val body = JSONObject().put("enabled", enabled).toString()
                val response = UnixDaemonClient.request(cfg, "PATCH", "/config/peer-speed-test-responder", body)
                check(response.statusCode in 200..299) { "PATCH responder returned HTTP ${response.statusCode}" }
            }.onFailure { reportError(it) }
            pollOnce()
        }
    }

    fun checkPeerSpeedSupport(context: Context?, requestJson: String): Boolean {
        if (context != null) init(context)
        val cfg = prefs?.load() ?: return false
        val request = runCatching { JSONObject(requestJson) }.getOrNull() ?: return false
        val peer = request.optString("peer")
        val network = request.optString("network")
        val token = request.optString("token")
        if (peer.isBlank() || network.isBlank() || token.isBlank()) return false
        activeSupportToken.set(token)
        actionExecutor.execute {
            if (activeSupportToken.get() != token) return@execute
            val mapped = runCatching {
                val body = JSONObject().put("networkId", network).toString()
                val response = UnixDaemonClient.request(cfg, "POST", "/peer/$peer/speed-test/support", body, timeoutMs = 10_000)
                check(response.statusCode in 200..299) { "HTTP ${response.statusCode}" }
                DaemonMappers.mapSpeedSupport(token, JSONObject(response.body))
            }.getOrElse {
                JSONObject().put("kind", "support").put("token", token).put("supported", false).toString()
            }
            main.post {
                if (activeSupportToken.get() == token) {
                    activeSupportToken.set(null)
                    AppBackend.speedController(checkNotNull(appContext)).receiveSupport(JSONObject(mapped))
                }
            }
        }
        return true
    }

    fun cancelPeerSpeedSupport() {
        activeSupportToken.set(null)
    }

    fun startPeerSpeedTest(context: Context, requestJson: String): Boolean {
        init(context)
        val cfg = checkNotNull(prefs).load()
        val request = runCatching { JSONObject(requestJson) }.getOrNull() ?: return false
        val token = request.optString("token").ifBlank { return false }
        val (path, payload) = DaemonMappers.mapMeasurementRequest(request) ?: return false
        val moonTcp = request.optJSONObject("moon")?.optString("endpoint")?.startsWith("tcp://", true) == true
        speedTasks.start(token) { isCurrent, onSocketOpened ->
            var sawResult = false
            runCatching {
                UnixDaemonClient.streamNdjson(
                    config = cfg,
                    path = path,
                    body = payload.toString(),
                    onSocketOpened = onSocketOpened,
                    onLine = { line ->
                        if (!isCurrent()) return@streamNdjson false
                        val mapped = DaemonMappers.mapMeasurementFrame(token, line, moonTcp) ?: return@streamNdjson true
                        if (JSONObject(mapped).optString("kind") == "result") sawResult = true
                        main.post { AppBackend.speedController(context).receive(mapped) }
                        !sawResult
                    },
                )
            }.onFailure {
                if (isCurrent() && !sawResult) {
                    val failure = JSONObject().put("kind", "result").put("token", token).put("error", "service").toString()
                    sawResult = true
                    main.post { AppBackend.speedController(context).receive(failure) }
                }
            }
            if (isCurrent() && !sawResult) {
                val failure = JSONObject().put("kind", "result").put("token", token).put("error", "service").toString()
                main.post { AppBackend.speedController(context).receive(failure) }
            }
        }
        return true
    }

    fun cancelPeerSpeedTest() {
        speedTasks.cancel()
    }

    suspend fun loadPerAppSummary(context: Context): PerAppRuntimeSummary {
        init(context)
        val cfg = checkNotNull(prefs).load()
        return withContext(Dispatchers.IO) {
            val response = runCatching {
                UnixDaemonClient.request(cfg, "GET", "/config/per-app-routing")
            }.getOrNull()
            val mapped = when {
                response == null -> PerAppRuntimeSummary(
                    supported = false,
                    liveAppliesImmediately = true,
                    lastError = "Daemon unavailable",
                )
                response.statusCode == 200 ->
                    DaemonMappers.mapPerAppStatus(JSONObject(response.body), supported = true)
                response.statusCode == 404 || response.statusCode == 501 ->
                    PerAppRuntimeSummary(supported = false, liveAppliesImmediately = true)
                else -> PerAppRuntimeSummary(
                    supported = false,
                    liveAppliesImmediately = true,
                    lastError = "HTTP ${response.statusCode}",
                )
            }
            main.post { perAppSummaryState.value = mapped }
            mapped
        }
    }

    suspend fun savePerAppPolicy(
        context: Context,
        policy: PerAppPolicy,
    ): Result<PerAppRuntimeSummary> {
        init(context)
        val cfg = checkNotNull(prefs).load()
        return withContext(Dispatchers.IO) {
            runCatching {
                val payload = policy.normalized().toJson().toString()
                val response = UnixDaemonClient.request(cfg, "PUT", "/config/per-app-routing", payload)
                check(response.statusCode in 200..299) {
                    "PUT /config/per-app-routing returned HTTP ${response.statusCode}"
                }
                val mapped = DaemonMappers.mapPerAppStatus(JSONObject(response.body), supported = true)
                main.post { perAppSummaryState.value = mapped }
                mapped
            }
        }
    }

    suspend fun loadPortForwardingSummary(context: Context): PortForwardSummary {
        init(context)
        val cfg = checkNotNull(prefs).load()
        return withContext(Dispatchers.IO) {
            val response = runCatching {
                UnixDaemonClient.request(cfg, "GET", "/config/port-forwarding")
            }.getOrNull()
            val mapped = when {
                response == null -> PortForwardSummary(
                    supported = false,
                    lastError = "Daemon unavailable",
                )
                response.statusCode == 200 -> {
                    portForwardingEtag.set(response.headers["etag"])
                    DaemonMappers.mapPortForwardingStatus(JSONObject(response.body), supported = true)
                }
                response.statusCode == 404 || response.statusCode == 501 ->
                    PortForwardSummary(supported = false)
                else -> PortForwardSummary(
                    supported = false,
                    lastError = "HTTP ${response.statusCode}",
                )
            }
            main.post { portForwardingSummaryState.value = mapped }
            mapped
        }
    }

    suspend fun savePortForwardingConfig(
        context: Context,
        config: PortForwardConfig,
    ): Result<PortForwardSummary> {
        init(context)
        val cfg = checkNotNull(prefs).load()
        return withContext(Dispatchers.IO) {
            runCatching {
                val payload = DaemonMappers.encodePortForwardingConfig(config).toString()
                val headers = portForwardingEtag.get()?.let { mapOf("If-Match" to it) }.orEmpty()
                val response = UnixDaemonClient.request(
                    cfg,
                    "PUT",
                    "/config/port-forwarding",
                    payload,
                    extraHeaders = headers,
                )
                if (response.statusCode == 409) {
                    runCatching {
                        val refreshed = UnixDaemonClient.request(cfg, "GET", "/config/port-forwarding")
                        if (refreshed.statusCode == 200) {
                            portForwardingEtag.set(refreshed.headers["etag"])
                            val latest = DaemonMappers.mapPortForwardingStatus(
                                JSONObject(refreshed.body),
                                supported = true,
                            )
                            main.post { portForwardingSummaryState.value = latest }
                        }
                    }
                }
                if (response.statusCode !in 200..299) {
                    val detail = runCatching { JSONObject(response.body).optString("error") }
                        .getOrNull()
                        ?.takeIf(String::isNotBlank)
                    error(detail ?: "HTTP ${response.statusCode}")
                }
                portForwardingEtag.set(response.headers["etag"])
                val mapped = DaemonMappers.mapPortForwardingStatus(JSONObject(response.body), supported = true)
                main.post { portForwardingSummaryState.value = mapped }
                mapped
            }
        }
    }

    private fun reportError(error: Throwable) {
        val message = error.message ?: error.javaClass.simpleName
        main.post {
            connectionState.value = connectionState.value.copy(error = message)
        }
    }

    private const val POLL_INTERVAL_MS = 1_500L
}
