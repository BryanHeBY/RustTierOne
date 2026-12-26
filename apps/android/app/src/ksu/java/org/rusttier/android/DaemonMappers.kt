// Translate rusttier-daemon HTTP/NDJSON responses into shared Android UI models.
package org.rusttier.android

import org.json.JSONArray
import org.json.JSONObject
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.ui.ConnectionState
import org.rusttier.android.ui.MoonEndpointRow
import org.rusttier.android.ui.MoonEntry
import org.rusttier.android.ui.MoonRoot
import org.rusttier.android.ui.Peer
import org.rusttier.android.ui.PeerIp
import org.rusttier.android.ui.PeerObservation
import org.rusttier.android.ui.PeerObservationStatus
import org.rusttier.android.ui.PeerNameSettings
import org.rusttier.android.ui.PerAppRuntimeSummary
import org.rusttier.android.ui.PortForwardActiveStatus
import org.rusttier.android.ui.PortForwardBoundEndpoint
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardPhase
import org.rusttier.android.ui.PortForwardProtocol
import org.rusttier.android.ui.PortForwardRule
import org.rusttier.android.ui.PortForwardSummary
import org.rusttier.android.ui.Profile
import org.rusttier.android.ui.moonId
import org.rusttier.android.ui.nodeId

/** null means observing was not requested. A failed read is always explicit. */
internal data class DaemonPeerRead(val observation: PeerObservation, val peers: List<Peer> = emptyList())

internal object DaemonMappers {
    fun readPeers(fetch: () -> DaemonHttpResponse): DaemonPeerRead = try {
        val response = fetch()
        when (response.statusCode) {
            200 -> {
                val rows = JSONArray(response.body)
                val peers = mapPeers(rows)
                // Do not turn a malformed response into "no peers" or crash LazyColumn on duplicate keys.
                check(peers.size == rows.length() && peers.distinctBy(Peer::id).size == peers.size)
                DaemonPeerRead(PeerObservation.success(peers), peers)
            }
            404, 405, 501 -> DaemonPeerRead(PeerObservation(PeerObservationStatus.Unsupported))
            else -> DaemonPeerRead(PeerObservation(PeerObservationStatus.Failed))
        }
    } catch (_: Exception) {
        DaemonPeerRead(PeerObservation(PeerObservationStatus.Failed))
    }

    fun mapSnapshot(
        statusJson: JSONObject,
        networksJson: JSONArray,
        peerRead: DaemonPeerRead?,
        labels: Map<String, String>,
        previous: ConnectionState,
        capabilities: JSONObject = JSONObject(),
    ): Pair<List<Profile>, ConnectionState> {
        val nodeId = statusJson.optString("address").ifBlank { null }
        val nodeOnline = statusJson.optBoolean("online", false)
        val profiles = ArrayList<Profile>(networksJson.length())
        val selected = LinkedHashSet<String>()
        val states = LinkedHashMap<String, ConnectionState>()
        val addresses = ArrayList<String>()

        for (index in 0 until networksJson.length()) {
            val item = networksJson.optJSONObject(index) ?: continue
            val id = item.optString("id").lowercase()
            if (!Profile.validId(id)) continue
            val enabled = item.optBoolean("enabled", true)
            val rawStatus = item.optString("status", "UNKNOWN")
            val mappedStatus = if (!enabled || rawStatus == "PAUSED") "DISCONNECTED" else rawStatus
            val device = item.optString("portDeviceName", "-")
            val interfaceReady = device.isNotBlank() && device != "-"
            val networkAddresses = item.optJSONArray("assignedAddresses").strings()
            val name = item.optString("name").ifBlank { null }
            val authUrl = item.optString("authenticationURL").ifBlank { null }
            val ssoEnabled = item.optBoolean("ssoEnabled", false)
            val prevProfile = previous.profiles[id]
            val profileState = ConnectionState(
                profileId = id,
                status = mappedStatus,
                nodeId = nodeId,
                interfaceReady = interfaceReady,
                online = nodeOnline,
                hasConnected = enabled && (prevProfile?.hasConnected == true ||
                    (mappedStatus == "OK" && interfaceReady && nodeOnline)),
                networkName = name,
                authUrl = authUrl,
                hostedOidcRequired = ssoEnabled && mappedStatus == "AUTHENTICATION_REQUIRED" && authUrl == null,
                addresses = networkAddresses,
            )
            states[id] = profileState
            if (enabled) {
                selected.add(id)
                addresses.addAll(networkAddresses)
            }
            profiles.add(
                Profile(
                    id = id,
                    title = labels[id].orEmpty(),
                    managed = item.optBoolean("allowManaged", true),
                    global = item.optBoolean("allowGlobal", false),
                    defaultRoute = item.optBoolean("allowDefault", false),
                    dns = item.optBoolean("allowDNS", false),
                    revision = daemonProfileRevision(item.opt("profileRevision")),
                )
            )
        }

        val prior = previous.takeIf { nodeId != null && it.nodeId == nodeId }
        val observation = when {
            peerRead == null -> prior?.peerObservation ?: PeerObservation(PeerObservationStatus.Loading)
            peerRead.observation.status == PeerObservationStatus.Failed ->
                PeerObservation(PeerObservationStatus.Failed, prior?.peerObservation?.updatedAtMillis)
            else -> peerRead.observation
        }.copy(
            supportsIpRequest = capabilities.optBoolean("peerNetworkIps", true),
            supportsSpeedTest = capabilities.optBoolean("peerSpeedTest", true),
        )
        val peers = when {
            peerRead == null || observation.status == PeerObservationStatus.Failed -> prior?.peers.orEmpty()
            else -> peerRead.peers
        }
        val primary = selected.mapNotNull(states::get).firstOrNull { it.interfaceReady }
            ?: selected.mapNotNull(states::get).firstOrNull()
        val combined = ConnectionState(
            profileId = primary?.profileId,
            status = primary?.status ?: "DISCONNECTED",
            nodeId = nodeId,
            interfaceReady = primary?.interfaceReady == true,
            online = nodeOnline,
            hasConnected = primary?.hasConnected == true,
            networkName = primary?.networkName,
            authUrl = primary?.authUrl,
            hostedOidcRequired = primary?.hostedOidcRequired == true,
            addresses = addresses,
            peersObserved = observation.current,
            peerObservation = observation,
            peers = peers,
            selectedProfiles = selected,
            profiles = states,
        )
        return profiles to combined
    }

    fun mapPeers(peersJson: JSONArray): List<Peer> {
        val result = ArrayList<Peer>(peersJson.length())
        for (index in 0 until peersJson.length()) {
            val item = peersJson.optJSONObject(index) ?: continue
            val id = item.optString("address").lowercase()
            if (id.isBlank()) continue
            val paths = item.optJSONArray("paths").objects()
            val direct = paths.any {
                it.optBoolean("active") && it.optBoolean("preferred") && !it.optBoolean("expired")
            }
            val latency = item.optInt("latency", -1).takeIf { it >= 0 }
            val networkIps = item.optJSONArray("networkIps").objects().mapNotNull { entry ->
                val netId = entry.optString("networkId").lowercase().ifBlank { return@mapNotNull null }
                val address = entry.optString("address").ifBlank { return@mapNotNull null }
                PeerIp(netId, address)
            }
            result.add(
                Peer(
                    id = id,
                    name = item.optString("displayName").ifBlank { null },
                    role = item.optString("role", ""),
                    direct = direct,
                    latency = latency,
                    networkIps = networkIps,
                    speedTestNetworks = item.optJSONArray("speedTestNetworks").strings().map(String::lowercase),
                )
            )
        }
        return result
    }

    fun mapManagedMoons(moonsJson: JSONArray): Pair<List<MoonEntry>, Map<String, MoonEndpointRow>> {
        val entries = ArrayList<MoonEntry>(moonsJson.length())
        val choices = LinkedHashMap<String, MoonEndpointRow>()
        for (index in 0 until moonsJson.length()) {
            val item = moonsJson.optJSONObject(index) ?: continue
            val id = moonId(item.optString("id")) ?: continue
            val extended = item.optJSONObject("rusttierEndpoints")
            val roots = item.optJSONArray("roots").objects().mapNotNull { root ->
                val rootId = nodeId(root.optString("identity").substringBefore(':')) ?: return@mapNotNull null
                val merged = LinkedHashSet<String>()
                root.optJSONArray("stableEndpoints").strings().forEach { endpoint ->
                    stableEndpointToUrl(endpoint)?.let(merged::add)
                }
                extended?.optJSONArray(rootId)?.strings()?.forEach(merged::add)
                MoonRoot(rootId, merged.toList())
            }
            val pref = item.optJSONObject("endpointPreference")?.let { value ->
                val root = nodeId(value.optString("root"))
                val endpoint = value.optString("endpoint").ifBlank { null }
                if (root != null && endpoint != null) MoonEndpointRow(root, endpoint) else null
            }
            if (pref != null) choices[id] = pref
            val revision = if (item.has("timestamp") && !item.isNull("timestamp")) item.optLong("timestamp") else null
            entries.add(
                MoonEntry(
                    id = id,
                    seed = item.optionalString("seed"),
                    name = item.optString("name", ""),
                    waiting = item.optBoolean("waiting", false),
                    direct = item.optBoolean("directRootPath", false),
                    roots = roots,
                    revision = revision,
                    preferred = pref,
                )
            )
        }
        return entries to choices
    }

    fun mapMoonProbeResponse(moonId: String, revision: Long?, results: JSONArray): String {
        val rows = JSONArray()
        for (index in 0 until results.length()) {
            val item = results.optJSONObject(index) ?: continue
            val row = JSONObject()
                .put("root", item.optString("root"))
                .put("endpoint", item.optString("endpoint"))
                .put("outcome", item.optString("outcome"))
            if (!item.isNull("address")) row.put("address", item.optString("address"))
            if (!item.isNull("elapsedMs")) row.put("elapsedMs", item.optLong("elapsedMs"))
            rows.put(row)
        }
        return JSONObject()
            .put("id", moonId)
            .put("revision", revision ?: JSONObject.NULL)
            .put("unavailable", false)
            .put("results", rows)
            .toString()
    }

    fun mapPeerNames(json: JSONObject): PeerNameSettings {
        val display = if (json.isNull("displayName")) null else json.optString("displayName").ifBlank { null }
        val aliasesObj = json.optJSONObject("peerAliases") ?: JSONObject()
        val aliases = aliasesObj.keys().asSequence().associateWith { aliasesObj.optString(it) }
        return PeerNameSettings(display, aliases)
    }

    fun mapPerAppStatus(json: JSONObject, supported: Boolean = true): PerAppRuntimeSummary {
        val policy = PerAppPolicy.fromJson(json)
        val active = json.optJSONObject("active") ?: JSONObject()
        return PerAppRuntimeSummary(
            policy = policy,
            supported = supported,
            enforced = active.optBoolean("enforced", false),
            liveAppliesImmediately = true,
            resolvedPackages = active.optInt("resolvedPackages", 0),
            unresolvedPackages = active.optJSONArray("unresolvedPackages").strings(),
            sharedUidPackages = active.optJSONArray("sharedUidPackages").strings(),
            ruleCount = active.optInt("ruleCount", 0),
            lastError = active.optionalString("lastError"),
        )
    }

    fun mapPortForwardingStatus(json: JSONObject, supported: Boolean = true): PortForwardSummary {
        val rulesJson = json.optJSONArray("rules") ?: JSONArray()
        val rules = ArrayList<PortForwardRule>(rulesJson.length())
        for (index in 0 until rulesJson.length()) {
            val item = rulesJson.optJSONObject(index) ?: continue
            val proto = PortForwardProtocol.fromKey(item.optString("protocol")) ?: PortForwardProtocol.Tcp
            val listenPort = item.optInt("listenPort", 0)
            val listenEnd = if (item.has("listenPortEnd") && !item.isNull("listenPortEnd")) {
                item.optInt("listenPortEnd").takeIf { it > 0 && it != listenPort }
            } else null
            val targetAddress = item.optString("targetAddress", PortForwardRule.DEFAULT_TARGET_ADDRESS)
            val targetPort = item.optInt("targetPort", 0)
            if (listenPort <= 0 || targetPort <= 0) continue
            rules.add(
                PortForwardRule(
                    protocol = proto,
                    listenPort = listenPort,
                    listenPortEnd = listenEnd,
                    targetAddress = targetAddress,
                    targetPort = targetPort,
                    enabled = item.optBoolean("enabled", true),
                    label = item.optString("label", ""),
                ),
            )
        }
        val activeJson = json.optJSONObject("active") ?: JSONObject()
        val endpoints = activeJson.optJSONArray("boundEndpoints").objects().mapNotNull { ep ->
            val iface = ep.optString("interface").ifBlank { return@mapNotNull null }
            val address = ep.optString("address").ifBlank { return@mapNotNull null }
            PortForwardBoundEndpoint(iface, address)
        }
        // The daemon waits for listener termination before returning a disabled
        // status. A partial response or an old live count cannot confirm it.
        val enabled = json.opt("enabled") as? Boolean
        val listeners = activeJson.opt("activeListeners") as? Int
        val phase = when {
            !supported || enabled == null -> PortForwardPhase.Unavailable
            !enabled && (activeJson.opt("active") != false || listeners != 0 || endpoints.isNotEmpty()) ->
                PortForwardPhase.Stopping
            else -> null
        }
        return PortForwardSummary(
            config = PortForwardConfig(
                enabled = enabled == true,
                allowedSources = json.optJSONArray("allowedSources").strings(),
                rules = rules,
            ),
            supported = supported,
            active = PortForwardActiveStatus(
                active = activeJson.optBoolean("active", false),
                activeListeners = listeners?.coerceAtLeast(0) ?: 0,
                phase = phase,
                boundEndpoints = endpoints,
                ruleErrors = activeJson.optJSONArray("ruleErrors").strings(),
                warnings = activeJson.optJSONArray("warnings").strings(),
                lastError = activeJson.optionalString("lastError"),
            ),
            lastError = activeJson.optionalString("lastError"),
        )
    }

    fun encodePortForwardingConfig(config: PortForwardConfig): JSONObject {
        val rules = JSONArray()
        for (rule in config.rules) {
            val clean = rule.normalized()
            val item = JSONObject()
                .put("protocol", clean.protocol.key)
                .put("listenPort", clean.listenPort)
                .put("targetAddress", clean.targetAddress)
                .put("targetPort", clean.targetPort)
                .put("enabled", clean.enabled)
            clean.listenPortEnd?.let { item.put("listenPortEnd", it) }
            if (clean.label.isNotEmpty()) item.put("label", clean.label)
            rules.put(item)
        }
        val out = JSONObject()
            .put("enabled", config.enabled)
            .put("rules", rules)
        require(config.allowedSources.none(String::isBlank)) { "Blank port forwarding source" }
        out.put("allowedSources", JSONArray(config.allowedSources))
        return out
    }

    fun mapSpeedSupport(token: String, reply: JSONObject): String {
        val out = JSONObject().put("kind", "support").put("token", token)
        when (reply.optString("status")) {
            "confirmed" -> out.put("supported", true).put("moonEndpoint", reply.optBoolean("moonEndpoint", false))
            "unauthorized", "shared-network-required" -> out.put("supported", false).put("error", "unauthorized")
            "busy" -> out.put("supported", false).put("error", "busy")
            "unconfirmed" -> out.put("supported", false)
            "unsupported" -> out.put("supported", false).put("error", "unsupported")
            else -> out.put("supported", false).put("error", "service")
        }
        return out.toString()
    }

    fun mapMeasurementRequest(request: JSONObject): Pair<String, JSONObject>? {
        val peer = request.optString("peer")
        val network = request.optString("network")
        val seconds = request.optInt("seconds", 2).coerceIn(1, 10)
        val options = JSONObject()
            .put("networkId", network)
            .put("durationMs", seconds * 1000)
        val moon = request.optJSONObject("moon")
        return if (moon != null) {
            val world = moon.optString("world")
            val endpoint = moon.optString("endpoint")
            val root = moon.optString("root").ifBlank {
                // Fallback when PeerSpeedTests omits root; PeerSpeedDialog embeds root in target.
                return null
            }
            if (world.isBlank() || endpoint.isBlank()) return null
            val moonReq = JSONObject()
                .put("root", root)
                .put("endpoint", endpoint)
                .put("options", options)
            if (!moon.isNull("observedAddress")) {
                val addr = moon.optString("observedAddress")
                if (addr.isNotBlank()) moonReq.put("address", addr)
            }
            "/moon/$world/measurement" to JSONObject().put("mode", "both").put("request", moonReq)
        } else {
            if (peer.isBlank()) return null
            "/peer/$peer/measurement" to JSONObject().put("mode", "both").put("request", options)
        }
    }

    fun mapMeasurementFrame(token: String, line: String, moonTcp: Boolean = false): String? {
        val frame = runCatching { JSONObject(line) }.getOrNull() ?: return null
        return when (frame.optString("event")) {
            "progress" -> {
                val sample = frame.optJSONObject("sample") ?: return null
                val out = JSONObject()
                    .put("kind", "progress")
                    .put("token", token)
                    .put("phase", sample.optString("phase"))
                    .put("elapsedMs", sample.optDouble("elapsedMs", 0.0).toLong())
                if (!sample.isNull("bitsPerSecond")) {
                    out.put("mbps", sample.optDouble("bitsPerSecond") / 1_000_000.0)
                }
                if (!sample.isNull("rttMs")) out.put("latencyMs", sample.optDouble("rttMs"))
                if (!sample.isNull("loadedLatencyMs")) out.put("loadedLatencyMs", sample.optDouble("loadedLatencyMs"))
                if (!sample.isNull("jitterMs")) out.put("jitterMs", sample.optDouble("jitterMs"))
                out.toString()
            }
            "result" -> {
                val reply = frame.optJSONObject("reply") ?: return null
                val out = JSONObject().put("kind", "result").put("token", token)
                when (val outcome = reply.optString("outcome")) {
                    "complete" -> {
                        val report = reply.optJSONObject("report") ?: return out.put("error", "service").toString()
                        val upload = report.optJSONObject("upload")
                        val download = report.optJSONObject("download")
                        if (upload == null || download == null) {
                            return out.put("error", "measurement-unconfirmed").toString()
                        }
                        out.put("uploadMbps", upload.optDouble("bitsPerSecond") / 1_000_000.0)
                        out.put("downloadMbps", download.optDouble("bitsPerSecond") / 1_000_000.0)
                        out.put("uploadDurationMs", upload.optDouble("durationMs"))
                        out.put("downloadDurationMs", download.optDouble("durationMs"))
                        copyOptionalLong(upload, "bytesSent", out, "uploadBytesSent")
                        copyOptionalLong(upload, "bytesReceived", out, "uploadBytesReceived")
                        copyOptionalLong(download, "bytesSent", out, "downloadBytesSent", moonTcp)
                        copyOptionalLong(download, "bytesReceived", out, "downloadBytesReceived")
                        out.put("latencyMs", report.optDouble("rttMs"))
                        if (!report.isNull("jitterMs")) out.put("jitterMs", report.optDouble("jitterMs"))
                        report.optJSONObject("moonEndpoint")?.optString("address")?.takeIf(String::isNotBlank)?.let {
                            out.put("address", it)
                        }
                    }
                    else -> {
                        val error = when (outcome) {
                            "timed-out" -> "timeout"
                            "unauthorized" -> "unauthorized"
                            "busy" -> "busy"
                            "cancelled" -> "cancelled"
                            "measurement-unconfirmed" -> "measurement-unconfirmed"
                            else -> "unavailable"
                        }
                        out.put("error", error)
                        if (error == "timeout" || error == "measurement-unconfirmed") {
                            frame.optJSONObject("confirmed")?.let { confirmed ->
                                confirmed.optJSONObject("download")?.let { download ->
                                    if (!download.isNull("bitsPerSecond")) {
                                        out.put("confirmedDownloadMbps", download.optDouble("bitsPerSecond") / 1_000_000.0)
                                    }
                                    copyOptionalLong(download, "bytesSent", out, "downloadBytesSent", moonTcp)
                                    copyOptionalLong(download, "bytesReceived", out, "downloadBytesReceived")
                                    if (!download.isNull("durationMs")) {
                                        out.put("downloadDurationMs", download.optDouble("durationMs"))
                                    }
                                }
                                if (error == "timeout") {
                                    confirmed.optJSONObject("upload")?.let { upload ->
                                        if (!upload.isNull("bitsPerSecond")) {
                                            out.put("confirmedUploadMbps", upload.optDouble("bitsPerSecond") / 1_000_000.0)
                                        }
                                        copyOptionalLong(upload, "bytesSent", out, "uploadBytesSent")
                                        copyOptionalLong(upload, "bytesReceived", out, "uploadBytesReceived")
                                        if (!upload.isNull("durationMs")) {
                                            out.put("uploadDurationMs", upload.optDouble("durationMs"))
                                        }
                                    }
                                    if (!confirmed.isNull("rttMs")) {
                                        out.put("confirmedLatencyMs", confirmed.optDouble("rttMs"))
                                    }
                                    if (!confirmed.isNull("jitterMs")) {
                                        out.put("confirmedJitterMs", confirmed.optDouble("jitterMs"))
                                    }
                                }
                            }
                        }
                    }
                }
                out.toString()
            }
            "error" -> JSONObject().put("kind", "result").put("token", token).put("error", "service").toString()
            else -> null
        }
    }

    internal fun stableEndpointToUrl(endpoint: String): String? {
        val slash = endpoint.lastIndexOf('/')
        if (slash <= 0 || slash == endpoint.lastIndex) return null
        val host = endpoint.substring(0, slash)
        val port = endpoint.substring(slash + 1)
        if (port.toIntOrNull() !in 1..65535) return null
        val formattedHost = if (':' in host && !host.startsWith('[')) "[$host]" else host
        return "udp://$formattedHost:$port"
    }

    private fun copyOptionalLong(
        from: JSONObject,
        fromKey: String,
        to: JSONObject,
        toKey: String,
        moonTcpDownload: Boolean = false,
    ) {
        val value = (from.opt(fromKey) as? Number)?.toLong() ?: return
        if (value < 0) return
        if (fromKey == "bytesSent") {
            // Older Moon TCP receiver-only windows used 0 as "sender not measured".
            if (from.opt("bytesSentKnown") == false) return
            if (moonTcpDownload && value == 0L && from.opt("bytesSentKnown") != true) return
        }
        to.put(toKey, value)
    }

    private fun JSONArray?.objects(): List<JSONObject> =
        if (this == null) emptyList() else (0 until length()).mapNotNull(::optJSONObject)

    private fun JSONArray?.strings(): List<String> =
        if (this == null) emptyList() else (0 until length()).mapNotNull { optString(it).takeIf(String::isNotBlank) }

    private fun JSONObject.optionalString(key: String): String? =
        if (isNull(key)) null else optString(key).takeIf(String::isNotBlank)
}
