// Translate rusttier-daemon HTTP/NDJSON responses into shared Android UI models.
package org.rusttier.android

import org.json.JSONArray
import org.json.JSONObject
import org.rusttier.android.perapp.PerAppPolicy

internal object DaemonMappers {
    fun mapSnapshot(
        statusJson: JSONObject,
        networksJson: JSONArray,
        peersJson: JSONArray?,
        labels: Map<String, String>,
        previous: ConnectionState,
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
                )
            )
        }

        val peers = if (peersJson != null) mapPeers(peersJson) else previous.peers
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
            peersObserved = peersJson != null || previous.peersObserved,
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
            val direct = paths.any { it.optBoolean("active") && it.optBoolean("preferred") } ||
                paths.any { it.optBoolean("active") }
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
                    speedTestNetworks = emptyList(),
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

    fun mapSpeedSupport(token: String, reply: JSONObject): String {
        val out = JSONObject().put("kind", "support").put("token", token)
        when (reply.optString("status")) {
            "confirmed" -> out.put("supported", true).put("moonEndpoint", reply.optBoolean("moonEndpoint", false))
            "unauthorized" -> out.put("supported", false).put("error", "unauthorized")
            else -> out.put("supported", false)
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

    fun mapMeasurementFrame(token: String, line: String): String? {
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
                        frame.optJSONObject("confirmed")?.let { confirmed ->
                            confirmed.optJSONObject("download")?.takeIf { !it.isNull("bitsPerSecond") }?.let {
                                out.put("confirmedDownloadMbps", it.optDouble("bitsPerSecond") / 1_000_000.0)
                            }
                            confirmed.optJSONObject("upload")?.takeIf { !it.isNull("bitsPerSecond") }?.let {
                                out.put("confirmedUploadMbps", it.optDouble("bitsPerSecond") / 1_000_000.0)
                            }
                            if (!confirmed.isNull("jitterMs")) {
                                out.put("confirmedJitterMs", confirmed.optDouble("jitterMs"))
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

    private fun JSONArray?.objects(): List<JSONObject> =
        if (this == null) emptyList() else (0 until length()).mapNotNull(::optJSONObject)

    private fun JSONArray?.strings(): List<String> =
        if (this == null) emptyList() else (0 until length()).mapNotNull { optString(it).takeIf(String::isNotBlank) }

    private fun JSONObject.optionalString(key: String): String? =
        if (isNull(key)) null else optString(key).takeIf(String::isNotBlank)
}
