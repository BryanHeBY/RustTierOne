// Shared public models, local profile storage, and diagnostics reducers for RustTier Android UI.
package org.rusttier.android.ui

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.Immutable
import java.util.Locale
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import org.rusttier.android.perapp.PerAppPolicy

private val networkIdPattern = Regex("[0-9a-f]{16}")
private val hexIdPattern = Regex("[0-9a-f]+")

fun nodeId(input: String): String? =
    input.trim().lowercase(Locale.ROOT).takeIf { it.length == 10 && hexIdPattern.matches(it) && it.any { digit -> digit != '0' } }

fun moonId(input: String): String? =
    input.trim().lowercase(Locale.ROOT)
        .takeIf { it.length in setOf(10, 16) && hexIdPattern.matches(it) && it.any { digit -> digit != '0' } }
        ?.padStart(16, '0')

fun defaultMoonId(seed: String): String? = nodeId(seed)?.padStart(16, '0')

data class Profile(
    val id: String,
    val title: String = "",
    val managed: Boolean = true,
    val global: Boolean = false,
    val defaultRoute: Boolean = false,
    val dns: Boolean = false,
    /** Opaque identity of this saved version. Never sent in the runtime configuration. */
    val revision: String? = null,
) {
    val flags: Int
        get() = (if (managed) 1 else 0) or (if (global) 2 else 0) or
            (if (defaultRoute) 4 else 0) or (if (dns) 8 else 0)

    fun json(): JSONObject = JSONObject()
        .put("id", id)
        .put("title", title)
        .put("managed", managed)
        .put("global", global)
        .put("defaultRoute", defaultRoute)
        .put("dns", dns)

    companion object {
        fun validId(id: String): Boolean = networkIdPattern.matches(id) && id.any { it != '0' }

        fun fromJson(json: JSONObject): Profile? {
            val id = json.optString("id")
            if (!validId(id)) return null
            return Profile(
                id,
                json.optString("title").take(80),
                json.optBoolean("managed", true),
                json.optBoolean("global"),
                json.optBoolean("defaultRoute"),
                json.optBoolean("dns"),
            )
        }
    }
}

internal fun prefixedPreferencesName(prefix: String, baseName: String): String {
    require('/' !in prefix && '\\' !in prefix) { "Invalid preferences prefix" }
    return "$prefix$baseName"
}

/** Use one process to own the preferences. Multiple stores in that process share the edit lock. */
class LocalProfileStore internal constructor(private val preferences: SharedPreferences) {
    constructor(context: Context, preferencesPrefix: String = "") : this(
        (context.applicationContext ?: context)
            .getSharedPreferences(prefixedPreferencesName(preferencesPrefix, "networks"), Context.MODE_PRIVATE),
    )

    private companion object {
        val editLock = Any()
    }

    private val saved = MutableStateFlow(load())
    val entries: StateFlow<List<Profile>> = saved.asStateFlow()

    fun find(id: String): Profile? = saved.value.firstOrNull { it.id == id }

    fun reload() = synchronized(editLock) {
        saved.value = load()
    }

    fun save(profile: Profile) = synchronized(editLock) {
        require(Profile.validId(profile.id))
        // A re-added network can be byte-for-byte identical to the removed one.
        val next = profile.copy(revision = UUID.randomUUID().toString())
        val updated = load().map { if (it.id == profile.id) next else it }
        saveAll(if (updated.any { it.id == profile.id }) updated else updated + next)
    }

    /**
     * Pass the original entry shown for confirmation, even after a suspend point.
     * The optional synchronous guard runs only for a matching version, under the
     * edit lock. Use it for a short dispatch that can veto removal, never to wait.
     */
    fun remove(profile: Profile, beforeRemove: () -> Boolean = { true }): Boolean = synchronized(editLock) {
        // An immediate StateFlow collector can re-enter the lock. Publish only
        // after rejecting the operation or committing the final change.
        if (profile.revision.isNullOrBlank() || profile !in load() || !beforeRemove()) {
            saved.value = load()
            return false
        }
        // The guard can also synchronously edit this or another store.
        val current = load()
        if (profile !in current) {
            saved.value = current
            return false
        }
        saveAll(current.filterNot { it.id == profile.id })
        true
    }

    private fun saveAll(profiles: List<Profile>) {
        val encoded = JSONArray(profiles.map { it.json().put("revision", it.revision) }).toString()
        preferences.edit().putString("profiles", encoded).apply()
        saved.value = profiles
    }

    private fun load(): List<Profile> = runCatching {
        val array = JSONArray(preferences.getString("profiles", "[]"))
        (0 until array.length()).mapNotNull { index ->
            val entry = array.optJSONObject(index) ?: return@mapNotNull null
            // An old entry keeps its identity until the first save. All writes mint a fresh revision.
            Profile.fromJson(entry)?.copy(revision = entry.optString("revision", "legacy"))
        }.distinctBy { it.id }
    }.getOrDefault(emptyList())
}

data class ConnectionState(
    val profileId: String? = null,
    val status: String = "DISCONNECTED",
    val nodeId: String? = null,
    val interfaceReady: Boolean = false,
    val online: Boolean = false,
    val hasConnected: Boolean = false,
    val selectionGeneration: Long = 0,
    val networkName: String? = null,
    val authUrl: String? = null,
    val hostedOidcRequired: Boolean = false,
    val error: String? = null,
    val addresses: List<String> = emptyList(),
    val peersObserved: Boolean = false,
    val peers: List<Peer> = emptyList(),
    val selectedProfiles: Set<String> = emptySet(),
    val profiles: Map<String, ConnectionState> = emptyMap(),
    val managedRoutes: List<String> = emptyList(),
    val peerObservation: PeerObservation? = null,
)

// Native readiness and root connectivity arrive independently. Retain the first
// usable state only while the profile stays selected in this VPN session.
fun ConnectionState.withConnectionHistory(previous: ConnectionState): ConnectionState {
    val updatedProfiles = profiles.mapValues { (id, profile) ->
        profile.copy(
            hasConnected = previous.profiles[id]?.hasConnected == true ||
                (profile.status == "OK" && profile.interfaceReady && profile.online),
        )
    }
    return copy(
        hasConnected = updatedProfiles[profileId]?.hasConnected == true,
        profiles = updatedProfiles,
    )
}

fun ConnectionState.acceptsSnapshot(snapshot: ConnectionState): Boolean =
    selectionGeneration == snapshot.selectionGeneration && selectedProfiles == snapshot.selectedProfiles

// Called when the queued callback runs on main, not when it is posted:
// the same native session may still be registered during teardown.
fun acceptsLiveVpnCallback(sourceId: Long, activeId: Long?, stopping: Boolean): Boolean =
    sourceId == activeId && !stopping

data class PeerIp(val networkId: String, val address: String)

data class Peer(
    val id: String,
    val name: String?,
    val role: String,
    val direct: Boolean,
    val latency: Int?,
    val networkIps: List<PeerIp>,
    val speedTestNetworks: List<String>,
)

// Keep unvalidated LAN access available when no usable internet link is present.
fun underlayRank(transport: Int, validated: Boolean, captive: Boolean): Int =
    transport + when {
        captive -> -10
        validated -> 10
        else -> 0
    }

data class MoonRoot(val id: String, val endpoints: List<String>) {
    fun json(): JSONObject = JSONObject().put("id", id).put("endpoints", JSONArray(endpoints))
}

data class MoonEndpointRow(val root: String, val url: String) {
    val protocol: String get() = url.substringBefore("://")
    val port: String get() = url.substringAfterLast(':')
}

data class MoonProbeRow(
    val root: String,
    val endpoint: String,
    val address: String?,
    val outcome: String,
    val elapsedMs: Long?,
)

data class MoonProbeState(
    val running: Boolean = false,
    val unavailable: Boolean = false,
    val rows: List<MoonProbeRow> = emptyList(),
    val testedAt: Map<MoonEndpointRow, Long> = emptyMap(),
    val errorStage: String? = null,
    val revision: Long? = null,
)

data class MoonEntry(
    val id: String,
    val seed: String? = null,
    val name: String = "",
    val waiting: Boolean = true,
    val direct: Boolean = false,
    val roots: List<MoonRoot> = emptyList(),
    val queued: Boolean = false,
    val error: String? = null,
    val revision: Long? = null,
    val preferred: MoonEndpointRow? = null,
    val removing: Boolean = false,
    /** Identity of this local change. Separate from the signed world revision. */
    val editToken: String? = null,
) {
    val editFailure: MoonEditFailure? get() = error?.let(MoonEditFailure::fromCode)

    fun endpoints(): List<MoonEndpointRow> = roots.flatMap { root -> root.endpoints.map { MoonEndpointRow(root.id, it) } }

    fun json(): JSONObject = JSONObject().put("id", id).put("seed", seed).put("name", name)
        .put("waiting", waiting).put("directRootPath", direct).put("roots", JSONArray(roots.map(MoonRoot::json)))
        .put("revision", revision)

    companion object {
        fun parse(value: JSONObject): MoonEntry? {
            val id = moonId(value.optString("id")) ?: return null
            val roots = value.optJSONArray("roots").objects().map { root ->
                val endpoints = root.optJSONArray("endpoints")?.let { values -> List(values.length(), values::getString) }.orEmpty()
                MoonRoot(root.optString("id"), endpoints)
            }
            return MoonEntry(
                id,
                value.optionalString("seed"),
                value.optString("name"),
                value.optBoolean("waiting"),
                value.optBoolean("directRootPath"),
                roots,
                revision = value.optionalLong("revision"),
            )
        }
    }
}

data class PeerNameSettings(
    val displayName: String? = null,
    val peerAliases: Map<String, String> = emptyMap(),
) {
    fun encoded(): String = JSONObject().put("displayName", displayName)
        .put("peerAliases", JSONObject(peerAliases)).toString()

    companion object {
        fun decode(encoded: String): PeerNameSettings {
            val settings = JSONObject(encoded)
            val aliases = settings.optJSONObject("peerAliases") ?: JSONObject()
            return PeerNameSettings(
                settings.optString("displayName").takeIf(String::isNotBlank),
                aliases.keys().asSequence().associateWith(aliases::getString),
            )
        }
    }
}

enum class RustTierAppearance {
    System,
    Light,
    Dark;

    fun save(context: Context, preferencesPrefix: String = "") {
        (context.applicationContext ?: context)
            .getSharedPreferences(prefixedPreferencesName(preferencesPrefix, "appearance"), Context.MODE_PRIVATE)
            .edit().putString("theme", name).apply()
    }

    companion object {
        fun load(context: Context, preferencesPrefix: String = ""): RustTierAppearance {
            val saved = (context.applicationContext ?: context)
                .getSharedPreferences(prefixedPreferencesName(preferencesPrefix, "appearance"), Context.MODE_PRIVATE)
                .getString("theme", null)
            return entries.firstOrNull { it.name == saved } ?: System
        }
    }
}

data class SpeedSupportTarget(val peer: String, val network: String)

enum class SpeedSupport {
    Checking,
    Unconfirmed,
    Unauthorized,
    Busy,
    Unsupported,
    Failed,
    Peer,
    Moon;

    fun supports(moon: Boolean): Boolean = this == Moon || (!moon && this == Peer)
    fun canAttempt(moon: Boolean): Boolean = supports(moon) || (moon && this == Unconfirmed)
}

fun speedNetworks(peer: Peer, connection: ConnectionState): List<ConnectionState> {
    if (peer.role.equals("planet", ignoreCase = true)) return emptyList()
    val active = connection.profiles.values.filter { it.status == "OK" }
    val verified = active.filter { it.profileId in peer.speedTestNetworks }
    // A known peer can still exchange certificates on a selected local network.
    return verified.ifEmpty { active }
}

data class SpeedMeasurement(
    val uploadMbps: Double,
    val downloadMbps: Double,
    val uploadDurationMs: Double,
    val downloadDurationMs: Double,
    val latencyMs: Double,
    val testedAt: Long,
    val address: String?,
    val jitterMs: Double? = null,
)

data class MoonSpeedPath(
    val world: String,
    val endpoint: MoonEndpointRow,
    val observedAddress: String?,
    val revision: Long? = null,
)

enum class SpeedPhase { Latency, Upload, Download }

data class SpeedSample(val phase: SpeedPhase, val elapsedMs: Long, val mbps: Double)

data class SpeedLive(
    val phase: SpeedPhase = SpeedPhase.Latency,
    val mbps: Double? = null,
    val latencyMs: Double? = null,
    val loadedLatencyMs: Double? = null,
    val peakMbps: Double = 0.0,
    val samples: List<SpeedSample> = emptyList(),
    val jitterMs: Double? = null,
    val elapsedMs: Long = 0,
    val transferOrder: List<SpeedPhase> = emptyList(),
) {
    fun update(value: JSONObject): SpeedLive {
        val next = when (value.optString("phase")) {
            "latency" -> SpeedPhase.Latency
            "upload" -> SpeedPhase.Upload
            "download" -> SpeedPhase.Download
            else -> return this
        }
        if (next != phase && (next == SpeedPhase.Latency || next in transferOrder)) return this
        val rate = value.optDouble("mbps").takeIf { it.isFinite() && it >= 0 }
        val elapsed = value.optLong("elapsedMs", -1)
        val previous = samples.lastOrNull { it.phase == next }
        if (rate != null && (elapsed < 0 || (previous != null && elapsed <= previous.elapsedMs))) return this
        val nextSamples = if (rate != null && next != SpeedPhase.Latency) {
            (samples + SpeedSample(next, elapsed, rate)).takeLast(192)
        } else samples
        return copy(
            phase = next,
            mbps = rate ?: mbps.takeIf { next == phase },
            latencyMs = value.optDouble("latencyMs").takeIf { it.isFinite() && it >= 0 } ?: latencyMs,
            loadedLatencyMs = value.optDouble("loadedLatencyMs").takeIf { it.isFinite() && it >= 0 }
                ?: loadedLatencyMs.takeIf { next == phase },
            jitterMs = value.optDouble("jitterMs").takeIf { it.isFinite() && it >= 0 } ?: jitterMs,
            elapsedMs = elapsed.coerceAtLeast(if (next == phase) elapsedMs else 0),
            transferOrder = if (next != SpeedPhase.Latency && next !in transferOrder) transferOrder + next else transferOrder,
            peakMbps = if (next == SpeedPhase.Latency) peakMbps else maxOf(peakMbps, rate ?: 0.0),
            samples = nextSamples,
        )
    }

    fun lastPhaseRate(phase: SpeedPhase, windowMs: Long, nonzeroOnly: Boolean = false): Double? =
        // Late traffic stays in the chart, but the live numeric gauge reports only the selected
        // transfer window; a real zero measured at its deadline is still a valid gauge sample.
        samples.lastOrNull { it.phase == phase && it.elapsedMs <= windowMs && (!nonzeroOnly || it.mbps > 0) }?.mbps
}

data class ConfirmedSpeedDirections(
    val downloadMbps: Double?,
    val uploadMbps: Double?,
    val jitterMs: Double?,
    val latencyMs: Double? = null,
)

data class PeerSpeedState(
    val target: String,
    val token: String,
    val running: Boolean = true,
    val measurement: SpeedMeasurement? = null,
    val error: String? = null,
    val live: SpeedLive = SpeedLive(),
    val confirmedPartial: ConfirmedSpeedDirections? = null,
    val diagnostics: SpeedDiagnostics? = null,
    val sequenceReady: Boolean = false,
    val exportedDiagnosticsJson: String? = null,
) {
    fun diagnosticsJson(): String? =
        exportedDiagnosticsJson?.takeIf(String::isNotBlank) ?: diagnostics?.toJson()
}

fun PeerSpeedState.finish(value: JSONObject, testedAt: Long, finishedAtElapsedMs: Long = 0L): PeerSpeedState {
    fun nonnegative(name: String): Double? = value.optDouble(name).takeIf { it.isFinite() && it >= 0 }
    val error = value.optString("error").ifBlank {
        // A truncated or unknown terminal callback is never a successful report.
        if (nonnegative("uploadMbps") == null || nonnegative("downloadMbps") == null ||
            nonnegative("uploadDurationMs")?.takeIf { it > 0 } == null ||
            nonnegative("downloadDurationMs")?.takeIf { it > 0 } == null ||
            nonnegative("latencyMs") == null
        ) "measurement-unconfirmed" else null
    }
    val measurement = if (error == null) SpeedMeasurement(
        uploadMbps = value.getDouble("uploadMbps"),
        downloadMbps = value.getDouble("downloadMbps"),
        uploadDurationMs = value.getDouble("uploadDurationMs"),
        downloadDurationMs = value.getDouble("downloadDurationMs"),
        latencyMs = value.getDouble("latencyMs"),
        jitterMs = nonnegative("jitterMs"),
        testedAt = testedAt,
        address = value.optString("address").takeIf { !value.isNull("address") },
    ) else null
    val confirmed = when (error) {
        "timeout" -> {
            val download = nonnegative("confirmedDownloadMbps")
            val upload = nonnegative("confirmedUploadMbps")
            if (download != null || upload != null) ConfirmedSpeedDirections(
                download,
                upload,
                nonnegative("confirmedJitterMs"),
                nonnegative("confirmedLatencyMs"),
            ) else null
        }
        "measurement-unconfirmed" -> nonnegative("confirmedDownloadMbps")?.let { download ->
            ConfirmedSpeedDirections(download, uploadMbps = null, jitterMs = null)
        }
        else -> null
    }
    return copy(
        running = false,
        measurement = measurement,
        error = error,
        confirmedPartial = confirmed,
        diagnostics = diagnostics?.finish(
            if (error != null && value.optString("error").isBlank()) JSONObject().put("error", error) else value,
            finishedAtElapsedMs,
        ),
        sequenceReady = value.optBoolean("sequenceReady"),
    )
}

fun speedGaugeScale(peakMbps: Double): Double {
    if (!peakMbps.isFinite() || peakMbps < 10.0) return 10.0
    val scale = Math.scalb(10.0, (kotlin.math.log2(peakMbps / 10.0).toInt() + 1))
    return if (scale.isFinite()) scale else Double.MAX_VALUE
}

fun speedGaugeValue(
    finalRate: Double?,
    liveRate: Double?,
    terminalUnconfirmed: Boolean,
): Double? = finalRate ?: liveRate.takeUnless { terminalUnconfirmed }

fun speedMetricValue(
    finalValue: Double?,
    liveValue: Double?,
    terminalUnconfirmed: Boolean,
): Double? = finalValue ?: liveValue.takeUnless { terminalUnconfirmed }

/** A bounded, local record of Android speed-test callbacks. Never export request JSON. */
data class SpeedDiagnostics(
    private val transport: String,
    private val directionDurationMs: Int,
    private val startedMs: Long,
    private val events: List<JSONObject> = emptyList(),
    private val droppedEvents: Int = 0,
    private val terminal: JSONObject? = null,
) {
    fun observe(value: JSONObject, now: Long): SpeedDiagnostics {
        if (terminal != null) return this
        val kind = value.optString("kind")
        val event = JSONObject().put("kind", kind).put("atMs", elapsed(now))
        when (kind) {
            "diagnostic" -> {
                val stage = value.optString("stage")
                if (stage !in routeStages) return this
                event.put("stage", stage)
            }
            "progress" -> {
                val phase = value.optString("phase")
                if (phase !in phases) return this
                event.put("phase", phase)
                copyNumbers(value, event, sampleFields)
            }
            else -> return this
        }
        return copy(
            events = (events + event).takeLast(maxEvents),
            droppedEvents = droppedEvents + if (events.size == maxEvents) 1 else 0,
        )
    }

    fun finish(value: JSONObject, now: Long): SpeedDiagnostics {
        if (terminal != null) return this
        val error = value.optString("error")
        val outcome = when {
            error.isEmpty() -> "complete"
            error in knownErrors -> error
            else -> "failed"
        }
        val report = JSONObject().put("outcome", outcome).put("atMs", elapsed(now))
        copyNumbers(value, report, resultFields)
        return copy(terminal = report)
    }

    fun toJson(): String = JSONObject()
        .put("schemaVersion", 1)
        .put("platform", "android")
        .put("transport", transport)
        .put("directionDurationMs", directionDurationMs)
        .put("events", JSONArray(events))
        .put("droppedEvents", droppedEvents)
        .put("terminal", terminal ?: JSONObject.NULL)
        .toString(2)

    private fun elapsed(now: Long): Long = (now - startedMs).coerceAtLeast(0)

    private companion object {
        const val maxEvents = 192
        val phases = setOf("latency", "download", "upload")
        val routeStages = setOf("validate", "verify-config", "resolve", "verify-endpoint", "tcp-connect", "measure")
        val knownErrors = setOf(
            "invalid", "unauthorized", "busy", "unavailable", "measurement-unconfirmed",
            "timeout", "cancelled", "service", "network-changed",
        )
        val sampleFields = listOf("elapsedMs", "mbps", "latencyMs", "jitterMs", "loadedLatencyMs")
        val resultFields = listOf(
            "uploadMbps", "downloadMbps", "uploadDurationMs", "downloadDurationMs",
            "latencyMs", "jitterMs", "uploadBytesSent", "uploadBytesReceived", "downloadBytesSent",
            "downloadBytesReceived", "confirmedDownloadMbps", "confirmedUploadMbps",
            "confirmedLatencyMs", "confirmedJitterMs",
        )

        fun copyNumbers(from: JSONObject, to: JSONObject, keys: List<String>) {
            for (key in keys) {
                val value = from.opt(key) as? Number ?: continue
                val number = value.toDouble()
                if (number.isFinite() && number >= 0) to.put(key, value)
            }
        }
    }
}

@Immutable
data class PerAppRuntimeSummary(
    val policy: PerAppPolicy = PerAppPolicy(),
    val supported: Boolean = true,
    val enforced: Boolean = false,
    val liveAppliesImmediately: Boolean = false,
    val appliedToCurrentSession: Boolean? = null,
    val customApplyHint: String? = null,
    val resolvedPackages: Int = 0,
    val unresolvedPackages: List<String> = emptyList(),
    val sharedUidPackages: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val ruleCount: Int = 0,
    val lastError: String? = null,
    val loadFailed: Boolean = false,
    val canReset: Boolean = false,
)

@Immutable
data class PerAppSelectionInspection(
    val unresolvedPackages: List<String> = emptyList(),
    val sharedUidPackages: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val lastError: String? = null,
)

@Immutable
data class StartOnBootState(
    val enabled: Boolean = false,
    val supported: Boolean = true,
    val canEnable: Boolean = true,
    val subtitle: String? = null,
    val busy: Boolean = false,
    val lastError: String? = null,
)

@Immutable
data class RouteReviewRoute(
    val offeredPrefix: String,
    val installedPrefixes: List<String> = emptyList(),
    val via: String? = null,
    val physicalOverrides: List<String> = emptyList(),
    val hostOverrides: List<String> = emptyList(),
)

@Immutable
data class RouteReviewState(
    val networkId: String,
    val networkName: String? = null,
    val revision: Long? = null,
    val addresses: List<String> = emptyList(),
    val routes: List<RouteReviewRoute> = emptyList(),
    val physicalExclusions: List<String> = emptyList(),
    val conflicts: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val busy: Boolean = false,
    val error: String? = null,
    val waiting: Boolean = false,
    val waitingMessage: String? = null,
) {
    val canConfirm: Boolean
        get() = addresses.isNotEmpty() && conflicts.isEmpty() && error == null && !busy && !waiting
}

internal fun JSONArray?.objects(): List<JSONObject> =
    if (this == null) emptyList() else (0 until length()).mapNotNull(::optJSONObject)

internal fun JSONArray?.optionalStringList(): List<String> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optString(it).takeIf(String::isNotBlank) }

internal fun JSONObject.optionalString(key: String): String? =
    if (isNull(key)) null else optString(key).takeIf(String::isNotBlank)

internal fun JSONObject.optionalLong(key: String): Long? =
    if (isNull(key)) null else optLong(key)
