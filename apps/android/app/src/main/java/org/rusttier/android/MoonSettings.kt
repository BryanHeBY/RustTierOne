// Persist Moon edits while disconnected and reconcile them with the running node.
package org.rusttier.android

import android.content.Context
import android.os.SystemClock
import java.util.Locale
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

private val hexId = Regex("[0-9a-f]+")

internal fun nodeId(input: String): String? =
    input.trim().lowercase(Locale.ROOT).takeIf { it.length == 10 && hexId.matches(it) && it.any { digit -> digit != '0' } }

internal fun moonId(input: String): String? =
    input.trim().lowercase(Locale.ROOT)
        .takeIf { it.length in setOf(10, 16) && hexId.matches(it) && it.any { digit -> digit != '0' } }
        ?.padStart(16, '0')

internal fun defaultMoonId(seed: String): String? = nodeId(seed)?.padStart(16, '0')

internal data class MoonRoot(val id: String, val endpoints: List<String>) {
    fun json() = JSONObject().put("id", id).put("endpoints", JSONArray(endpoints))
}

internal data class MoonEndpointRow(val root: String, val url: String) {
    val protocol get() = url.substringBefore("://")
    val port get() = url.substringAfterLast(':')
}

internal data class MoonProbeRow(
    val root: String, val endpoint: String, val address: String?, val outcome: String, val elapsedMs: Long?,
)

internal data class MoonProbeState(
    val running: Boolean = false,
    val unavailable: Boolean = false,
    val rows: List<MoonProbeRow> = emptyList(),
    val testedAt: Map<MoonEndpointRow, Long> = emptyMap(),
    val completedAt: Map<MoonEndpointRow, Long> = emptyMap(),
    val unavailableAt: Long? = null,
)

private const val moonProbeTtlMs = 60_000L
private const val moonProbeIntervalMs = 30_000L

internal fun MoonProbeState.freshAt(now: Long): MoonProbeState {
    val fresh = completedAt.filterValues { now - it < moonProbeTtlMs }
    return copy(
        unavailable = unavailable && (unavailableAt?.let { now - it < moonProbeTtlMs } == true),
        rows = rows.filter { MoonEndpointRow(it.root, it.endpoint) in fresh },
        testedAt = testedAt.filterKeys { it in fresh },
        completedAt = fresh,
    )
}

internal data class MoonProbeRequest(
    val id: String, val endpoint: MoonEndpointRow? = null, val automatic: Boolean = false,
) {
    fun json() = JSONObject().put("world", id).put("root", endpoint?.root).put("endpoint", endpoint?.url).toString()

    fun covers(other: MoonProbeRequest): Boolean =
        id == other.id && (endpoint == null || endpoint == other.endpoint)
}

internal data class MoonRefreshPath(val selection: Long, val underlay: Long, val node: String)

internal fun MoonEntry.hasLoadedEndpoints(): Boolean =
    !waiting && !queued && revision != null && roots.any { it.endpoints.isNotEmpty() }

internal fun MoonEntry.autoProbeDue(now: Long, lastCompletion: Long?): Boolean =
    hasLoadedEndpoints() && (lastCompletion == null || now - lastCompletion >= moonProbeIntervalMs)

// Negative dispatch acknowledgments throttle scheduling only; they are not endpoint results.
// An explicit whole-World check must receive the native unavailable result while
// the definition is pending. Automatic/focused requests must have a signed candidate.
internal fun MoonEntry.allowsProbeDispatch(request: MoonProbeRequest): Boolean =
    id == request.id && when {
        request.endpoint != null -> hasLoadedEndpoints() && request.endpoint in endpoints()
        request.automatic -> hasLoadedEndpoints()
        else -> !queued
    }

internal class MoonProbeCadence {
    private val cooldownFrom = mutableMapOf<String, Long>()

    fun due(moon: MoonEntry, now: Long): Boolean = moon.autoProbeDue(now, cooldownFrom[moon.id])
    fun completed(world: String, now: Long) { cooldownFrom[world] = now }
    fun failedDispatch(world: String, automatic: Boolean, now: Long) {
        if (automatic) cooldownFrom[world] = now
    }
    fun clear() = cooldownFrom.clear()
    fun forgetChanged(predicate: (String) -> Boolean) { cooldownFrom.keys.removeAll(predicate) }
}

internal data class MoonEntry(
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
) {
    fun endpoints() = roots.flatMap { root -> root.endpoints.map { MoonEndpointRow(root.id, it) } }

    fun json() = JSONObject().put("id", id).put("seed", seed).put("name", name)
        .put("waiting", waiting).put("directRootPath", direct).put("roots", JSONArray(roots.map(MoonRoot::json)))
        .put("revision", revision)

    companion object {
        fun parse(value: JSONObject): MoonEntry? {
            val id = moonId(value.optString("id")) ?: return null
            val roots = value.optJSONArray("roots").objects().map { root ->
                val endpoints = root.optJSONArray("endpoints")?.let { values -> List(values.length(), values::getString) }.orEmpty()
                MoonRoot(root.optString("id"), endpoints)
            }
            return MoonEntry(id, value.optional("seed"), value.optString("name"), value.optBoolean("waiting"),
                value.optBoolean("directRootPath"), roots, revision = value.optionalLong("revision"))
        }
    }
}

private data class MoonEdit(
    val token: String,
    val id: String,
    val seed: String?,
    val name: String?,
    val definition: String?,
    val remove: Boolean,
) {
    fun json() = JSONObject().put("token", token).put("id", id).put("seed", seed).put("name", name)
        .put("definition", definition).put("remove", remove)

    companion object {
        fun parse(value: JSONObject): MoonEdit? {
            val id = moonId(value.optString("id")) ?: return null
            val token = value.optString("token").takeIf(String::isNotEmpty) ?: return null
            val name = if (value.isNull("name")) null else value.optString("name")
            return MoonEdit(token, id, value.optional("seed"), name,
                value.optional("definition"), value.optBoolean("remove"))
        }
    }
}

internal class MoonSettings private constructor(context: Context) {
    private val preferences = context.getSharedPreferences("moon-orbits", Context.MODE_PRIVATE)
    private var applied = load("applied").mapNotNull(MoonEntry::parse)
    private var edits = load("edits").mapNotNull(MoonEdit::parse)
    private var choices = load("endpoint-preferences").mapNotNull { value ->
        val world = moonId(value.optString("world")) ?: return@mapNotNull null
        val root = nodeId(value.optString("root")) ?: return@mapNotNull null
        val endpoint = value.optional("endpoint") ?: return@mapNotNull null
        world to MoonEndpointRow(root, endpoint)
    }.toMap()
    private var failures = emptyMap<String, String>()
    private val state = MutableStateFlow(entries())
    val view = state.asStateFlow()
    private val probeState = MutableStateFlow<Map<String, MoonProbeState>>(emptyMap())
    val probes = probeState.asStateFlow()
    private val refreshPending = MutableStateFlow(false)
    val refreshing = refreshPending.asStateFlow()
    private data class ActiveProbe(val request: MoonProbeRequest, val revision: Long?, val epoch: Long)

    private val queuedProbes = ArrayDeque<MoonProbeRequest>()
    private var activeProbe: ActiveProbe? = null
    private var autoEnabled = false
    private var path: MoonRefreshPath? = null
    private var epoch = 0L
    private val cadence = MoonProbeCadence()

    fun updateRefreshPath(next: MoonRefreshPath?) {
        if (path == next) return
        path = next
        invalidateObservations()
    }

    fun invalidateObservations() {
        // Retain active ownership so its late reply cannot be confused with a new request.
        epoch++
        queuedProbes.clear()
        cadence.clear()
        probeState.value = emptyMap()
    }

    fun setAutoProbes(enabled: Boolean) {
        if (autoEnabled == enabled) return
        autoEnabled = enabled
        if (enabled) cadence.clear()
        else queuedProbes.removeAll { it.automatic }
    }

    fun autoProbe(visibleWorld: String?, now: Long = SystemClock.elapsedRealtime()) {
        probeState.value = probeState.value.mapValues { (_, probe) -> probe.freshAt(now) }
        if (!autoEnabled || path == null || refreshPending.value) return
        queuedProbes.removeAll { it.automatic && visibleWorld != null && it.id != visibleWorld }
        state.value.filter { moon ->
            (visibleWorld == null || moon.id == visibleWorld) && cadence.due(moon, now)
        }.forEach { enqueue(MoonProbeRequest(it.id, automatic = true)) }
        probeNext()
    }

    fun refresh() {
        if (refreshPending.value) return
        queuedProbes.removeAll { it.automatic }
        refreshPending.value = RustTierVpnService.refreshPeers()
    }

    fun probe(id: String, endpoint: MoonEndpointRow? = null) {
        enqueue(MoonProbeRequest(id, endpoint))
        probeNext()
    }

    private fun enqueue(request: MoonProbeRequest) {
        val active = activeProbe
        if (active != null && active.epoch == epoch && active.request.covers(request)) return
        if (queuedProbes.any { it.covers(request) && (!it.automatic || request.automatic) }) return
        queuedProbes.removeAll { request.covers(it) && (!request.automatic || it.automatic) }
        if (request.automatic) queuedProbes.addLast(request) else queuedProbes.addFirst(request)
    }

    private fun probeNext() {
        if (activeProbe != null || refreshPending.value) return
        // The native bridge carries only one request; retain ownership until its reply.
        while (true) {
            val request = queuedProbes.removeFirstOrNull() ?: return
            if (request.automatic && (!autoEnabled || PeerSpeedTests.blocksMoonProbes() || path == null)) continue
            val moon = applied.find { it.allowsProbeDispatch(request) } ?: continue
            val started = RustTierVpnService.probeMoon(request.json())
            if (started) activeProbe = ActiveProbe(request, moon.revision, epoch)
            val previous = probeState.value[request.id] ?: MoonProbeState()
            if (started || !request.automatic) {
                probeState.value = probeState.value + (request.id to previous.copy(
                    running = started, unavailable = !started,
                    unavailableAt = SystemClock.elapsedRealtime().takeUnless { started }))
            }
            if (!started) {
                cadence.failedDispatch(request.id, request.automatic, SystemClock.elapsedRealtime())
                queuedProbes.clear()
            }
            return
        }
    }

    fun clearProbes() {
        activeProbe = null
        queuedProbes.clear()
        cadence.clear()
        path = null
        epoch++
        refreshPending.value = false
        probeState.value = emptyMap()
    }

    fun receiveProbe(encoded: String) {
        val result = JSONObject(encoded)
        val id = moonId(result.optString("id")) ?: return
        val active = activeProbe?.takeIf { it.request.id == id } ?: return
        activeProbe = null
        val moon = applied.find { it.id == id }
        val now = SystemClock.elapsedRealtime()
        if (active.epoch == epoch && moon != null && moon.revision == active.revision &&
            (result.optionalLong("revision")?.let { it == moon.revision } != false)) {
            cadence.completed(id, now)
            val rows = result.optJSONArray("results").objects().map { row ->
                MoonProbeRow(row.optString("root"), row.optString("endpoint"), row.optional("address"),
                    row.optString("outcome"), row.optionalLong("elapsedMs"))
            }.filter { MoonEndpointRow(it.root, it.endpoint) in moon.endpoints() }
            val endpoint = active.request.endpoint
            val previous = probeState.value[id]?.freshAt(now)
            val unavailable = result.optBoolean("unavailable")
            val replace = rows.mapTo(mutableSetOf()) { MoonEndpointRow(it.root, it.endpoint) }
            if (endpoint != null && !unavailable) replace.add(endpoint)
            val preserve = endpoint != null || unavailable
            val finished = System.currentTimeMillis()
            probeState.value = probeState.value + (id to MoonProbeState(
                unavailable = unavailable,
                rows = previous?.rows.orEmpty().filter {
                    preserve && MoonEndpointRow(it.root, it.endpoint) !in replace
                } + rows,
                testedAt = previous?.testedAt.orEmpty().filterKeys { preserve && it !in replace } +
                    rows.associate { MoonEndpointRow(it.root, it.endpoint) to finished },
                completedAt = previous?.completedAt.orEmpty().filterKeys { preserve && it !in replace } +
                    rows.associate { MoonEndpointRow(it.root, it.endpoint) to now },
                unavailableAt = now.takeIf { unavailable },
            ))
        } else if (active.epoch == epoch) {
            probeState.value = probeState.value - id
        }
        probeNext()
    }

    fun add(id: String, seed: String?, name: String, definition: String?) {
        val importedName = if (definition != null && name.isBlank()) null else name
        replace(MoonEdit(UUID.randomUUID().toString(), id, seed, importedName, definition, false))
    }

    fun remove(id: String) {
        prefer(id, null)
        replace(MoonEdit(UUID.randomUUID().toString(), id, null, "", null, true))
    }

    fun prefer(id: String, endpoint: MoonEndpointRow?) {
        if (endpoint != null && applied.find { it.id == id }?.endpoints()?.contains(endpoint) != true) return
        choices = if (endpoint == null) choices - id else choices + (id to endpoint)
        preferences.edit().putString("endpoint-preferences", preferencesJson()).apply()
        state.value = entries()
        RustTierVpnService.updateMoonPreferences(preferencesJson())
    }

    fun preferencesJson() = JSONArray(choices.map { (world, endpoint) ->
        JSONObject().put("world", world).put("root", endpoint.root).put("endpoint", endpoint.url)
    }).toString()

    fun pendingJson() = JSONArray(edits.map(MoonEdit::json)).toString()

    fun receive(encoded: String): Boolean {
        val snapshot = JSONObject(encoded)
        val results = snapshot.getJSONObject("results")
        val nextApplied = snapshot.getJSONArray("entries").objects().mapNotNull(MoonEntry::parse)
        val nextEdits = edits.filter { !results.has(it.token) || !results.isNull(it.token) }
        val updated = edits != nextEdits
        val changed = applied != nextApplied || updated
        val previous = applied.associateBy(MoonEntry::id)
        val current = nextApplied.associateBy(MoonEntry::id)
        probeState.value = probeState.value.filter { (id, probe) ->
            id in current && previous[id]?.revision == current[id]?.revision
        }
        applied = nextApplied
        edits = nextEdits
        failures = edits.mapNotNull { edit -> results.optional(edit.token)?.let { edit.token to it } }.toMap()
        if (changed) persist()
        state.value = entries()
        cadence.forgetChanged { it !in current || previous[it]?.revision != current[it]?.revision }
        queuedProbes.removeAll { it.id !in current }
        if (refreshPending.value) {
            refreshPending.value = false
            state.value.filter(MoonEntry::hasLoadedEndpoints).forEach { enqueue(MoonProbeRequest(it.id)) }
            probeNext()
        }
        return updated
    }

    private fun load(key: String) = runCatching {
        JSONArray(preferences.getString(key, "[]")).objects()
    }.getOrDefault(emptyList())

    private fun replace(edit: MoonEdit) {
        edits = edits.filterNot { it.id == edit.id } + edit
        persist()
        state.value = entries()
        RustTierVpnService.updateMoons(pendingJson())
    }

    private fun persist() {
        preferences.edit().putString("applied", JSONArray(applied.map(MoonEntry::json)).toString())
            .putString("edits", pendingJson()).apply()
    }

    private fun entries(): List<MoonEntry> {
        val rows = applied.associateByTo(linkedMapOf(), MoonEntry::id)
        for (edit in edits) {
            val failure = failures[edit.token]
            if (edit.remove && failure == null) {
                rows.remove(edit.id)
                continue
            }
            val entry = rows[edit.id] ?: MoonEntry(edit.id, edit.seed, edit.name.orEmpty())
            rows[edit.id] = entry.copy(queued = true, error = failure)
        }
        return rows.values.map { it.copy(preferred = choices[it.id]) }
    }

    companion object {
        private var current: MoonSettings? = null

        @Synchronized
        fun get(context: Context): MoonSettings = current ?: MoonSettings(context.applicationContext).also { current = it }
    }
}

private fun JSONArray?.objects(): List<JSONObject> =
    if (this == null) emptyList() else (0 until length()).mapNotNull(::optJSONObject)

private fun JSONObject.optional(key: String): String? =
    if (isNull(key)) null else optString(key).takeIf(String::isNotBlank)

private fun JSONObject.optionalLong(key: String): Long? =
    if (isNull(key)) null else optLong(key)
