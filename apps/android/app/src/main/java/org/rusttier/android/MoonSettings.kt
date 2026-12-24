// Persist Moon edits while disconnected and reconcile them with the running node.
package org.rusttier.android

import android.content.Context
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
)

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
    private val appContext = context.applicationContext
    private val preferences = appContext.getSharedPreferences("moon-orbits", Context.MODE_PRIVATE)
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
    private data class ProbeRequest(val id: String, val endpoint: MoonEndpointRow? = null) {
        fun json() = JSONObject().put("world", id).put("root", endpoint?.root).put("endpoint", endpoint?.url).toString()
    }

    private val queuedProbes = ArrayDeque<ProbeRequest>()
    private var activeProbe: ProbeRequest? = null

    fun refresh() {
        if (refreshPending.value || activeProbe != null) return
        refreshPending.value = AppBackend.refreshPeers(appContext)
    }

    fun probe(id: String, endpoint: MoonEndpointRow? = null) {
        if (refreshPending.value || activeProbe != null) return
        queuedProbes.addLast(ProbeRequest(id, endpoint))
        probeNext()
    }

    private fun probeNext() {
        // The bridge carries one request at a time. Wait for its result before sending another.
        val request = queuedProbes.removeFirstOrNull() ?: return
        val started = AppBackend.probeMoon(appContext, request.id, request.endpoint, request.json())
        activeProbe = request.takeIf { started }
        val previous = probeState.value[request.id]
        probeState.value = probeState.value + (request.id to MoonProbeState(started, !started, previous?.rows.orEmpty(), previous?.testedAt.orEmpty()))
        if (!started) queuedProbes.clear()
    }

    fun clearProbes() {
        activeProbe = null
        queuedProbes.clear()
        refreshPending.value = false
        probeState.value = emptyMap()
    }

    fun receiveProbe(encoded: String) {
        val result = JSONObject(encoded)
        val id = moonId(result.optString("id")) ?: return
        val request = activeProbe?.takeIf { it.id == id } ?: return
        activeProbe = null
        val moon = applied.find { it.id == id }
        if (moon == null || (result.optionalLong("revision") != null && result.optionalLong("revision") != moon.revision)) {
            probeState.value = probeState.value - id
        } else {
            val rows = result.optJSONArray("results").objects().map { row ->
                MoonProbeRow(row.optString("root"), row.optString("endpoint"), row.optional("address"),
                    row.optString("outcome"), row.optionalLong("elapsedMs"))
            }
            val endpoint = request.endpoint
            val otherRows = if (endpoint == null) emptyList() else probeState.value[id]?.rows.orEmpty().filterNot {
                it.root == endpoint.root && it.endpoint == endpoint.url
            }
            val finished = System.currentTimeMillis()
            val measured = rows.associate { MoonEndpointRow(it.root, it.endpoint) to finished }
            val previousTimes = if (endpoint == null) emptyMap() else probeState.value[id]?.testedAt.orEmpty() - endpoint
            probeState.value = probeState.value + (id to MoonProbeState(
                unavailable = result.optBoolean("unavailable"), rows = otherRows + rows,
                testedAt = previousTimes + measured))
        }
        probeNext()
    }

    fun add(id: String, seed: String?, name: String, definition: String?) {
        val importedName = if (definition != null && name.isBlank()) null else name
        val edit = MoonEdit(UUID.randomUUID().toString(), id, seed, importedName, definition, false)
        edits = edits.filterNot { it.id == id } + edit
        persist()
        state.value = entries()
        AppBackend.addMoon(appContext, pendingJson(), id, seed, importedName, definition)
    }

    fun remove(id: String) {
        prefer(id, null)
        val edit = MoonEdit(UUID.randomUUID().toString(), id, null, "", null, true)
        edits = edits.filterNot { it.id == id } + edit
        persist()
        state.value = entries()
        AppBackend.removeMoon(appContext, pendingJson(), id)
    }

    fun prefer(id: String, endpoint: MoonEndpointRow?) {
        if (endpoint != null && applied.find { it.id == id }?.endpoints()?.contains(endpoint) != true) return
        choices = if (endpoint == null) choices - id else choices + (id to endpoint)
        preferences.edit().putString("endpoint-preferences", preferencesJson()).apply()
        state.value = entries()
        AppBackend.preferMoonEndpoint(appContext, preferencesJson(), id, endpoint)
    }

    fun applyDaemonSnapshot(nextApplied: List<MoonEntry>, nextChoices: Map<String, MoonEndpointRow>) {
        applied = nextApplied
        edits = emptyList()
        failures = emptyMap()
        choices = nextChoices
        state.value = entries()
        refreshPending.value = false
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
            id == activeProbe?.id || (id in current && !probe.running && previous[id]?.revision == current[id]?.revision)
        }
        applied = nextApplied
        edits = nextEdits
        failures = edits.mapNotNull { edit -> results.optional(edit.token)?.let { edit.token to it } }.toMap()
        if (changed) persist()
        state.value = entries()
        if (refreshPending.value) {
            state.value.filter { moon ->
                !moon.waiting && moon.revision != null && moon.roots.any { it.endpoints.isNotEmpty() }
            }.mapTo(queuedProbes) { ProbeRequest(it.id) }
            probeNext()
            refreshPending.value = false
        } else {
            queuedProbes.removeAll { it.id !in current }
        }
        return updated
    }

    private fun load(key: String) = runCatching {
        JSONArray(preferences.getString(key, "[]")).objects()
    }.getOrDefault(emptyList())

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
