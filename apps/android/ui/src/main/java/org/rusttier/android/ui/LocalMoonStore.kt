// Instantiable Moon orbit store preserving the standalone app's SharedPreferences schema.
package org.rusttier.android.ui

import android.content.Context
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

private data class MoonEdit(
    val token: String,
    val id: String,
    val seed: String?,
    val name: String?,
    val definition: String?,
    val remove: Boolean,
) {
    fun json(): JSONObject = JSONObject().put("token", token).put("id", id).put("seed", seed).put("name", name)
        .put("definition", definition).put("remove", remove)

    companion object {
        fun parse(value: JSONObject): MoonEdit? {
            val id = moonId(value.optString("id")) ?: return null
            val token = value.optString("token").takeIf(String::isNotEmpty) ?: return null
            val name = if (value.isNull("name")) null else value.optString("name")
            return MoonEdit(
                token,
                id,
                value.optionalString("seed"),
                name,
                value.optionalString("definition"),
                value.optBoolean("remove"),
            )
        }
    }
}

class LocalMoonStore(
    context: Context,
    private val onRefreshPeers: () -> Boolean,
    private val onAddMoon: (editsJson: String, id: String, seed: String?, name: String?, definition: String?) -> Unit,
    private val onRemoveMoon: (editsJson: String, id: String) -> Unit,
    private val onPreferEndpoint: (choicesJson: String, id: String, endpoint: MoonEndpointRow?) -> Unit,
    private val onProbeMoon: (id: String, endpoint: MoonEndpointRow?, requestJson: String) -> Boolean,
    private val nowMillis: () -> Long = System::currentTimeMillis,
    preferencesPrefix: String = "",
) {
    private val preferences = (context.applicationContext ?: context)
        .getSharedPreferences(prefixedPreferencesName(preferencesPrefix, "moon-orbits"), Context.MODE_PRIVATE)
    private var applied = load("applied").mapNotNull(MoonEntry::parse)
    private var edits = load("edits").mapNotNull(MoonEdit::parse)
    private var choices = load("endpoint-preferences").mapNotNull { value ->
        val world = moonId(value.optString("world")) ?: return@mapNotNull null
        val root = nodeId(value.optString("root")) ?: return@mapNotNull null
        val endpoint = value.optionalString("endpoint") ?: return@mapNotNull null
        world to MoonEndpointRow(root, endpoint)
    }.toMap()
    private var failures = emptyMap<String, String>()
    private val state = MutableStateFlow(entries())
    val view: StateFlow<List<MoonEntry>> = state.asStateFlow()
    private val probeState = MutableStateFlow<Map<String, MoonProbeState>>(emptyMap())
    val probes: StateFlow<Map<String, MoonProbeState>> = probeState.asStateFlow()
    private val refreshPending = MutableStateFlow(false)
    val refreshing: StateFlow<Boolean> = refreshPending.asStateFlow()

    private data class ProbeRequest(val id: String, val endpoint: MoonEndpointRow? = null) {
        fun json(): String = JSONObject()
            .put("world", id)
            .put("root", endpoint?.root)
            .put("endpoint", endpoint?.url)
            .toString()
    }

    private val queuedProbes = ArrayDeque<ProbeRequest>()
    private var activeProbe: ProbeRequest? = null

    fun refresh(): Boolean {
        if (refreshPending.value || activeProbe != null) return false
        val started = onRefreshPeers()
        refreshPending.value = started
        return started
    }

    fun probe(id: String, endpoint: MoonEndpointRow? = null): Boolean {
        if (refreshPending.value || activeProbe != null) return false
        queuedProbes.addLast(ProbeRequest(id, endpoint))
        return probeNext()
    }

    private fun probeNext(): Boolean {
        // The bridge carries one request at a time. Wait for its result before sending another.
        val request = queuedProbes.removeFirstOrNull() ?: return false
        val started = onProbeMoon(request.id, request.endpoint, request.json())
        activeProbe = request.takeIf { started }
        val previous = probeState.value[request.id]
        probeState.value = probeState.value + (
            request.id to MoonProbeState(
                running = started,
                unavailable = !started,
                rows = previous?.rows.orEmpty(),
                testedAt = previous?.testedAt.orEmpty(),
            )
        )
        if (!started) queuedProbes.clear()
        return started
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
        val resultRev = result.optionalLong("revision")
        if (moon == null || (resultRev != null && resultRev != moon.revision)) {
            probeState.value = probeState.value - id
        } else {
            val rows = result.optJSONArray("results").objects().map { row ->
                MoonProbeRow(
                    row.optString("root"),
                    row.optString("endpoint"),
                    row.optionalString("address"),
                    row.optString("outcome"),
                    row.optionalLong("elapsedMs"),
                )
            }
            val endpoint = request.endpoint
            val otherRows = if (endpoint == null) emptyList() else probeState.value[id]?.rows.orEmpty().filterNot {
                it.root == endpoint.root && it.endpoint == endpoint.url
            }
            val finished = nowMillis()
            val measured = rows.associate { MoonEndpointRow(it.root, it.endpoint) to finished }
            val previousTimes = if (endpoint == null) emptyMap() else probeState.value[id]?.testedAt.orEmpty() - endpoint
            probeState.value = probeState.value + (
                id to MoonProbeState(
                    unavailable = result.optBoolean("unavailable"),
                    rows = otherRows + rows,
                    testedAt = previousTimes + measured,
                )
            )
        }
        probeNext()
    }

    fun add(id: String, seed: String?, name: String, definition: String?) {
        val importedName = if (definition != null && name.isBlank()) null else name
        val edit = MoonEdit(UUID.randomUUID().toString(), id, seed, importedName, definition, false)
        edits = edits.filterNot { it.id == id } + edit
        persist()
        state.value = entries()
        onAddMoon(pendingJson(), id, seed, importedName, definition)
    }

    fun remove(id: String) {
        prefer(id, null)
        val edit = MoonEdit(UUID.randomUUID().toString(), id, null, "", null, true)
        edits = edits.filterNot { it.id == id } + edit
        persist()
        state.value = entries()
        onRemoveMoon(pendingJson(), id)
    }

    fun prefer(id: String, endpoint: MoonEndpointRow?) {
        if (endpoint != null && applied.find { it.id == id }?.endpoints()?.contains(endpoint) != true) return
        choices = if (endpoint == null) choices - id else choices + (id to endpoint)
        preferences.edit().putString("endpoint-preferences", preferencesJson()).apply()
        state.value = entries()
        onPreferEndpoint(preferencesJson(), id, endpoint)
    }

    fun applyDaemonSnapshot(nextApplied: List<MoonEntry>, nextChoices: Map<String, MoonEndpointRow>) {
        applied = nextApplied
        edits = emptyList()
        failures = emptyMap()
        choices = nextChoices
        state.value = entries()
        refreshPending.value = false
    }

    fun preferencesJson(): String = JSONArray(choices.map { (world, endpoint) ->
        JSONObject().put("world", world).put("root", endpoint.root).put("endpoint", endpoint.url)
    }).toString()

    fun pendingJson(): String = JSONArray(edits.map(MoonEdit::json)).toString()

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
        failures = edits.mapNotNull { edit -> results.optionalString(edit.token)?.let { edit.token to it } }.toMap()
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

    private fun load(key: String): List<JSONObject> = runCatching {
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
}
