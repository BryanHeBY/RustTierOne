// Instantiable Moon orbit store preserving the standalone app's SharedPreferences schema.
package org.rusttier.android.ui

import android.content.Context
import android.content.SharedPreferences
import android.os.Handler
import android.os.Looper
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

/** Stable, non-sensitive codes shared by native receipts, daemon adapters and stored edits. */
enum class MoonEditFailure(val code: String) {
    Busy("busy"),
    Timeout("timeout"),
    Rejected("rejected"),
    Cancelled("cancelled"),
    Revoked("revoked"),
    Unconfirmed("unconfirmed");

    companion object {
        /** Unknown legacy values and raw exception text must never reach storage or the screen. */
        fun fromCode(code: String?): MoonEditFailure =
            entries.firstOrNull { it.code == code } ?: Unconfirmed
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
    fun json(): JSONObject = JSONObject().put("token", token).put("id", id).put("seed", seed).put("name", name)
        .put("definition", definition).put("remove", remove)

    fun matches(entry: MoonEntry?): Boolean {
        if (remove) return entry == null
        return entry != null && (seed == null || entry.seed == seed) &&
            (name == null || entry.name == name.trim()) &&
            (definition == null || (!entry.waiting && entry.revision != null))
    }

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

/** Main-thread store. A command remains visible until a receipt and its readback agree. */
class LocalMoonStore internal constructor(
    private val preferences: SharedPreferences,
    private val onRefreshPeers: () -> Boolean,
    private val onAddMoon: (editsJson: String, id: String, seed: String?, name: String?, definition: String?) -> Unit,
    private val onRemoveMoon: (editsJson: String, id: String) -> Unit,
    private val onPreferEndpoint: (choicesJson: String, id: String, endpoint: MoonEndpointRow?) -> Unit,
    private val onProbeMoon: (id: String, endpoint: MoonEndpointRow?, requestJson: String) -> Boolean,
    private val nowMillis: () -> Long = System::currentTimeMillis,
    private val scheduleTimeout: (Runnable) -> () -> Unit,
) {
    constructor(
        context: Context,
        onRefreshPeers: () -> Boolean,
        onAddMoon: (editsJson: String, id: String, seed: String?, name: String?, definition: String?) -> Unit,
        onRemoveMoon: (editsJson: String, id: String) -> Unit,
        onPreferEndpoint: (choicesJson: String, id: String, endpoint: MoonEndpointRow?) -> Unit,
        onProbeMoon: (id: String, endpoint: MoonEndpointRow?, requestJson: String) -> Boolean,
        nowMillis: () -> Long = System::currentTimeMillis,
        preferencesPrefix: String = "",
    ) : this(
        (context.applicationContext ?: context).getSharedPreferences(
            prefixedPreferencesName(preferencesPrefix, "moon-orbits"), Context.MODE_PRIVATE,
        ),
        onRefreshPeers, onAddMoon, onRemoveMoon, onPreferEndpoint, onProbeMoon, nowMillis,
        scheduleTimeout = schedule@{ task ->
            val handler = Handler(Looper.getMainLooper())
            handler.postDelayed(task, 30_000)
            return@schedule { handler.removeCallbacks(task) }
        },
    )

    private var applied = load("applied").mapNotNull(MoonEntry::parse)
    private var edits = load("edits").mapNotNull(MoonEdit::parse)
    private var choices = load("endpoint-preferences").mapNotNull { value ->
        val world = moonId(value.optString("world")) ?: return@mapNotNull null
        val root = nodeId(value.optString("root")) ?: return@mapNotNull null
        val endpoint = value.optionalString("endpoint") ?: return@mapNotNull null
        world to MoonEndpointRow(root, endpoint)
    }.toMap()
    // Interrupted submissions cannot be replayed safely. Offline edits were never submitted.
    private val cancelEditTimers = mutableMapOf<String, () -> Unit>()
    private var failures = load("failures").associate {
        it.optString("token") to MoonEditFailure.fromCode(it.optString("reason"))
    }.filterKeys { token -> edits.any { it.token == token } }
    private val state = MutableStateFlow(entries())
    val view: StateFlow<List<MoonEntry>> = state.asStateFlow()
    private val probeState = MutableStateFlow<Map<String, MoonProbeState>>(emptyMap())
    val probes: StateFlow<Map<String, MoonProbeState>> = probeState.asStateFlow()
    private val refreshPending = MutableStateFlow(false)
    val refreshing: StateFlow<Boolean> = refreshPending.asStateFlow()

    private data class ProbeRequest(
        val id: String,
        val revision: Long?,
        val endpoint: MoonEndpointRow? = null,
        val token: String = UUID.randomUUID().toString(),
    ) {
        fun json(): String = JSONObject()
            .put("world", id).put("requestId", token).put("revision", revision)
            .put("root", endpoint?.root).put("endpoint", endpoint?.url).toString()
    }

    private val queuedProbes = ArrayDeque<ProbeRequest>()
    private var activeProbe: ProbeRequest? = null
    private var cancelTimeout: (() -> Unit)? = null

    fun refresh(): Boolean {
        if (refreshPending.value || activeProbe != null || !onRefreshPeers()) return false
        // Native publishes changes only. An unchanged snapshot might never arrive.
        state.value.filter { !it.removing && !it.waiting && it.revision != null && it.endpoints().isNotEmpty() }
            .mapTo(queuedProbes) { ProbeRequest(it.id, it.revision) }
        refreshPending.value = queuedProbes.isNotEmpty()
        probeNext()
        return true
    }

    fun probe(id: String, endpoint: MoonEndpointRow? = null): Boolean {
        if (refreshPending.value || activeProbe != null) return false
        val moon = state.value.find { it.id == id && !it.removing } ?: return false
        if (endpoint != null && endpoint !in moon.endpoints()) return false
        queuedProbes.addLast(ProbeRequest(id, moon.revision, endpoint))
        return probeNext()
    }

    private fun probeNext(): Boolean {
        while (queuedProbes.isNotEmpty()) {
            val request = queuedProbes.removeFirst()
            if (state.value.none { it.id == request.id && !it.removing && it.revision == request.revision }) continue
            activeProbe = request
            val previous = probeState.value[request.id] ?: MoonProbeState()
            probeState.value += request.id to previous.copy(
                running = true, unavailable = false, errorStage = null, revision = request.revision,
            )
            cancelTimeout = scheduleTimeout(Runnable {
                if (activeProbe == request) finishProbe(request, "timeout")
            })
            val accepted = runCatching { onProbeMoon(request.id, request.endpoint, request.json()) }.getOrDefault(false)
            if (accepted || activeProbe != request) return accepted
            dismissProbe()
            probeState.value += request.id to MoonProbeState(
                unavailable = true, errorStage = "submission", revision = request.revision,
            )
        }
        refreshPending.value = false
        return false
    }

    private fun dismissProbe() {
        cancelTimeout?.invoke()
        cancelTimeout = null
        activeProbe = null
    }

    private fun finishProbe(request: ProbeRequest, reason: String) {
        dismissProbe()
        probeState.value += request.id to MoonProbeState(
            unavailable = true, errorStage = reason, revision = request.revision,
        )
        probeNext()
    }

    fun clearProbes() {
        dismissProbe()
        queuedProbes.clear()
        refreshPending.value = false
        probeState.value = emptyMap()
    }

    fun receiveProbe(encoded: String) {
        val result = runCatching { JSONObject(encoded) }.getOrNull() ?: return
        val id = moonId(result.optString("id")) ?: return
        val request = activeProbe?.takeIf { it.id == id && it.token == result.optString("requestId") } ?: return
        val moon = applied.find { it.id == id }
        if (moon == null || moon.revision != request.revision) return finishProbe(request, "target")
        if (result.optBoolean("unavailable")) {
            return finishProbe(request, result.optionalString("errorStage") ?: "unavailable")
        }
        if (result.optionalLong("revision") != request.revision) return finishProbe(request, "target")
        val endpoint = request.endpoint
        val expected = endpoint?.let { setOf(it) } ?: moon.endpoints().toSet()
        val rows = result.optJSONArray("results").objects().map { row ->
            MoonProbeRow(
                row.optString("root"), row.optString("endpoint"), row.optionalString("address"),
                row.optString("outcome"), row.optionalLong("elapsedMs"),
            )
        }
        if (rows.isEmpty() || rows.any { MoonEndpointRow(it.root, it.endpoint) !in expected }) {
            return finishProbe(request, "target")
        }
        dismissProbe()
        val previous = probeState.value[id].takeIf { endpoint != null }
        val otherRows = previous?.rows.orEmpty().filterNot { MoonEndpointRow(it.root, it.endpoint) in expected }
        val finished = nowMillis()
        val measured = rows.associate { MoonEndpointRow(it.root, it.endpoint) to finished }
        probeState.value += id to MoonProbeState(
            rows = otherRows + rows, testedAt = previous?.testedAt.orEmpty() + measured, revision = request.revision,
        )
        probeNext()
    }

    fun add(id: String, seed: String?, name: String, definition: String?) {
        val importedName = if (definition != null && name.isBlank()) null else name
        submit(MoonEdit(UUID.randomUUID().toString(), id, seed, importedName, definition, false))
    }

    fun remove(id: String) {
        submit(MoonEdit(UUID.randomUUID().toString(), id, null, "", null, true))
    }

    private fun submit(edit: MoonEdit) {
        operationId(edit.id)?.let {
            cancelEditTimers.remove(it)?.invoke()
            failures = failures - it
        }
        edits = edits.filterNot { it.id == edit.id } + edit
        persist()
        state.value = entries()
        if (edit.remove) invalidateProbes()
        if (!isPending(edit.token)) return
        try {
            if (edit.remove) onRemoveMoon(pendingJson(), edit.id)
            else onAddMoon(pendingJson(), edit.id, edit.seed, edit.name, edit.definition)
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            rejectEdit(edit.token, MoonEditFailure.Cancelled)
            throw cancelled
        } catch (_: Exception) {
            rejectEdit(edit.token)
        }
    }

    fun prefer(id: String, endpoint: MoonEndpointRow?) {
        if (endpoint != null && applied.find { it.id == id }?.endpoints()?.contains(endpoint) != true) return
        choices = if (endpoint == null) choices - id else choices + (id to endpoint)
        preferences.edit().putString("endpoint-preferences", preferencesJson()).apply()
        state.value = entries()
        onPreferEndpoint(preferencesJson(), id, endpoint)
    }

    fun operationId(id: String): String? = edits.find { it.id == id }?.token

    /** Retain the captured token across asynchronous work. A replacement gets a fresh token. */
    fun isPending(token: String): Boolean = token !in failures && edits.any { it.token == token }

    /** Start one deadline once the host dispatches the command. Offline drafts have no deadline. */
    fun markSubmitted(token: String): Boolean {
        if (!isPending(token)) return false
        if (token !in cancelEditTimers) {
            startDeadline(token)
            persist()
        }
        return true
    }

    private fun startDeadline(token: String, onExpired: () -> Unit = {}) {
        cancelEditTimers[token] = scheduleTimeout(Runnable {
            if (isPending(token)) {
                rejectEdit(token, MoonEditFailure.Timeout)
                onExpired()
            }
        })
    }

    /** A native VPN session receives all outstanding edits through a single watch channel. */
    fun markBatchSubmitted(edits: String, onExpired: () -> Unit = {}): String {
        val tokens = JSONArray(edits).objects().mapTo(hashSetOf()) { it.getString("token") }
        val pending = this.edits.filter { it.token in tokens && it.token !in failures }
        val fresh = pending.filterNot { it.token in cancelEditTimers }
        if (fresh.isNotEmpty()) {
            fresh.forEach { startDeadline(it.token, onExpired) }
            persist()
        }
        return JSONArray(pending.map(MoonEdit::json)).toString()
    }

    /** KernelSU must not replay an interrupted command against a different daemon. */
    fun markInterruptedEdits(reason: MoonEditFailure = MoonEditFailure.Unconfirmed) {
        val interrupted = edits.filter { isPending(it.token) }
        if (interrupted.isEmpty()) return
        interrupted.forEach { cancelEditTimers.remove(it.token)?.invoke() }
        failures = failures + interrupted.associate { it.token to reason }
        persist()
        state.value = entries()
    }

    /** Only the first terminal outcome for this request can change its status. */
    fun rejectEdit(token: String, reason: MoonEditFailure = MoonEditFailure.Unconfirmed) {
        if (!isPending(token)) return
        cancelEditTimers.remove(token)?.invoke()
        failures = failures + (token to reason)
        persist()
        state.value = entries()
    }

    fun retry(id: String, expectedToken: String? = operationId(id)): Boolean {
        val edit = edits.find {
            it.id == id && it.token == expectedToken && it.token in failures
        } ?: return false
        submit(edit.copy(token = UUID.randomUUID().toString()))
        return true
    }

    fun applyDaemonSnapshot(
        nextApplied: List<MoonEntry>,
        nextChoices: Map<String, MoonEndpointRow>,
        confirmedToken: String? = null,
    ) {
        if (confirmedToken != null && !isPending(confirmedToken)) return
        val results = JSONObject()
        if (confirmedToken != null) results.put(confirmedToken, JSONObject.NULL)
        choices = nextChoices
        reconcile(nextApplied, results)
    }

    fun preferencesJson(): String = JSONArray(choices.map { (world, endpoint) ->
        JSONObject().put("world", world).put("root", endpoint.root).put("endpoint", endpoint.url)
    }).toString()

    /** Includes queued edits and in-flight requests, never a previously failed request. */
    fun pendingJson(): String = JSONArray(edits.filterNot { it.token in failures }.map(MoonEdit::json)).toString()

    /**
     * Supply the entries from the matching Hosted readback after an Applied receipt.
     * An absent or malformed readback never proves removal. Pass the original local
     * edit token, not the native management token.
     */
    fun confirmEdit(token: String, entriesJson: String): Boolean {
        if (!isPending(token)) return false
        val entries = runCatching { JSONArray(entriesJson) }.getOrNull()
        return receiveResults(entries, JSONObject().put(token, JSONObject.NULL))
    }

    fun receive(encoded: String): Boolean {
        val snapshot = runCatching { JSONObject(encoded) }.getOrNull() ?: return false
        val results = snapshot.optJSONObject("results") ?: return false
        if (results.length() > 0 && results.keys().asSequence().none(::isPending)) return false
        return receiveResults(snapshot.optJSONArray("entries"), results)
    }

    private fun receiveResults(entries: JSONArray?, results: JSONObject): Boolean {
        val nextApplied = runCatching { entries?.objects()?.mapNotNull(MoonEntry::parse) }.getOrNull()
        if (entries == null || nextApplied == null || nextApplied.size != entries.length() ||
            nextApplied.distinctBy(MoonEntry::id).size != nextApplied.size
        ) {
            // A failed read is not evidence that a removed Moon is absent.
            edits.filter { results.has(it.token) }.forEach {
                rejectEdit(it.token, MoonEditFailure.fromCode(results.optString(it.token)))
            }
            return false
        }
        return reconcile(nextApplied, results)
    }

    private fun reconcile(nextApplied: List<MoonEntry>, results: JSONObject): Boolean {
        val oldFailures = failures
        val completed = edits.filter { it.token !in failures && results.has(it.token) }
        completed.forEach { cancelEditTimers.remove(it.token)?.invoke() }
        val accepted = completed.filter { results.isNull(it.token) }
        val byWorld = nextApplied.associateBy(MoonEntry::id)
        val confirmed = accepted.filter { it.matches(byWorld[it.id]) }
        val removed = confirmed.filter(MoonEdit::remove).map(MoonEdit::id)
        val changed = applied != nextApplied || confirmed.isNotEmpty()
        applied = nextApplied
        edits = edits - confirmed.toSet()
        failures = oldFailures + (completed - confirmed.toSet()).associate {
            it.token to MoonEditFailure.fromCode(results.optString(it.token))
        }
        if (changed || failures != oldFailures) persist()
        if (removed.any { it in choices }) {
            choices = choices - removed.toSet()
            preferences.edit().putString("endpoint-preferences", preferencesJson()).apply()
            onPreferEndpoint(preferencesJson(), removed.first(), null)
        }
        state.value = entries()
        invalidateProbes()
        return confirmed.isNotEmpty()
    }

    private fun invalidateProbes() {
        val current = state.value.filterNot(MoonEntry::removing).associateBy(MoonEntry::id)
        probeState.value = probeState.value.filter { (id, result) ->
            id in current && result.revision == current[id]?.revision
        }
        val active = activeProbe
        if (active != null && active.id !in probeState.value) {
            dismissProbe()
            probeNext()
        }
    }

    private fun load(key: String): List<JSONObject> = runCatching {
        JSONArray(preferences.getString(key, "[]")).objects()
    }.getOrDefault(emptyList())

    private fun persist() {
        // An in-flight request without a terminal receipt becomes unconfirmed on process death.
        val receipts = failures + cancelEditTimers.keys.associateWith { MoonEditFailure.Unconfirmed }
        preferences.edit().putString("applied", JSONArray(applied.map(MoonEntry::json)).toString())
            .putString("failures", JSONArray(receipts.map { (token, reason) ->
                JSONObject().put("token", token).put("reason", reason.code)
            }).toString())
            .putString("edits", JSONArray(edits.map(MoonEdit::json)).toString()).apply()
    }

    private fun entries(): List<MoonEntry> {
        val rows = applied.associateByTo(linkedMapOf(), MoonEntry::id)
        for (edit in edits) {
            val failure = failures[edit.token]
            val entry = rows[edit.id] ?: MoonEntry(edit.id, edit.seed, edit.name.orEmpty())
            rows[edit.id] = entry.copy(queued = true, error = failure?.code, removing = edit.remove, editToken = edit.token)
        }
        return rows.values.map { it.copy(preferred = choices[it.id]) }
    }
}
