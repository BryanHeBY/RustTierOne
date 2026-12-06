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

internal data class MoonEntry(
    val id: String,
    val seed: String? = null,
    val name: String = "",
    val waiting: Boolean = true,
    val direct: Boolean = false,
    val roots: List<MoonRoot> = emptyList(),
    val queued: Boolean = false,
    val error: String? = null,
) {
    fun json() = JSONObject().put("id", id).put("seed", seed).put("name", name)
        .put("waiting", waiting).put("directRootPath", direct).put("roots", JSONArray(roots.map(MoonRoot::json)))

    companion object {
        fun parse(value: JSONObject): MoonEntry? {
            val id = moonId(value.optString("id")) ?: return null
            val roots = value.optJSONArray("roots").objects().map { root ->
                val endpoints = root.optJSONArray("endpoints")?.let { values -> List(values.length(), values::getString) }.orEmpty()
                MoonRoot(root.optString("id"), endpoints)
            }
            return MoonEntry(id, value.optional("seed"), value.optString("name"), value.optBoolean("waiting"),
                value.optBoolean("directRootPath"), roots)
        }
    }
}

private data class MoonEdit(
    val token: String,
    val id: String,
    val seed: String?,
    val name: String,
    val definition: String?,
    val remove: Boolean,
) {
    fun json() = JSONObject().put("token", token).put("id", id).put("seed", seed).put("name", name)
        .put("definition", definition).put("remove", remove)

    companion object {
        fun parse(value: JSONObject): MoonEdit? {
            val id = moonId(value.optString("id")) ?: return null
            val token = value.optString("token").takeIf(String::isNotEmpty) ?: return null
            return MoonEdit(token, id, value.optional("seed"), value.optString("name"),
                value.optional("definition"), value.optBoolean("remove"))
        }
    }
}

internal class MoonSettings private constructor(context: Context) {
    private val preferences = context.getSharedPreferences("moon-orbits", Context.MODE_PRIVATE)
    private var applied = load("applied").mapNotNull(MoonEntry::parse)
    private var edits = load("edits").mapNotNull(MoonEdit::parse)
    private var failures = emptyMap<String, String>()
    private val state = MutableStateFlow(entries())
    val view = state.asStateFlow()

    fun add(id: String, seed: String?, name: String, definition: String?) {
        replace(MoonEdit(UUID.randomUUID().toString(), id, seed, name, definition, false))
    }

    fun remove(id: String) {
        replace(MoonEdit(UUID.randomUUID().toString(), id, null, "", null, true))
    }

    fun pendingJson() = JSONArray(edits.map(MoonEdit::json)).toString()

    fun receive(encoded: String): Boolean {
        val snapshot = JSONObject(encoded)
        val results = snapshot.getJSONObject("results")
        val nextApplied = snapshot.getJSONArray("entries").objects().mapNotNull(MoonEntry::parse)
        val nextEdits = edits.filter { !results.has(it.token) || !results.isNull(it.token) }
        val updated = edits != nextEdits
        val changed = applied != nextApplied || updated
        applied = nextApplied
        edits = nextEdits
        failures = edits.mapNotNull { edit -> results.optional(edit.token)?.let { edit.token to it } }.toMap()
        if (changed) persist()
        state.value = entries()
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
            val entry = rows[edit.id] ?: MoonEntry(edit.id, edit.seed, edit.name)
            rows[edit.id] = entry.copy(queued = true, error = failure)
        }
        return rows.values.toList()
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
