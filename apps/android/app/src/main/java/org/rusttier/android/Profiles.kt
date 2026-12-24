// Persist local VPN profiles independently of Rust's active network membership.
package org.rusttier.android

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

private val networkIdPattern = Regex("[0-9a-f]{16}")

internal data class Profile(
    val id: String,
    val title: String = "",
    val managed: Boolean = true,
    val global: Boolean = false,
    val defaultRoute: Boolean = false,
    val dns: Boolean = false,
) {
    val flags: Int get() =
        (if (managed) 1 else 0) or (if (global) 2 else 0) or
            (if (defaultRoute) 4 else 0) or (if (dns) 8 else 0)

    fun json() = JSONObject()
        .put("id", id)
        .put("title", title)
        .put("managed", managed)
        .put("global", global)
        .put("defaultRoute", defaultRoute)
        .put("dns", dns)

    companion object {
        fun validId(id: String) = networkIdPattern.matches(id) && id.any { it != '0' }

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

internal class Profiles(context: Context) {
    private val preferences = context.getSharedPreferences("networks", Context.MODE_PRIVATE)
    private val saved = MutableStateFlow(load())
    val entries = saved.asStateFlow()

    fun find(id: String): Profile? = saved.value.firstOrNull { it.id == id }

    fun reload() {
        saved.value = load()
    }

    fun save(profile: Profile) {
        require(Profile.validId(profile.id))
        val updated = saved.value.map { if (it.id == profile.id) profile else it }
        saveAll(if (updated.any { it.id == profile.id }) updated else updated + profile)
    }

    fun remove(id: String) = saveAll(saved.value.filterNot { it.id == id })

    private fun saveAll(profiles: List<Profile>) {
        val encoded = JSONArray(profiles.map { it.json() }).toString()
        preferences.edit().putString("profiles", encoded).apply()
        saved.value = profiles
    }

    private fun load(): List<Profile> = runCatching {
        val array = JSONArray(preferences.getString("profiles", "[]"))
        (0 until array.length()).mapNotNull { array.optJSONObject(it)?.let(Profile::fromJson) }
            .distinctBy { it.id }
    }.getOrDefault(emptyList())
}
