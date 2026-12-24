// Pure-Kotlin per-app routing policy model shared by RustTier clients and external hosts.
package org.rusttier.android.perapp

import org.json.JSONArray
import org.json.JSONObject

/** Canonical routing mode persisted by clients and enforced by the KSU daemon. */
enum class PerAppMode(val key: String) {
    /** Route all UIDs/apps through RustTier. */
    All("all"),

    /** Route only selected packages through RustTier. */
    Allow("allow"),

    /** Route all apps except selected packages through RustTier. */
    Exclude("exclude");

    companion object {
        fun fromKey(raw: String?): PerAppMode? =
            entries.firstOrNull { it.key == raw?.trim()?.lowercase() }
    }
}

/** Two-way UI selection mode matching meowz-android's Per-App Proxy UX. */
enum class PerAppSelectionMode {
    Proxy,
    Bypass,
}

/** Validated per-app routing configuration using package names as the durable source of truth. */
data class PerAppPolicy(
    val mode: PerAppMode = PerAppMode.All,
    val packages: Set<String> = emptySet(),
    val includeRoot: Boolean = false,
    val allUsers: Boolean = true,
) {
    fun normalized(): PerAppPolicy {
        require(packages.size <= MAX_PACKAGES) { "At most $MAX_PACKAGES packages are supported" }
        val clean = packages.asSequence()
            .map(String::trim)
            .filter(String::isNotEmpty)
            .onEach { require(isValidPackageName(it)) { "Invalid package name: $it" } }
            .toSortedSet()
        return if (mode == PerAppMode.All) {
            copy(packages = emptySet())
        } else {
            copy(packages = clean)
        }
    }

    /** Convert a canonical policy into the two-way UI toggle (empty All defaults to Proxy). */
    fun toUiSelectionMode(): PerAppSelectionMode = when (mode) {
        PerAppMode.Exclude -> PerAppSelectionMode.Bypass
        PerAppMode.All, PerAppMode.Allow -> PerAppSelectionMode.Proxy
    }

    fun toJson(): JSONObject {
        val canonical = normalized()
        val array = JSONArray()
        canonical.packages.forEach(array::put)
        return JSONObject()
            .put("mode", canonical.mode.key)
            .put("packages", array)
            .put("includeRoot", canonical.includeRoot)
            .put("allUsers", canonical.allUsers)
    }

    companion object {
        const val MAX_PACKAGES = 4096
        const val MAX_PACKAGE_NAME_LEN = 255

        fun isValidPackageName(value: String): Boolean =
            value.isNotEmpty() &&
                value.length <= MAX_PACKAGE_NAME_LEN &&
                value.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '_' || it == '.' }

        /**
         * Build a canonical policy from the two-way UI controls.
         *
         * An empty package selection always disables per-app filtering (`PerAppMode.All`)
         * so all apps continue to use RustTier.
         */
        fun fromUiSelection(
            selectionMode: PerAppSelectionMode,
            packages: Set<String>,
            includeRoot: Boolean = false,
            allUsers: Boolean = true,
        ): PerAppPolicy {
            if (packages.isEmpty()) {
                return PerAppPolicy(
                    mode = PerAppMode.All,
                    packages = emptySet(),
                    includeRoot = includeRoot,
                    allUsers = allUsers,
                )
            }
            val mode = when (selectionMode) {
                PerAppSelectionMode.Proxy -> PerAppMode.Allow
                PerAppSelectionMode.Bypass -> PerAppMode.Exclude
            }
            return PerAppPolicy(mode, packages, includeRoot, allUsers).normalized()
        }

        fun fromJson(json: JSONObject): PerAppPolicy {
            val mode = PerAppMode.fromKey(json.optString("mode")) ?: PerAppMode.All
            val rawPackages = json.optJSONArray("packages")
            val parsed = LinkedHashSet<String>()
            if (rawPackages != null) {
                for (index in 0 until rawPackages.length()) {
                    val pkg = rawPackages.optString(index).trim()
                    if (isValidPackageName(pkg)) {
                        parsed.add(pkg)
                    }
                }
            }
            return PerAppPolicy(
                mode = mode,
                packages = parsed,
                includeRoot = json.optBoolean("includeRoot", false),
                allUsers = json.optBoolean("allUsers", true),
            ).normalized()
        }
    }
}
