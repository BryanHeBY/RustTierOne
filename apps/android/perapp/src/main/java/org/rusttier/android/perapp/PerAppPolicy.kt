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

/** Two-way UI selection mode for the per-app proxy picker. */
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
        require((mode == PerAppMode.All) == packages.isEmpty()) {
            "Only all-app routing can have an empty package list"
        }
        packages.forEach { require(isValidPackageName(it)) { "Invalid package name" } }
        return copy(packages = packages.toSortedSet())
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

        fun isValidPackageName(value: String): Boolean {
            if (value == "android") return true
            if (value.length !in 1..MAX_PACKAGE_NAME_LEN || '.' !in value) return false
            var segmentStart = true
            for (ch in value) {
                if (ch in 'a'..'z' || ch in 'A'..'Z') {
                    segmentStart = false
                } else if (segmentStart) {
                    return false
                } else if (ch == '.') {
                    segmentStart = true
                } else if (ch !in '0'..'9' && ch != '_') {
                    return false
                }
            }
            return !segmentStart
        }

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
            val mode = requireNotNull(PerAppMode.entries.find { it.key == json.opt("mode") }) {
                "Missing or invalid per-app mode"
            }
            val rawPackages = requireNotNull(json.optJSONArray("packages")) { "Missing per-app package list" }
            require(rawPackages.length() <= MAX_PACKAGES) { "Too many per-app packages" }
            val parsed = LinkedHashSet<String>()
            for (index in 0 until rawPackages.length()) {
                val pkg = rawPackages.opt(index)
                require(pkg is String && isValidPackageName(pkg)) { "Invalid package at index $index" }
                parsed.add(pkg)
            }
            fun flag(name: String, default: Boolean): Boolean {
                if (!json.has(name)) return default
                return requireNotNull(json.opt(name) as? Boolean) { "Invalid $name flag" }
            }
            return PerAppPolicy(
                mode = mode,
                packages = parsed,
                includeRoot = flag("includeRoot", false),
                allUsers = flag("allUsers", true),
            ).normalized()
        }
    }
}
