// Export and parse plain-text per-app package lists (compatible with meowz, v2rayNG, SagerNet).
package org.rusttier.android.perapp

/** Parsed plain-text import: [selectionMode] is null when the text had no mode header. */
data class ParsedPerAppList(
    val selectionMode: PerAppSelectionMode?,
    val packages: Set<String>,
)

object PerAppListCodec {
    fun encode(selectionMode: PerAppSelectionMode, packages: Collection<String>): String {
        val header = when (selectionMode) {
            PerAppSelectionMode.Proxy -> "proxy"
            PerAppSelectionMode.Bypass -> "bypass"
        }
        val clean = packages.asSequence()
            .map(String::trim)
            .filter(PerAppPolicy::isValidPackageName)
            .toSortedSet()
        return (listOf(header) + clean).joinToString("\n")
    }

    fun encode(policy: PerAppPolicy): String = encode(policy.toUiSelectionMode(), policy.packages)

    /**
     * Parse clipboard or shared text into an optional mode override and deduplicated valid packages.
     * Returns null when no usable lines remain.
     */
    fun parse(text: String): ParsedPerAppList? {
        val lines = text.removePrefix("\uFEFF")
            .lines()
            .map(String::trim)
            .filter { it.isNotEmpty() && !it.startsWith('#') }
        if (lines.isEmpty()) return null
        val (mode, rawPackages) = when (lines.first().lowercase()) {
            "proxy", "allow", "false" -> PerAppSelectionMode.Proxy to lines.drop(1)
            "bypass", "exclude", "true" -> PerAppSelectionMode.Bypass to lines.drop(1)
            else -> null to lines
        }
        val packages = rawPackages.asSequence()
            .filter(PerAppPolicy::isValidPackageName)
            .toSortedSet()
        if (mode == null && packages.isEmpty()) return null
        return ParsedPerAppList(mode, packages)
    }
}
