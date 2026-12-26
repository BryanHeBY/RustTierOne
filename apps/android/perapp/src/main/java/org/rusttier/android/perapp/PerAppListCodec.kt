// Export and preview plain-text per-app package lists.
package org.rusttier.android.perapp

/** No header means the picker keeps its current mode. Empty previews cannot be applied. */
data class ParsedPerAppList(
    val selectionMode: PerAppSelectionMode?,
    val packages: Set<String>,
    val invalid: Int = 0,
    val duplicates: Int = 0,
    val uninstalled: Int = 0,
) {
    val needsConfirmation get() = invalid + duplicates + uninstalled != 0
}

sealed interface PerAppImport {
    data class Preview(val list: ParsedPerAppList) : PerAppImport
    data object TooLarge : PerAppImport
    data object CatalogUnavailable : PerAppImport
}

object PerAppListCodec {
    // Also bound comments, repeated names and rejected rows independently of the unique package cap.
    const val MAX_TEXT_CHARS = 2 * 1024 * 1024
    const val MAX_LINES = 16384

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

    fun parse(text: String): ParsedPerAppList? =
        (preview(text) as? PerAppImport.Preview)?.list?.takeIf { it.packages.isNotEmpty() }

    /** Pass null only if the caller does not require an installation check. */
    fun preview(text: String, installedPackages: Set<String>? = null): PerAppImport {
        if (text.length > MAX_TEXT_CHARS) return PerAppImport.TooLarge
        if (installedPackages != null && installedPackages.isEmpty()) return PerAppImport.CatalogUnavailable
        var mode: PerAppSelectionMode? = null
        var first = true
        var invalid = 0
        var duplicates = 0
        val seen = sortedSetOf<String>()
        for ((index, raw) in text.removePrefix("\uFEFF").lineSequence().withIndex()) {
            if (index >= MAX_LINES) return PerAppImport.TooLarge
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith('#')) continue
            if (first) {
                first = false
                mode = when (line.lowercase()) {
                    "proxy", "allow", "false" -> PerAppSelectionMode.Proxy
                    "bypass", "exclude", "true" -> PerAppSelectionMode.Bypass
                    else -> null
                }
                if (mode != null) continue
            }
            when {
                !PerAppPolicy.isValidPackageName(line) -> invalid++
                !seen.add(line) -> duplicates++
                seen.size > PerAppPolicy.MAX_PACKAGES -> return PerAppImport.TooLarge
            }
        }
        val applied = if (installedPackages == null) seen else seen intersect installedPackages
        return PerAppImport.Preview(ParsedPerAppList(mode, applied, invalid, duplicates, seen.size - applied.size))
    }
}
