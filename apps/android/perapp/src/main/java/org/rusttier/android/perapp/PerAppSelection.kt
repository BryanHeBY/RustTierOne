// Pure selection, filtering, and bulk-action helpers for per-app proxy pickers.
package org.rusttier.android.perapp

/** Bulk actions scoped strictly to the currently visible rows. */
enum class AppBulkAction {
    SelectVisibleThirdParty,
    DeselectVisible,
    InvertVisible,
}

/** UI state shared by per-app pickers inside RustTier clients or embedding apps. */
data class PerAppPickerState(
    val loading: Boolean = true,
    val selectionMode: PerAppSelectionMode = PerAppSelectionMode.Proxy,
    val selected: Set<String> = emptySet(),
    val includeRoot: Boolean = false,
    val allUsers: Boolean = true,
    val query: String = "",
    val showSystemApps: Boolean = false,
    val apps: List<InstalledApp> = emptyList(),
) {
    /** Filtered app list shared by row rendering and bulk selection menu actions. */
    val visibleApps: List<InstalledApp>
        get() {
            val search = query.trim()
            return apps.filter { app ->
                if (search.isNotEmpty()) {
                    // Explicit search may locate system packages even when hidden in the default list.
                    app.label.contains(search, ignoreCase = true) ||
                        app.packageName.contains(search, ignoreCase = true)
                } else {
                    showSystemApps || !app.isSystem || app.hasLauncher || app.packageName in selected
                }
            }
        }

    val hasVisibleThirdParty: Boolean
        get() = visibleApps.any { !it.isSystem }

    val shouldOfferDeselectAll: Boolean
        get() {
            val visible = visibleApps
            return visible.any { it.packageName in selected } &&
                visible.none { !it.isSystem && it.packageName !in selected }
        }

    fun toPolicy(): PerAppPolicy =
        PerAppPolicy.fromUiSelection(selectionMode, selected, includeRoot, allUsers)
}

/** Pure helpers for mutating selected package sets. */
object PerAppSelection {
    fun toggleApp(selected: Set<String>, packageName: String): Set<String> =
        if (packageName in selected) selected - packageName else selected + packageName

    fun applyBulkAction(
        selected: Set<String>,
        visible: List<InstalledApp>,
        action: AppBulkAction,
    ): Set<String> {
        val visibleIds = visible.mapTo(mutableSetOf()) { it.packageName }
        return when (action) {
            AppBulkAction.SelectVisibleThirdParty ->
                selected + visible.filterNot(InstalledApp::isSystem).map(InstalledApp::packageName)
            AppBulkAction.DeselectVisible -> selected - visibleIds
            AppBulkAction.InvertVisible -> (selected - visibleIds) + (visibleIds - selected)
        }
    }

    /**
     * Drop uninstalled packages using a complete census.
     *
     * When [installedPackages] is empty (enumeration failed), preserve [selected] untouched.
     */
    fun pruneUninstalled(selected: Set<String>, installedPackages: Set<String>): Set<String> =
        if (installedPackages.isEmpty()) selected else selected intersect installedPackages
}
