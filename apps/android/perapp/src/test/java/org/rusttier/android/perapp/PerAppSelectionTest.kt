package org.rusttier.android.perapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PerAppSelectionTest {
    private val apps = listOf(
        InstalledApp("com.example.user", "User App", isSystem = false, hasLauncher = true),
        InstalledApp("com.android.settings", "Settings", isSystem = true, hasLauncher = true),
        InstalledApp("com.android.hidden", "Hidden System", isSystem = true, hasLauncher = false),
    )

    @Test
    fun filtersSystemAppsUnlessSearchingOrSelected() {
        val defaultState = PerAppPickerState(loading = false, apps = apps)
        assertEquals(
            listOf("com.example.user", "com.android.settings"),
            defaultState.visibleApps.map(InstalledApp::packageName),
        )
        val searching = defaultState.copy(query = "hidden")
        assertEquals(
            listOf("com.android.hidden"),
            searching.visibleApps.map(InstalledApp::packageName),
        )
        val selectedHidden = defaultState.copy(selected = setOf("com.android.hidden"))
        assertTrue(selectedHidden.visibleApps.any { it.packageName == "com.android.hidden" })
    }

    @Test
    fun bulkActionsScopeToVisibleRowsAndSkipSystemOnSelectAll() {
        val allVisible = apps
        val selected = PerAppSelection.applyBulkAction(
            selected = emptySet(),
            visible = allVisible,
            action = AppBulkAction.SelectVisibleThirdParty,
        )
        assertEquals(setOf("com.example.user"), selected)
        val state = PerAppPickerState(
            loading = false,
            apps = apps,
            showSystemApps = true,
            selected = selected,
        )
        assertTrue(state.shouldOfferDeselectAll)
        val inverted = PerAppSelection.applyBulkAction(selected, allVisible, AppBulkAction.InvertVisible)
        assertEquals(setOf("com.android.settings", "com.android.hidden"), inverted)
        val cleared = PerAppSelection.applyBulkAction(inverted, allVisible, AppBulkAction.DeselectVisible)
        assertTrue(cleared.isEmpty())
        assertFalse(state.copy(selected = emptySet()).shouldOfferDeselectAll)
    }

    @Test
    fun pruneUninstalledPreservesSelectionWhenEnumerationFails() {
        val saved = setOf("com.example.keep", "com.example.gone")
        assertEquals(saved, PerAppSelection.pruneUninstalled(saved, emptySet()))
        assertEquals(
            setOf("com.example.keep"),
            PerAppSelection.pruneUninstalled(saved, setOf("com.example.keep")),
        )
    }
}
