package org.rusttier.android.ui

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test
import org.rusttier.android.perapp.PerAppPickerState
import org.rusttier.android.perapp.PerAppPolicy

class PerAppDraftTest {
    private class Host : RustTierPerAppHost {
        override val summaryFlow = MutableStateFlow(PerAppRuntimeSummary())
        var writes = 0
        override suspend fun loadSummary() = summaryFlow.value
        override suspend fun savePolicy(policy: PerAppPolicy): Result<PerAppRuntimeSummary> {
            writes++
            return Result.success(PerAppRuntimeSummary(policy))
        }
    }

    @Test
    fun independentReadbackMustMatchBeforeClosing() {
        val host = Host()
        val draft = PerAppPickerState(selected = setOf("com.app"))
        assertThrows(IllegalStateException::class.java) { runBlocking { savePerAppDraft(host, draft, "mismatch") } }
        host.summaryFlow.value = PerAppRuntimeSummary(draft.toPolicy(), loadFailed = true)
        assertThrows(IllegalStateException::class.java) { runBlocking { savePerAppDraft(host, draft, "mismatch") } }
        host.summaryFlow.value = PerAppRuntimeSummary(draft.toPolicy())
        assertEquals(host.summaryFlow.value, runBlocking { savePerAppDraft(host, draft, "mismatch") })
    }

    @Test
    fun unsupportedOrFailedReadsNeverAdvertiseAllApps() {
        val ready = PerAppPickerNotice()
        assertTrue(ready.showSelectionHint)
        assertFalse(ready.copy(lastError = "Failed to apply policy").showSelectionHint)
        assertFalse(ready.copy(loadFailed = true).showSelectionHint)
        assertFalse(ready.copy(supported = false).showSelectionHint)
    }

    @Test
    fun oversizeDraftNeverCallsTheHost() {
        val host = Host()
        val draft = PerAppPickerState(selected = (1..4097).map { "com.app$it" }.toSet())
        assertThrows(IllegalArgumentException::class.java) { runBlocking { savePerAppDraft(host, draft, "mismatch") } }
        assertEquals(0, host.writes)
    }
}
