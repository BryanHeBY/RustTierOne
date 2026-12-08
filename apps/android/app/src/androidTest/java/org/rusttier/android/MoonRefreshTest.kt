package org.rusttier.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MoonRefreshTest {
    private val endpoint = MoonEndpointRow("aaaaaaaaab", "udp://example.org:9993")
    private val loaded = MoonEntry(
        id = "000000aaaaaaaaab", waiting = false, revision = 1,
        roots = listOf(MoonRoot(endpoint.root, listOf(endpoint.url))),
    )

    @Test
    fun onlyLoadedSignedEndpointsBecomeDueAndCompletionStartsCadence() {
        assertTrue(loaded.autoProbeDue(0, null))
        assertFalse(loaded.copy(waiting = true).autoProbeDue(0, null))
        assertFalse(loaded.copy(queued = true).autoProbeDue(0, null))
        assertFalse(loaded.copy(revision = null).autoProbeDue(0, null))
        assertFalse(loaded.copy(roots = emptyList()).autoProbeDue(0, null))
        assertFalse(loaded.autoProbeDue(53_999, 24_000))
        assertTrue(loaded.autoProbeDue(54_000, 24_000))
    }

    @Test
    fun explicitWholeWorldProbeCanReportPendingWithoutProbingAnUnsignedEndpoint() {
        val waiting = loaded.copy(waiting = true, revision = null, roots = emptyList())
        assertTrue(waiting.allowsProbeDispatch(MoonProbeRequest(waiting.id)))
        assertFalse(waiting.allowsProbeDispatch(MoonProbeRequest(waiting.id, automatic = true)))
        assertFalse(waiting.allowsProbeDispatch(MoonProbeRequest(waiting.id, endpoint)))
        assertTrue(loaded.allowsProbeDispatch(MoonProbeRequest(loaded.id, endpoint)))
        assertFalse(loaded.allowsProbeDispatch(MoonProbeRequest(loaded.id, endpoint.copy(url = "udp://other.example:9993"))))
    }

    @Test
    fun unavailableNativeDispatchBacksOffAutomaticButNotManual() {
        val cadence = MoonProbeCadence()
        val other = loaded.copy(id = "000000aaaaaaaabb")
        cadence.failedDispatch(loaded.id, automatic = false, now = 10_000)
        assertTrue(cadence.due(loaded, 10_001))
        cadence.failedDispatch(loaded.id, automatic = true, now = 11_000)
        assertFalse(cadence.due(loaded, 13_000))
        assertFalse(cadence.due(loaded, 40_999))
        assertTrue(cadence.due(other, 13_000))
        assertTrue(cadence.due(loaded, 41_000))
    }

    @Test
    fun fullWorldRequestsCoverAnEndpointButNotAnotherWorld() {
        val focused = MoonProbeRequest(loaded.id, endpoint)
        val automatic = MoonProbeRequest(loaded.id, automatic = true)
        assertTrue(automatic.covers(focused))
        assertFalse(focused.covers(automatic))
        assertFalse(automatic.covers(focused.copy(id = "000000aaaaaaaabb")))
        assertFalse(focused.covers(focused.copy(endpoint = endpoint.copy(url = "tcp://example.org:9993"))))
    }

    @Test
    fun expiryUsesMonotonicCompletionAndDoesNotEraseActiveWork() {
        val row = MoonProbeRow(endpoint.root, endpoint.url, "192.0.2.1", "verified", 20)
        val state = MoonProbeState(
            running = true, unavailable = true, unavailableAt = 24_000,
            rows = listOf(row), testedAt = mapOf(endpoint to 4_000_000L),
            completedAt = mapOf(endpoint to 24_000L),
        )
        val beforeExpiry = state.freshAt(83_999)
        assertEquals(listOf(row), beforeExpiry.rows)
        assertTrue(beforeExpiry.unavailable)
        val expired = state.freshAt(84_000)
        assertTrue(expired.running)
        assertFalse(expired.unavailable)
        assertTrue(expired.rows.isEmpty())
        assertTrue(expired.testedAt.isEmpty())
    }
}
