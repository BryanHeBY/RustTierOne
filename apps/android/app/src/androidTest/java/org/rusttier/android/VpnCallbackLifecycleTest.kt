package org.rusttier.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VpnCallbackLifecycleTest {
    @Test
    fun queuedMoonCallbacksOnlyApplyToAnActiveSessionAtDelivery() {
        var activeId: Long? = 1L
        var stopping = false
        val applied = mutableListOf<String>()

        fun posted(sourceId: Long, callback: String): () -> Unit = {
            if (acceptsLiveVpnCallback(sourceId, activeId, stopping)) {
                applied.add(callback)
            }
        }

        val liveProbe = posted(1L, "live probe")
        val duringStop = posted(1L, "stale Moon edit acknowledgement")
        val afterFinish = posted(1L, "stale probe after finish")
        val afterReplacement = posted(1L, "stale probe after replacement")

        liveProbe()
        stopping = true
        duringStop()
        activeId = null
        afterFinish()
        activeId = 2L
        stopping = false
        afterReplacement()
        posted(2L, "replacement Moon edit acknowledgement")()

        assertEquals(listOf("live probe", "replacement Moon edit acknowledgement"), applied)
    }
}
