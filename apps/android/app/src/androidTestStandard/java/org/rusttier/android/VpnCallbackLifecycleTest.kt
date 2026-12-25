package org.rusttier.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.rusttier.android.ui.acceptsLiveVpnCallback

@RunWith(AndroidJUnit4::class)
class VpnCallbackLifecycleTest {
    @Test
    fun failedSocketReplacementPreservesTheCommittedGeneration() {
        val wire = WireGeneration<String>()
        val published = mutableListOf<String>()
        check(wire.prepare(1, "old") && wire.finish(1, true, published::add))
        val old = wire.get()
        check(wire.prepare(2, "candidate"))
        check(wire.get() === old)
        check(wire.finish(2, false) { error("rollback may not publish") })
        check(wire.get() === old && !wire.finish(2, true, published::add))
        check(wire.prepare(2, "rejected") && !wire.finish(2, true) { false })
        check(wire.get() === old)
        check(wire.prepare(2, "new") && !wire.finish(1, true, published::add))
        check(wire.finish(2, true, published::add) && wire.get()?.id == 2L)
        check(!wire.prepare(1, "stale"))
        check(wire.prepare(3, "late"))
        wire.revoke()
        check(wire.get() == null && !wire.finish(3, true, published::add))
        check(!wire.prepare(4, "retired"))
        assertEquals(listOf("old", "new"), published)
    }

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
