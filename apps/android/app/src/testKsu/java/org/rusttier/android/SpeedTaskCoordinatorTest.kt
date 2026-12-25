package org.rusttier.android

import java.io.Closeable
import java.util.ArrayDeque
import java.util.concurrent.Executor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SpeedTaskCoordinatorTest {
    private class ManualExecutor : Executor {
        private val queue = ArrayDeque<Runnable>()

        override fun execute(command: Runnable) {
            queue.addLast(command)
        }

        fun runNext(): Boolean {
            val task = queue.pollFirst() ?: return false
            task.run()
            return true
        }

        fun drain() {
            while (runNext()) {
                // Keep draining queued tasks in FIFO order.
            }
        }
    }

    private class FakeHandle : Closeable {
        var closedCount = 0

        override fun close() {
            closedCount++
        }
    }

    @Test
    fun cancelledQueuedTaskNeverOpensOrConnects() {
        val executor = ManualExecutor()
        val coordinator = SpeedTaskCoordinator<FakeHandle>(executor)
        val started = mutableListOf<String>()
        val opened = mutableListOf<FakeHandle>()

        coordinator.start("t1") { isCurrent, onHandleOpened ->
            started.add("t1")
            assertTrue(isCurrent())
            val h = FakeHandle()
            opened.add(h)
            assertTrue(onHandleOpened(h))
        }
        coordinator.start("t2") { _, onHandleOpened ->
            started.add("t2")
            val h = FakeHandle()
            opened.add(h)
            onHandleOpened(h)
        }
        // Cancel t2 while both t1 and t2 are still queued.
        coordinator.cancel()
        assertFalse(coordinator.isActive("t1"))
        assertFalse(coordinator.isActive("t2"))

        executor.drain()
        assertTrue(started.isEmpty())
        assertTrue(opened.isEmpty())
    }

    @Test
    fun rapidSupersedingRunsOnlyLatestQueuedTask() {
        val executor = ManualExecutor()
        val coordinator = SpeedTaskCoordinator<FakeHandle>(executor)
        val started = mutableListOf<String>()
        val handle3 = FakeHandle()

        coordinator.start("t1") { _, _ -> started.add("t1") }
        coordinator.start("t2") { _, _ -> started.add("t2") }
        coordinator.start("t3") { isCurrent, onHandleOpened ->
            started.add("t3")
            assertTrue(isCurrent())
            assertTrue(onHandleOpened(handle3))
        }

        executor.drain()
        assertEquals(listOf("t3"), started)
        assertEquals(0, handle3.closedCount)
        assertFalse(coordinator.isActive("t3"))
    }

    @Test
    fun cancelDuringHandleOpenReturnsFalseAndClosesActiveHandle() {
        val executor = ManualExecutor()
        val coordinator = SpeedTaskCoordinator<FakeHandle>(executor)
        val handle = FakeHandle()
        var accepted = true
        var stillCurrent = true

        coordinator.start("t1") { isCurrent, onHandleOpened ->
            coordinator.cancel()
            stillCurrent = isCurrent()
            accepted = onHandleOpened(handle)
        }

        executor.drain()
        assertFalse(stillCurrent)
        assertFalse(accepted)
        assertFalse(coordinator.isActive("t1"))
        assertEquals(0, handle.closedCount)
    }

    @Test
    fun cancelWhileRunningClosesActiveHandleOnce() {
        val executor = ManualExecutor()
        val coordinator = SpeedTaskCoordinator<FakeHandle>(executor)
        val handle = FakeHandle()

        coordinator.start("t1") { isCurrent, onHandleOpened ->
            assertTrue(onHandleOpened(handle))
            assertTrue(coordinator.isActive("t1"))
            coordinator.cancel()
            assertFalse(isCurrent())
            assertFalse(coordinator.isActive("t1"))
            coordinator.cancel()
        }

        executor.drain()
        assertEquals(1, handle.closedCount)
    }
}
