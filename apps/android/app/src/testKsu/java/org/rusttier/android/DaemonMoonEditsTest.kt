package org.rusttier.android

import java.io.IOException
import java.net.SocketTimeoutException
import java.util.concurrent.CancellationException
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.rusttier.android.ui.MoonEditFailure

class DaemonMoonEditsTest {
    private val id = "0000001122334455"
    private val seed = "1122334455"
    private val orbit = """{"id":"$id","seed":"$seed","name":"Test"}"""
    private val direct = Executor { it.run() }
    private var session = DaemonPolicies.Connection(DaemonConnectionConfig(), 1)
    private val deleted = DaemonHttpResponse(200, """{"result":true}""", 0)
    private val empty = DaemonHttpResponse(200, "[]", 0)
    private fun failure(reason: MoonEditFailure) = MoonEditReceipt.Failed(reason)

    private fun edit(
        body: String? = null,
        write: () -> DaemonHttpResponse = { deleted },
        read: () -> DaemonHttpResponse = { empty },
    ): MoonEditReceipt {
        val results = mutableListOf<MoonEditReceipt>()
        val edits = DaemonMoonEdits(direct, direct, { session }) { config, method, path, payload ->
            assertEquals(session.config, config)
            if (method == "GET") {
                assertEquals("/moon/managed", path)
                read()
            } else {
                assertEquals(if (body == null) "DELETE" else "POST", method)
                assertEquals(if (body == null) "/moon/$id" else "/moon/managed", path)
                assertEquals(body, payload)
                write()
            }
        }
        edits.submit(id, "token", body) { results += it }
        return results.single()
    }

    @Test
    fun distinguishesWriteFailuresWithoutReadingAnUnrelatedSnapshot() {
        for ((code, reason) in mapOf(
            403 to MoonEditFailure.Rejected, 404 to MoonEditFailure.Rejected,
            408 to MoonEditFailure.Timeout, 504 to MoonEditFailure.Timeout,
            429 to MoonEditFailure.Busy, 503 to MoonEditFailure.Busy,
            499 to MoonEditFailure.Cancelled, 500 to MoonEditFailure.Unconfirmed,
        )) {
            assertEquals(failure(reason), edit(write = { deleted.copy(statusCode = code) }) {
                throw AssertionError("Rejected edit must not use a poll as a receipt")
            })
        }
        assertEquals(failure(MoonEditFailure.Timeout), edit(write = { throw SocketTimeoutException() }))
        assertEquals(failure(MoonEditFailure.Cancelled), edit(write = { throw CancellationException() }))
        assertEquals(failure(MoonEditFailure.Unconfirmed), edit(write = { throw IOException() }))
    }

    @Test
    fun removalRequiresPositiveAcknowledgementAndCompleteReadback() {
        val uncertain = failure(MoonEditFailure.Unconfirmed)
        assertEquals(uncertain, edit(write = { deleted.copy(body = """{"result":false}""") }))
        assertEquals(uncertain, edit { throw SocketTimeoutException() })
        assertEquals(uncertain, edit { empty.copy(statusCode = 503) })
        for (snapshot in listOf("{", "[] trailing", "[null]", "[{}]", "[$orbit]", """[{"id":1234567890123456}]""")) {
            assertEquals(snapshot, uncertain, edit { empty.copy(body = snapshot) })
        }
        assertEquals(MoonEditReceipt.Confirmed(emptyList(), emptyMap()), edit())
    }

    @Test
    fun addingRequiresReadbackOfTheRequestedWorldAndSettings() {
        val ack = { deleted.copy(body = orbit) }
        val uncertain = failure(MoonEditFailure.Unconfirmed)
        assertEquals(uncertain, edit(orbit, ack))
        assertEquals(uncertain, edit(orbit, ack) { empty.copy(body = "[$orbit,$orbit]") })
        assertEquals(uncertain, edit(orbit, ack) { empty.copy(body = "[$orbit]".replace("Test", "Old")) })
        val confirmed = edit(orbit, ack) { empty.copy(body = "[$orbit]") } as MoonEditReceipt.Confirmed
        assertEquals(id, confirmed.moons.single().id)
    }

    @Test
    fun disconnectRetiresOldConnectionImmediatelyAndLateSuccessCannotEndRetry() {
        val posted = ArrayDeque<Runnable>()
        val results = mutableListOf<Pair<String, MoonEditReceipt>>()
        val edits = DaemonMoonEdits(direct, { posted.addLast(it) }, { session }) { _, method, _, _ ->
            if (method == "DELETE") deleted else empty
        }
        edits.submit(id, "first", null) { results += "first" to it }
        session = session.copy(generation = 2)
        edits.revokeStale()
        edits.revokeStale()
        assertEquals(listOf("first" to failure(MoonEditFailure.Revoked)), results)
        edits.submit(id, "retry", null) { results += "retry" to it }
        posted.removeFirst().run()
        assertEquals(1, results.size)
        posted.removeFirst().run()
        assertEquals("retry" to MoonEditReceipt.Confirmed(emptyList(), emptyMap()), results.last())
        assertEquals(2, results.size)
    }

    @Test
    fun supersededExpiredAndRejectedQueuedWritesNeverReachTheDaemon() {
        val queued = ArrayDeque<Runnable>()
        var now = 0L
        val results = mutableListOf<MoonEditReceipt>()
        val edits = DaemonMoonEdits({ queued.addLast(it) }, direct, { session }, { now }) { _, _, _, _ ->
            throw AssertionError("Stale edit reached the daemon")
        }
        edits.submit(id, "old", null) { results += it }
        edits.submit(id, "new", orbit) { results += it }
        queued.removeFirst().run()
        assertTrue(results.isEmpty())
        now += TimeUnit.SECONDS.toNanos(31)
        queued.removeFirst().run()
        assertEquals(failure(MoonEditFailure.Timeout), results.single())
        val full = DaemonMoonEdits({ throw RejectedExecutionException() }, direct, { session }) { _, _, _, _ ->
            throw AssertionError("Executor rejected the task")
        }
        full.submit(id, "retry", null) { results += it }
        assertEquals(failure(MoonEditFailure.Busy), results.last())
    }
}
