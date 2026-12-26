package org.rusttier.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DaemonRequestsTest {
    private val id = "aabbccddeeff1111"

    @Test
    fun pollsKeepOneRunningAndOneLatestFollowUp() {
        val queued = ArrayDeque<Runnable>()
        val poll = CoalescingPoll { queued.addLast(it) }
        val seen = mutableListOf<Int>()
        poll.submit {
            seen.add(0)
            repeat(100) { value -> poll.submit { seen.add(value) } }
        }
        assertEquals(1, queued.size)
        queued.removeFirst().run()
        assertEquals(1, queued.size)
        queued.removeFirst().run()
        assertEquals(listOf(0, 99), seen)
        assertTrue(queued.isEmpty())
    }

    @Test
    fun rapidEnableDisableUsesLiveMembershipAndSkipsSupersededTargets() {
        var enabled = false
        val writes = mutableListOf<Boolean>()
        val controller = NetworkMutations { method, path, body ->
            if (method == "GET") {
                DaemonHttpResponse(200, """[{"id":"$id","enabled":$enabled}]""", 0)
            } else {
                assertEquals("PUT", method)
                assertEquals("/network/$id/enabled", path)
                enabled = JSONObject(body!!).getBoolean("enabled")
                writes.add(enabled)
                DaemonHttpResponse(200, "{}", 0)
            }
        }
        controller.configure(setOf(id)) { true }
        controller.configure(emptySet()) { true }
        controller.configure(setOf(id)) { false }
        assertFalse(enabled)
        assertEquals(listOf(true, false), writes)
    }

    @Test
    fun partiallyAppliedBatchFailsOnNonSuccess() {
        var requests = 0
        val controller = NetworkMutations { method, _, _ ->
            if (method == "GET") DaemonHttpResponse(200, "[]", 0)
            else DaemonHttpResponse(if (++requests == 1) 200 else 500, "{}", 0)
        }
        assertThrows(IllegalStateException::class.java) {
            controller.configure(setOf(id, "aabbccddeeff2222", "aabbccddeeff3333")) { true }
        }
        assertEquals(2, requests)
    }

    @Test
    fun onlyConfirmedRemovalDropsLabel() {
        for (code in listOf(204, 404, 403, 500)) {
            var removed = false
            val controller = NetworkMutations { method, _, _ ->
                assertEquals("DELETE", method)
                assertFalse(removed)
                DaemonHttpResponse(code, "", 0)
            }
            val result = runCatching { controller.remove(id) { removed = true } }
            assertEquals(code in setOf(204, 404), result.isSuccess)
            assertEquals(result.isSuccess, removed)
        }
    }
}
