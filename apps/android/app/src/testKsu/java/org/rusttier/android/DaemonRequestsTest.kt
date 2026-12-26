package org.rusttier.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.rusttier.android.ui.Profile

class DaemonRequestsTest {
    private val id = "aabbccddeeff1111"
    private val profile = Profile(id, revision = "01abcdef".repeat(4))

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
        val controller = NetworkMutations { method, path, body, headers ->
            assertTrue(headers.isEmpty())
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
        val controller = NetworkMutations { method, _, _, _ ->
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
        for (code in listOf(204, 404, 412, 403, 500)) {
            var removed = false
            val controller = NetworkMutations { method, path, _, headers ->
                assertEquals("DELETE", method)
                assertEquals("/network/$id/profile", path)
                assertEquals(mapOf("If-Match" to "\"${profile.revision}\""), headers)
                assertFalse(removed)
                DaemonHttpResponse(code, "", 0)
            }
            val result = runCatching { controller.remove(profile, { true }) { removed = true } }
            assertEquals(code == 204, result.isSuccess)
            assertEquals(result.isSuccess, removed)
        }
    }

    @Test
    fun staleOrUnversionedRemovalsNeverDispatchOrDropAReplacementLabel() {
        var current = false
        var requests = 0
        val controller = NetworkMutations { _, _, _, _ ->
            requests++
            current = false // session or profile changed while awaiting the server
            DaemonHttpResponse(204, "", 0)
        }
        var removed = false
        fun remove(entry: Profile) = controller.remove(entry, { current }) { removed = true }
        assertThrows(IllegalStateException::class.java) { remove(profile) }
        current = true
        for (invalid in listOf(null, "", "*", "ABCDEF01".repeat(4), "a".repeat(31), "a".repeat(33))) {
            assertThrows(IllegalArgumentException::class.java) { remove(profile.copy(revision = invalid)) }
        }
        assertEquals(0, requests)
        assertThrows(IllegalStateException::class.java) { remove(profile) }
        assertEquals(1, requests)
        assertFalse(removed)
    }
}
