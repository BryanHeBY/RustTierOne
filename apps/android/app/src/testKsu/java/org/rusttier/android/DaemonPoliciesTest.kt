package org.rusttier.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class DaemonPoliciesTest {
    private fun snapshot(tag: String, enabled: Boolean = false) = DaemonHttpResponse(
        200,
        """{"enabled":$enabled,"rules":[],"allowedSources":[]}""",
        0,
        mapOf("etag" to "\"$tag\""),
    )

    @Test
    fun noBlindWritesAndConflictRefreshNeverRebasesAnOldDraft() {
        var latest = snapshot("first")
        var writes = 0
        val policies = DaemonPolicies { _, method, _, body, headers ->
            if (method == "GET") latest
            else {
                writes++
                assertEquals("\"first\"", headers["If-Match"])
                assertFalse(JSONObject(body!!).has("etag"))
                assertFalse(JSONObject(body).has("connectionGeneration"))
                latest = snapshot("second")
                DaemonHttpResponse(409, "{}", 0)
            }
        }
        val session = policies.connection
        val draft = policies.readPorts(session).config.copy(enabled = true)
        assertThrows(IllegalStateException::class.java) { policies.savePorts(session, draft.copy(etag = null)) }
        assertThrows(IllegalStateException::class.java) { policies.savePorts(session, draft) }
        assertEquals("\"second\"", policies.portSummary.value.config.etag)
        assertThrows(IllegalStateException::class.java) { policies.savePorts(session, draft) }
        assertEquals(1, writes)
        assertTrue(draft.enabled)
        assertEquals("\"first\"", draft.etag)
        latest = latest.copy(headers = emptyMap())
        assertFalse(policies.readPorts(session).supported)
    }

    @Test
    fun reconnectDiscardsDelayedReadsAndInvalidatesDraftEvenWithSameTag() {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val worker = Executors.newSingleThreadExecutor()
        var delayed = false
        val policies = DaemonPolicies { _, method, _, _, _ ->
            assertEquals("GET", method)
            if (delayed) {
                started.countDown()
                check(release.await(5, TimeUnit.SECONDS))
            }
            snapshot("same")
        }
        try {
            val old = policies.connection
            val draft = policies.readPorts(old).config
            delayed = true
            val stale = worker.submit<Boolean> { runCatching { policies.readPorts(old) }.isFailure }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            val current = policies.connect(old.config)
            release.countDown()
            assertTrue(stale.get(5, TimeUnit.SECONDS))
            assertFalse(policies.portSummary.value.supported)
            policies.readPorts(current)
            assertThrows(IllegalStateException::class.java) { policies.savePorts(current, draft) }
        } finally {
            release.countDown()
            worker.shutdownNow()
        }
    }

    @Test
    fun competingSavesOnlyOneCanUseInitialTag() {
        var writes = 0
        val policies = DaemonPolicies { _, method, _, _, _ ->
            if (method == "GET") snapshot("one")
            else {
                writes++
                snapshot("two", enabled = true)
            }
        }
        val worker = Executors.newFixedThreadPool(2)
        try {
            val session = policies.connection
            val draft = policies.readPorts(session).config.copy(enabled = true)
            val requests = List(2) {
                worker.submit<Boolean> { runCatching { policies.savePorts(session, draft) }.isSuccess }
            }
            assertEquals(1, requests.count { it.get(5, TimeUnit.SECONDS) })
            assertEquals(1, writes)
            assertTrue(policies.portSummary.value.config.enabled)
        } finally {
            worker.shutdownNow()
        }
    }

    @Test
    fun failedPerAppReadsPreservePolicyAndErrorUntilSuccessfulRead() {
        val valid = DaemonHttpResponse(200, """{"mode":"allow","packages":["com.example"]}""", 0)
        var response = valid
        val policies = DaemonPolicies { _, _, _, _, _ -> response }
        val session = policies.connection
        val initial = policies.readApps(session)
        response = valid.copy(body = "{}")
        val invalid = policies.readApps(session)
        assertTrue(invalid.loadFailed)
        assertEquals(initial.policy, invalid.policy)
        assertNotNull(invalid.lastError)
        response = valid.copy(statusCode = 503)
        assertEquals(invalid.lastError, policies.readApps(session).lastError)
        assertEquals(invalid.lastError, policies.readApps(session, supported = false).lastError)
        assertThrows(IllegalStateException::class.java) { policies.saveApps(session, initial.policy) }
        response = valid
        assertNull(policies.readApps(session).lastError)
        assertFalse(policies.perAppSummary.value.loadFailed)
    }
}
