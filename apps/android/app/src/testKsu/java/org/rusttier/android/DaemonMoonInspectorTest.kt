package org.rusttier.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DaemonMoonInspectorTest {
    private val world = "000000123456789a"
    private val supported = JSONObject().put("moonFileInspection", true)
    private var session = DaemonPolicies.Connection(DaemonConnectionConfig(), 1)
    private val response = DaemonHttpResponse(200, """{"id":"$world"}""", 0)

    @Test
    fun onlyTheCurrentDaemonMayAdvertiseAndValidateTheFullFile() {
        val bytes = byteArrayOf(0x7f, 0, 45, -1)
        var count = 0
        val inspector = DaemonMoonInspector({ session }) { config, method, path, body ->
            assertEquals(session.config, config)
            assertEquals("POST", method)
            assertEquals("/moon/inspect", path)
            assertEquals("7f002dff", JSONObject(body).getString("definition"))
            count++
            response
        }
        for (capabilities in listOf(JSONObject(), JSONObject().put("moonFileInspection", "true"))) {
            inspector.update(session, capabilities)
            assertFalse(inspector.available)
            assertNull(inspector.inspect(bytes))
        }
        inspector.update(session, supported)
        assertTrue(inspector.available)
        assertNull(inspector.inspect(ByteArray(0)))
        assertNull(inspector.inspect(ByteArray(16_385)))
        assertEquals(world, inspector.inspect(bytes))
        inspector.clear()
        assertFalse(inspector.available)
        assertNull(inspector.inspect(bytes))
        assertEquals(1, count)
    }

    @Test
    fun plausibleHeaderDoesNotOverrideRejectedStaleOrInvalidDaemonReplies() {
        val header = ByteArray(180).apply {
            this[0] = 127
            this[8] = 1
            this[177] = 1
        }
        for (invalid in listOf(
            response.copy(statusCode = 400),
            response.copy(statusCode = 404),
            response.copy(body = "{"),
            response.copy(body = """{"id":1234567890123456}"""),
            response.copy(body = """{"id":"0000000000000000"}"""),
            response.copy(body = """{"id":"123456789a"}"""),
        )) {
            val inspector = DaemonMoonInspector({ session }) { _, _, _, _ -> invalid }
            inspector.update(session, supported)
            assertNull(inspector.inspect(header))
        }
        val old = session
        val inspector = DaemonMoonInspector({ session }) { _, _, _, _ ->
            session = old.copy(generation = 2)
            response
        }
        inspector.update(session, supported)
        assertNull(inspector.inspect(header))
        inspector.update(old, supported)
        assertFalse(inspector.available)
    }

    @Test
    fun revokingTheCapabilityDiscardsAnInFlightPreview() {
        lateinit var inspector: DaemonMoonInspector
        inspector = DaemonMoonInspector({ session }) { _, _, _, _ ->
            inspector.update(session, JSONObject().put("moonFileInspection", false))
            response
        }
        inspector.update(session, supported)
        assertNull(inspector.inspect(byteArrayOf(127)))
        assertFalse(inspector.available)
    }
}
