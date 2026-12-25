package org.rusttier.android.ui

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RustTierUiStateTest {
    @Test
    fun profileFlagsAndJsonRoundTrip() {
        val id = "aabbccddee000001"
        val profile = Profile(id, "Home", managed = true, global = false, defaultRoute = true, dns = true)
        assertTrue(Profile.validId(id))
        assertFalse(Profile.validId("0000000000000000"))
        assertEquals(1 or 4 or 8, profile.flags)
        assertEquals(profile, Profile.fromJson(profile.json()))
    }

    @Test
    fun peerNameSettingsRoundTrip() {
        val settings = PeerNameSettings("my-phone", mapOf("1122334455" to "Router"))
        assertEquals(settings, PeerNameSettings.decode(settings.encoded()))
    }

    @Test
    fun speedSessionControllerManagesSupportAndCancellation() {
        var checkCalls = 0
        var cancelTestCalls = 0
        val controller = PeerSpeedSessionController(
            onCheckSupport = { raw ->
                checkCalls++
                val req = JSONObject(raw)
                assertEquals("1122334455", req.getString("peer"))
                true
            },
            onCancelSupport = {},
            onStartTest = { true },
            onCancelTest = { cancelTestCalls++ },
            captureSequence = false,
            elapsedRealtimeMs = { 100L },
            wallClockMs = { 1_000L },
        )
        val target = SpeedSupportTarget("1122334455", "aabbccddee000001")
        controller.checkSupport(target)
        assertEquals(1, checkCalls)
        assertEquals(SpeedSupport.Checking, controller.support.value[target])

        // Inject support response via private token by inspecting active flow indirectly isn't exposed;
        // reset verifies clean cancellation/state clearing.
        controller.resetSupport()
        assertNull(controller.support.value[target])
        assertEquals(0, cancelTestCalls)
    }

    @Test
    fun speedLiveAndDiagnosticsTrackOrderedSamplesAndBoundEvents() {
        var diag = SpeedDiagnostics("peer", 2000, 100L)
        repeat(200) { i ->
            diag = diag.observe(
                JSONObject().put("kind", "progress").put("phase", "download")
                    .put("elapsedMs", i.toLong()).put("mbps", 12.5),
                100L + i,
            )
        }
        val exported = JSONObject(diag.finish(JSONObject(), 400L).toJson())
        assertEquals(192, exported.getJSONArray("events").length())
        assertEquals(8, exported.getInt("droppedEvents"))
        assertEquals("complete", exported.getJSONObject("terminal").getString("outcome"))
    }
}
