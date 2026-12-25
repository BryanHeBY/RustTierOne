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

    @Test
    fun speedDiagnosticsJsonOverrideAndManagedRoutesDefault() {
        val diag = SpeedDiagnostics("moon-tcp", 2000, 100L)
        val fallback = PeerSpeedState("target", "tok", diagnostics = diag)
        assertEquals(diag.toJson(), fallback.diagnosticsJson())

        val blankOverride = fallback.copy(exportedDiagnosticsJson = "  ")
        assertEquals(diag.toJson(), blankOverride.diagnosticsJson())

        val custom = "{\"schemaVersion\":1,\"source\":\"hosted\"}"
        val overridden = fallback.copy(exportedDiagnosticsJson = custom)
        assertEquals(custom, overridden.diagnosticsJson())

        assertTrue(ConnectionState().managedRoutes.isEmpty())
        val routes = listOf("10.244.0.0/16", "10.10.4.0/24 via 10.244.4.1")
        assertEquals(routes, ConnectionState(managedRoutes = routes).managedRoutes)
    }

    @Test
    fun routeReviewCanConfirmAndPreferencesPrefixValidation() {
        val ready = RouteReviewState(
            networkId = "aabbccddee001122",
            addresses = listOf("10.244.4.10/16"),
        )
        assertTrue(ready.canConfirm)
        assertFalse(ready.copy(addresses = emptyList()).canConfirm)
        assertFalse(ready.copy(conflicts = listOf("conflict")).canConfirm)
        assertFalse(ready.copy(error = "failed").canConfirm)
        assertFalse(ready.copy(busy = true).canConfirm)
        assertFalse(ready.copy(waiting = true).canConfirm)

        assertEquals("networks", prefixedPreferencesName("", "networks"))
        assertEquals("rusttier_networks", prefixedPreferencesName("rusttier_", "networks"))
        assertTrue(runCatching { prefixedPreferencesName("a/b", "networks") }.isFailure)
        assertTrue(runCatching { prefixedPreferencesName("a\\b", "networks") }.isFailure)
    }
}
