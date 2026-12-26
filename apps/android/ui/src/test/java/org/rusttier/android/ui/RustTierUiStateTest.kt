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
            scheduleTimeout = { _, _ -> {} },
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
    fun droppedSpeedReceiptsAndLateCallbacksCannotPinOrReplaceANewerRun() {
        val peer = SpeedSupportTarget("1122334455", "aabbccddee000001")
        var supportToken = ""
        var timeout: Runnable? = null
        var cancellations = 0
        val controller = PeerSpeedSessionController(
            onCheckSupport = { supportToken = JSONObject(it).getString("token"); true },
            onCancelSupport = {},
            onStartTest = { true },
            onCancelTest = { cancellations++ },
            elapsedRealtimeMs = { 100L },
            wallClockMs = { 1_000L },
            scheduleTimeout = { _, task -> timeout = task; { timeout = null } },
        )
        controller.checkSupport(peer)
        requireNotNull(timeout).run()
        assertEquals(SpeedSupport.Failed, controller.support.value[peer])
        controller.checkSupport(peer)
        controller.receiveSupport(JSONObject().put("token", supportToken).put("error", "unsupported"))
        assertEquals(SpeedSupport.Unsupported, controller.support.value[peer])
        assertFalse(controller.canAttempt(peer, moon = true))
        controller.checkSupport(peer)
        controller.receiveSupport(JSONObject().put("token", supportToken).put("supported", true))
        controller.startTest("one", peer.peer, peer.network, 2, null)
        val first = requireNotNull(controller.state.value)
        val expired = requireNotNull(timeout)
        expired.run()
        assertEquals(1, cancellations)
        assertEquals("timeout", controller.state.value?.error)
        controller.startTest("two", peer.peer, peer.network, 2, null)
        val second = requireNotNull(controller.state.value)
        expired.run()
        controller.receive(JSONObject().put("token", first.token).put("error", "busy").toString())
        assertEquals(second, controller.state.value)
        assertTrue(second.running)
        assertEquals(1, cancellations)
        controller.receive(JSONObject().put("token", second.token).put("downloadMbps", 123).toString())
        val terminal = requireNotNull(controller.state.value)
        assertNull(timeout)
        assertFalse(terminal.running)
        assertNull(terminal.measurement)
        assertEquals("measurement-unconfirmed", terminal.error)
        assertEquals("measurement-unconfirmed", JSONObject(terminal.diagnosticsJson()!!).getJSONObject("terminal").getString("outcome"))
        controller.receive(JSONObject().put("token", second.token).put("error", "timeout").toString())
        assertEquals(terminal, controller.state.value)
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

    @Test
    fun speedMetricValueAndTerminalStatesAgreeOnLatencyAndJitter() {
        assertEquals(2.5, speedMetricValue(finalValue = null, liveValue = 2.5, terminalUnconfirmed = false)!!, 0.001)
        assertNull(speedMetricValue(finalValue = null, liveValue = 2.5, terminalUnconfirmed = true))
        assertEquals(4.1, speedMetricValue(finalValue = 4.1, liveValue = 2.5, terminalUnconfirmed = true)!!, 0.001)

        val base = PeerSpeedState(
            target = "peer",
            token = "tok",
            diagnostics = SpeedDiagnostics("peer", 2000, 100L),
        )
        val completeWithoutJitter = base.finish(
            JSONObject()
                .put("uploadMbps", 10.0)
                .put("downloadMbps", 20.0)
                .put("uploadDurationMs", 1000.0)
                .put("downloadDurationMs", 1000.0)
                .put("latencyMs", 12.5),
            testedAt = 500L,
            finishedAtElapsedMs = 300L,
        )
        assertNull(completeWithoutJitter.measurement?.jitterMs)
        assertNull(
            speedMetricValue(
                finalValue = completeWithoutJitter.measurement?.jitterMs,
                liveValue = 3.2,
                terminalUnconfirmed = !completeWithoutJitter.running,
            ),
        )

        val timeoutPartial = base.finish(
            JSONObject()
                .put("error", "timeout")
                .put("confirmedDownloadMbps", 8.0)
                .put("confirmedLatencyMs", 15.25)
                .put("confirmedJitterMs", 4.5),
            testedAt = 500L,
            finishedAtElapsedMs = 300L,
        )
        assertEquals(8.0, timeoutPartial.confirmedPartial?.downloadMbps!!, 0.001)
        assertEquals(15.25, timeoutPartial.confirmedPartial?.latencyMs!!, 0.001)
        assertEquals(4.5, timeoutPartial.confirmedPartial?.jitterMs!!, 0.001)
        assertEquals(
            15.25,
            JSONObject(timeoutPartial.diagnosticsJson()!!).getJSONObject("terminal").getDouble("confirmedLatencyMs"),
            0.001,
        )

        val unconfirmed = base.finish(
            JSONObject()
                .put("error", "measurement-unconfirmed")
                .put("confirmedDownloadMbps", 6.0)
                .put("confirmedUploadMbps", 2.0)
                .put("confirmedLatencyMs", 18.0)
                .put("confirmedJitterMs", 1.5),
            testedAt = 500L,
            finishedAtElapsedMs = 300L,
        )
        assertEquals(6.0, unconfirmed.confirmedPartial?.downloadMbps!!, 0.001)
        assertNull(unconfirmed.confirmedPartial?.uploadMbps)
        assertNull(unconfirmed.confirmedPartial?.latencyMs)
        assertNull(unconfirmed.confirmedPartial?.jitterMs)

        for (err in listOf("cancelled", "unauthorized", "timeout")) {
            val failed = base.finish(JSONObject().put("error", err), testedAt = 500L, finishedAtElapsedMs = 300L)
            assertNull(failed.confirmedPartial)
        }
    }
}
