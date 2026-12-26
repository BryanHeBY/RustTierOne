package org.rusttier.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import org.rusttier.android.HostedMoonTerminals.Action
import org.rusttier.android.HostedMoonTerminals.Leg
import org.rusttier.android.HostedMoonTerminals.Outcome

class HostedMoonReceiptsTest {
    private val target = HostedMoonTarget("0000000000000011", "22", "0000000033",
        "tcp://moon.example:9993", "0000000000000044")
    private val owner = HostedMoonRequests(Any())
    private val reducer = checkNotNull(owner.current(target, 2, 3, owner.generation(), 0))

    private fun reply(leg: Leg, token: Long, state: String, phase: String, reason: String = state): JSONObject =
        JSONObject().put("kind", leg.kind).put("target", target.json()).put("epoch", "2")
            .put("token", token.toString()).put("state", state).put("terminalReceipt",
                JSONObject().put("version", 1).put("binding", "3").put("phase", phase).put("reason", reason))

    private fun qualified(): HostedMoonTerminals.Request {
        val request = reducer.begin(Action.Both, 0, 500)
        check(owner.submit(target, 2, 3, request, Leg.Qualification) { 10L } == 10L)
        val grant = reply(Leg.Qualification, 10, "confirmed", "qualification")
            .put("moonEndpoint", true).put("qualification", "10")
        owner.publish(grant.toString(), 1)
        assertNull(reducer.latest(Action.Both))
        return request
    }

    @Test
    fun trackedLegsUseOrdinaryTerminalsAndOnlyOptInToLiveMeasurement() {
        val probe = reducer.begin(Action.Probe, 0)
        val request = qualified()
        for ((leg, active) in listOf(Leg.Probe to probe, Leg.Qualification to request)) {
            val command = checkNotNull(encodeTrackedMoonRequest(target, active, leg, null, true))
            assertEquals(setOf("kind", "target"), command.keys().asSequence().toSet())
            assertEquals(leg.kind, command.getString("kind"))
        }
        assertNull(encodeTrackedMoonRequest(target, request, Leg.Measurement, null, false))
        check(owner.submit(target, 2, 3, request, Leg.Measurement) { grant ->
            for (live in listOf(false, true)) {
                val command = checkNotNull(encodeTrackedMoonRequest(target, request, Leg.Measurement, grant, live))
                assertFalse(command.has("probeReceipt"))
                assertFalse(command.has("phaseReceipts"))
                assertEquals("10", command.getString("qualification"))
                assertEquals(500, command.getInt("durationMs"))
                assertEquals("both", command.getString("mode"))
                assertEquals(live, command.has("liveProgress"))
                if (live) assertEquals(1, command.getInt("liveProgress"))
            }
            11L
        } == 11L)
    }

    @Test
    fun measurementPreservesTheReportedFailurePhaseWithoutInferringTransferOrTiming() {
        for ((phase, state) in listOf("resolve" to "dns-failed", "connect" to "timeout",
            "probe" to "timeout", "measurement" to "timeout", "qualification" to "qualification-required")) {
            val request = qualified()
            check(reducer.expect(request, Leg.Measurement, 11))
            owner.publish(reply(Leg.Measurement, 11, state, phase).toString(), 2)
            val terminal = checkNotNull(reducer.latest(Action.Both))
            assertEquals(phase, terminal.phase)
            assertNull(terminal.connectError)
            assertNull(terminal.download)
            assertNull(terminal.probeElapsedMs)
            val export = JSONObject(checkNotNull(reducer.export(request.id)))
            assertEquals(phase, export.getJSONObject("terminal").getString("phase"))
        }
    }

    @Test
    fun onlyScopedV1ConnectFailuresExposeSocketDetails() {
        val request = reducer.begin(Action.Probe, 0)
        check(reducer.expect(request, Leg.Probe, 12))
        val refused = reply(Leg.Probe, 12, "refused", "connect", "connect-failed")
        val receipt = refused.getJSONObject("terminalReceipt")
        receipt.put("binding", "4").put("connectError",
            JSONObject().put("kind", "connection-refused").put("rawOsError", 111))
        owner.publish(refused.toString(), 1)
        assertNull(reducer.latest(Action.Probe))
        receipt.put("binding", "3")
        owner.publish(refused.toString(), 2)
        val terminal = checkNotNull(reducer.latest(Action.Probe))
        assertEquals(Outcome.Unavailable, terminal.outcome)
        assertEquals("connect", terminal.phase)
        assertEquals(HostedMoonTerminals.ConnectError("connection-refused", 111), terminal.connectError)
    }

    @Test
    fun aConfirmedDownloadSurvivesAnUploadTimeout() {
        val request = qualified()
        check(reducer.expect(request, Leg.Measurement, 11))
        val timeout = reply(Leg.Measurement, 11, "timeout", "measurement")
            .put("confirmedDownload", JSONObject().put("version", 1).put("bytesReceived", 20).put("durationMs", 1))
        owner.publish(timeout.toString(), 2)
        val terminal = checkNotNull(reducer.latest(Action.Both))
        assertEquals(Outcome.Timeout, terminal.outcome)
        assertNull(terminal.upload)
        assertEquals(20L, terminal.download?.receivedBytes)
        assertNull(terminal.download?.submittedBytes)
    }

    @Test
    fun missingOrUnsupportedEvidenceFallsBackToOrdinaryTerminal() {
        for (invalid in listOf("missing", "version", "reason", "phase")) {
            val request = qualified()
            check(reducer.expect(request, Leg.Measurement, 11))
            val reply = reply(Leg.Measurement, 11, "timeout", "measurement")
            val receipt = reply.getJSONObject("terminalReceipt")
            when (invalid) {
                "missing" -> reply.remove("terminalReceipt")
                "version" -> receipt.put("version", 2)
                "reason" -> receipt.put("reason", "unavailable")
                "phase" -> receipt.put("phase", "resolve")
            }
            reply.put("confirmedDownload", JSONObject().put("version", 1).put("bytesReceived", 20).put("durationMs", 1))
            owner.publish(reply.toString(), 2)
            val terminal = checkNotNull(reducer.latest(Action.Both))
            assertEquals(Outcome.Timeout, terminal.outcome)
            assertEquals("unknown", terminal.phase)
            assertNull(terminal.download)
        }
    }
}
