package org.rusttier.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.rusttier.android.ui.ConnectionState
import org.rusttier.android.ui.MoonEndpointRow
import org.rusttier.android.ui.PeerIp
import org.rusttier.android.ui.PeerObservationStatus
import org.rusttier.android.ui.PortForwardPhase
import org.rusttier.android.ui.SpeedDiagnostics

class DaemonMappersTest {
    @Test
    fun savedDisableNeedsAnExplicitIdleDaemonReadback() {
        val status = JSONObject().put("enabled", false)
        fun phase() = DaemonMappers.mapPortForwardingStatus(status).effectivePhase
        assertEquals(PortForwardPhase.Stopping, phase())
        val active = JSONObject().put("active", false).put("activeListeners", 1)
        status.put("active", active)
        assertEquals(PortForwardPhase.Stopping, phase())
        active.put("activeListeners", "0")
        assertEquals(PortForwardPhase.Stopping, phase())
        active.put("activeListeners", 0).put("active", true)
        assertEquals(PortForwardPhase.Stopping, phase())
        active.put("active", false)
        assertEquals(PortForwardPhase.Off, phase())
        status.remove("enabled")
        assertEquals(PortForwardPhase.Unavailable, phase())
    }

    @Test
    fun peerReadsDistinguishUnsupportedFailedEmptyAndCachedData() {
        fun read(code: Int, body: String = "[]") = DaemonMappers.readPeers { DaemonHttpResponse(code, body, 0) }
        val node = JSONObject().put("address", "1122334455")
        fun state(read: DaemonPeerRead?, prior: ConnectionState = ConnectionState()) =
            DaemonMappers.mapSnapshot(node, JSONArray(), read, emptyMap(), prior,
                JSONObject().put("peerNetworkIps", false).put("peerSpeedTest", false)).second
        val valid = read(200, """[{"address":"aabbccddee","role":"LEAF"}]""")
        val first = state(valid)
        assertEquals(PeerObservationStatus.Observed, first.peerObservation?.status)
        assertFalse(first.peerObservation!!.supportsIpRequest)
        assertFalse(first.peerObservation!!.supportsSpeedTest)
        assertTrue(first.peersObserved)
        assertEquals(first.peerObservation, state(null, first).peerObservation)
        assertEquals(PeerObservationStatus.Loading, state(null).peerObservation?.status)
        for (failure in listOf(read(500), read(200, "invalid"), read(200, "[{}]"),
            DaemonMappers.readPeers { throw java.io.IOException("timeout") })) {
            val failed = state(failure, first)
            assertEquals(PeerObservationStatus.Failed, failed.peerObservation?.status)
            assertFalse(failed.peersObserved)
            assertEquals(first.peers, failed.peers)
            assertEquals(first.peerObservation?.updatedAtMillis, failed.peerObservation?.updatedAtMillis)
        }
        assertEquals(PeerObservationStatus.Unsupported, state(read(404), first).peerObservation?.status)
        assertEquals(PeerObservationStatus.Empty, state(read(200), first).peerObservation?.status)
        node.put("address", "ffeeddccbb")
        assertTrue(state(read(500), first).peers.isEmpty())
    }

    @Test
    fun speedSupportErrorsStayDistinctFromAnUnansweredHandshake() {
        fun map(status: String) = JSONObject(DaemonMappers.mapSpeedSupport("token", JSONObject().put("status", status)))
        assertFalse(map("unconfirmed").has("error"))
        assertEquals("unauthorized", map("shared-network-required").getString("error"))
        assertEquals("busy", map("busy").getString("error"))
        assertEquals("service", map("unrecognized").getString("error"))
        assertEquals("unsupported", map("unsupported").getString("error"))
    }

    @Test
    fun mapsStatusNetworksAndPeersIntoConnectionState() {
        val status = JSONObject().put("address", "1234567890").put("online", true)
        val networks = JSONArray()
            .put(
                JSONObject()
                    .put("id", "aabbccddee000001")
                    .put("profileRevision", "0123456789abcdef".repeat(2))
                    .put("name", "Home")
                    .put("status", "OK")
                    .put("enabled", true)
                    .put("portDeviceName", "zt12345678")
                    .put("assignedAddresses", JSONArray().put("10.20.0.2/24"))
                    .put("allowManaged", true)
                    .put("allowGlobal", false)
                    .put("allowDefault", false)
                    .put("allowDNS", true)
            )
            .put(
                JSONObject()
                    .put("id", "aabbccddee000002")
                    .put("name", "PausedNet")
                    .put("status", "PAUSED")
                    .put("enabled", false)
                    .put("portDeviceName", "-")
                    .put("assignedAddresses", JSONArray())
            )
        val peers = JSONArray().put(
            JSONObject()
                .put("address", "1122334455")
                .put("displayName", "Router")
                .put("role", "MOON")
                .put("latency", 14)
                .put("paths", JSONArray().put(JSONObject().put("active", true).put("preferred", true)))
                .put("networkIps", JSONArray().put(JSONObject().put("networkId", "aabbccddee000001").put("address", "10.20.0.1")))
                .put("speedTestNetworks", JSONArray().put("AABBCCDDEE000001"))
        )
        val peersWithoutSpeed = JSONArray().put(
            JSONObject()
                .put("address", "1122334456")
                .put("role", "LEAF")
                .put("paths", JSONArray())
        )
        val (profiles, state) = DaemonMappers.mapSnapshot(
            status, networks, DaemonMappers.readPeers { DaemonHttpResponse(200, peers.toString(), 0) },
            mapOf("aabbccddee000001" to "My Home"), ConnectionState(),
        )
        assertEquals(2, profiles.size)
        assertEquals("0123456789abcdef".repeat(2), profiles.first().revision)
        assertNull(profiles.last().revision)
        assertEquals("My Home", profiles[0].title)
        assertTrue(profiles[0].dns)
        assertEquals(setOf("aabbccddee000001"), state.selectedProfiles)
        assertEquals("OK", state.status)
        assertTrue(state.interfaceReady)
        assertTrue(state.hasConnected)
        assertEquals("DISCONNECTED", state.profiles.getValue("aabbccddee000002").status)
        assertEquals(1, state.peers.size)
        assertEquals("Router", state.peers[0].name)
        assertTrue(state.peers[0].direct)
        assertEquals(14, state.peers[0].latency)
        assertEquals(listOf(PeerIp("aabbccddee000001", "10.20.0.1")), state.peers[0].networkIps)
        assertEquals(listOf("aabbccddee000001"), state.peers[0].speedTestNetworks)
        assertEquals(emptyList<String>(), DaemonMappers.mapPeers(peersWithoutSpeed)[0].speedTestNetworks)
    }

    @Test
    fun mapsManagedMoonsAndMergesUdpAndExtendedEndpoints() {
        val moons = JSONArray().put(
            JSONObject()
                .put("id", "0000001122334455")
                .put("seed", "1122334455")
                .put("name", "HomeMoon")
                .put("timestamp", 123456L)
                .put("directRootPath", true)
                .put(
                    "roots",
                    JSONArray().put(
                        JSONObject()
                            .put("identity", "1122334455:0:abc")
                            .put("stableEndpoints", JSONArray().put("192.0.2.1/9993").put("2001:db8::1/9993"))
                    )
                )
                .put(
                    "rusttierEndpoints",
                    JSONObject().put("1122334455", JSONArray().put("tcp://moon.example:9994").put("udp://192.0.2.1:9993"))
                )
                .put("endpointPreference", JSONObject().put("root", "1122334455").put("endpoint", "tcp://moon.example:9994"))
        )
        val (entries, choices) = DaemonMappers.mapManagedMoons(moons)
        assertEquals(1, entries.size)
        assertEquals(
            listOf("udp://192.0.2.1:9993", "udp://[2001:db8::1]:9993", "tcp://moon.example:9994"),
            entries[0].roots[0].endpoints,
        )
        assertEquals(MoonEndpointRow("1122334455", "tcp://moon.example:9994"), choices["0000001122334455"])
    }

    @Test
    fun mapsSpeedMeasurementProgressAndConfirmedPartialTimeout() {
        val progress = JSONObject(
            DaemonMappers.mapMeasurementFrame(
                "tok-1",
                """{"event":"progress","sample":{"phase":"download","elapsedMs":400.5,"bitsPerSecond":12500000.0,"rttMs":18.2,"jitterMs":2.1}}""",
            )!!
        )
        assertEquals("progress", progress.getString("kind"))
        assertEquals("download", progress.getString("phase"))
        assertEquals(400L, progress.getLong("elapsedMs"))
        assertEquals(12.5, progress.getDouble("mbps"), 0.001)
        assertEquals(18.2, progress.getDouble("latencyMs"), 0.001)

        val timeout = JSONObject(
            DaemonMappers.mapMeasurementFrame(
                "tok-1",
                """{"event":"result","reply":{"outcome":"timed-out"},"confirmed":{"peerId":"1122334455","networkId":"aabbccddee000001","rttMs":15.0,"jitterMs":3.5,"download":{"bytesReceived":1024,"bytesSent":0,"durationMs":2000.0,"bitsPerSecond":4000000.0}}}""",
            )!!
        )
        assertEquals("result", timeout.getString("kind"))
        assertEquals("timeout", timeout.getString("error"))
        assertEquals(4.0, timeout.getDouble("confirmedDownloadMbps"), 0.001)
        assertEquals(15.0, timeout.getDouble("confirmedLatencyMs"), 0.001)
        assertEquals(3.5, timeout.getDouble("confirmedJitterMs"), 0.001)
        assertEquals(0L, timeout.getLong("downloadBytesSent"))
        assertEquals(1024L, timeout.getLong("downloadBytesReceived"))
        assertEquals(2000.0, timeout.getDouble("downloadDurationMs"), 0.001)
        assertFalse(timeout.has("confirmedUploadMbps"))

        val moonReq = DaemonMappers.mapMeasurementRequest(
            JSONObject()
                .put("peer", "1122334455")
                .put("network", "aabbccddee000001")
                .put("seconds", 3)
                .put(
                    "moon",
                    JSONObject()
                        .put("world", "0000001122334455")
                        .put("root", "1122334455")
                        .put("endpoint", "tcp://moon.example:9994")
                        .put("observedAddress", "192.0.2.9:9994")
                )
        )!!
        assertEquals("/moon/0000001122334455/measurement", moonReq.first)
        assertEquals("1122334455", moonReq.second.getJSONObject("request").getString("root"))
        assertNull(DaemonMappers.mapMeasurementFrame("tok-1", """{"event":"unknown"}"""))
    }

    @Test
    fun mapsCompleteAndUnconfirmedByteCountsIntoSpeedDiagnostics() {
        val complete = JSONObject(
            DaemonMappers.mapMeasurementFrame(
                "tok-complete",
                """{"event":"result","reply":{"outcome":"complete","report":{"rttMs":12.5,"jitterMs":2.25,"upload":{"bitsPerSecond":8000000.0,"durationMs":1000.0,"bytesSent":1000000,"bytesReceived":0},"download":{"bitsPerSecond":16000000.0,"durationMs":1000.0,"bytesSent":2000000,"bytesReceived":1999500}}}}""",
            )!!
        )
        assertEquals(1000000L, complete.getLong("uploadBytesSent"))
        assertEquals(0L, complete.getLong("uploadBytesReceived"))
        assertEquals(2000000L, complete.getLong("downloadBytesSent"))
        assertEquals(1999500L, complete.getLong("downloadBytesReceived"))
        val completeDiag = JSONObject(SpeedDiagnostics("peer", 1000, 10L).finish(complete, 1010L).toJson())
            .getJSONObject("terminal")
        assertEquals(0L, completeDiag.getLong("uploadBytesReceived"))
        assertEquals(1999500L, completeDiag.getLong("downloadBytesReceived"))

        val timeoutWithUpload = JSONObject(
            DaemonMappers.mapMeasurementFrame(
                "tok-timeout",
                """{"event":"result","reply":{"outcome":"timed-out"},"confirmed":{"rttMs":19.0,"jitterMs":3.0,"upload":{"bitsPerSecond":2000000.0,"durationMs":800.0,"bytesSent":200000,"bytesReceived":199000},"download":{"bitsPerSecond":4000000.0,"durationMs":1000.0,"bytesSent":500000,"bytesReceived":499000}}}""",
            )!!
        )
        assertEquals(19.0, timeoutWithUpload.getDouble("confirmedLatencyMs"), 0.001)
        assertEquals(200000L, timeoutWithUpload.getLong("uploadBytesSent"))
        assertEquals(199000L, timeoutWithUpload.getLong("uploadBytesReceived"))
        assertEquals(800.0, timeoutWithUpload.getDouble("uploadDurationMs"), 0.001)
        assertEquals(500000L, timeoutWithUpload.getLong("downloadBytesSent"))
        assertEquals(499000L, timeoutWithUpload.getLong("downloadBytesReceived"))
        val timeoutDiag = JSONObject(SpeedDiagnostics("peer", 1000, 10L).finish(timeoutWithUpload, 1010L).toJson())
            .getJSONObject("terminal")
        assertEquals(19.0, timeoutDiag.getDouble("confirmedLatencyMs"), 0.001)
        assertEquals(199000L, timeoutDiag.getLong("uploadBytesReceived"))

        val unconfirmed = JSONObject(
            DaemonMappers.mapMeasurementFrame(
                "tok-unconfirmed",
                """{"event":"result","reply":{"outcome":"measurement-unconfirmed"},"confirmed":{"rttMs":11.0,"jitterMs":1.5,"upload":{"bitsPerSecond":2000000.0,"durationMs":500.0,"bytesSent":125000,"bytesReceived":124000},"download":{"bitsPerSecond":4000000.0,"durationMs":1000.0,"bytesSent":500000,"bytesReceived":500000}}}""",
            )!!
        )
        assertEquals(4.0, unconfirmed.getDouble("confirmedDownloadMbps"), 0.001)
        assertEquals(500000L, unconfirmed.getLong("downloadBytesSent"))
        assertEquals(500000L, unconfirmed.getLong("downloadBytesReceived"))
        assertEquals(1000.0, unconfirmed.getDouble("downloadDurationMs"), 0.001)
        assertFalse(unconfirmed.has("confirmedUploadMbps"))
        assertFalse(unconfirmed.has("uploadBytesSent"))
        assertFalse(unconfirmed.has("uploadBytesReceived"))
        assertFalse(unconfirmed.has("confirmedLatencyMs"))
        assertFalse(unconfirmed.has("confirmedJitterMs"))
    }

    @Test
    fun directRequiresAnActivePreferredUnexpiredPath() {
        fun direct(paths: String) = DaemonMappers.mapPeers(
            JSONArray("""[{"address":"aabbccddee","paths":[$paths]}]"""),
        ).single().direct
        assertTrue(direct("""{"active":true,"preferred":true,"expired":false}"""))
        assertFalse(direct("""{"active":true,"preferred":true,"expired":true}"""))
        assertFalse(direct("""{"active":true},{"preferred":true}"""))
        assertFalse(direct("""{"active":true,"preferred":false}"""))
    }

    @Test
    fun moonTcpUnknownSenderCountsStayAbsentButConfirmedZeroIsPreserved() {
        fun result(bytes: String) = JSONObject(
            DaemonMappers.mapMeasurementFrame(
                "tok",
                """{"event":"result","reply":{"outcome":"timed-out"},"confirmed":{"download":{"bytesReceived":2,$bytes}}}""",
                moonTcp = true,
            )!!,
        )
        assertFalse(result(""""bytesSent":0""").has("downloadBytesSent"))
        assertFalse(result(""""bytesSent":null""").has("downloadBytesSent"))
        assertFalse(result(""""bytesSent":9,"bytesSentKnown":false""").has("downloadBytesSent"))
        assertEquals(0L, result(""""bytesSent":0,"bytesSentKnown":true""").getLong("downloadBytesSent"))
        assertEquals(2L, result(""""bytesSent":0""").getLong("downloadBytesReceived"))
    }
}
