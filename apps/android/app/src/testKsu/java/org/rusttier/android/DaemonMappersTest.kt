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

class DaemonMappersTest {
    @Test
    fun mapsStatusNetworksAndPeersIntoConnectionState() {
        val status = JSONObject().put("address", "1234567890").put("online", true)
        val networks = JSONArray()
            .put(
                JSONObject()
                    .put("id", "aabbccddee000001")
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
            status, networks, peers, mapOf("aabbccddee000001" to "My Home"), ConnectionState(),
        )
        assertEquals(2, profiles.size)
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
        assertEquals(3.5, timeout.getDouble("confirmedJitterMs"), 0.001)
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
}
