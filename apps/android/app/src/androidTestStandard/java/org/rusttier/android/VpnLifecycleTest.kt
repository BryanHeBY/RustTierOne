// Run the real network-selection and foreground service lifecycle on Android.
package org.rusttier.android

import android.Manifest
import android.app.UiAutomation
import android.content.Context
import android.content.Intent
import android.graphics.Rect
import android.graphics.drawable.AdaptiveIconDrawable
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.view.KeyEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.net.InetAddress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.rusttier.android.ui.ConnectionState
import org.rusttier.android.ui.LocalProfileStore
import org.rusttier.android.ui.MoonDetail
import org.rusttier.android.ui.MoonEndpointRow
import org.rusttier.android.ui.MoonEntry
import org.rusttier.android.ui.MoonRoot
import org.rusttier.android.ui.Peer
import org.rusttier.android.ui.PeerIp
import org.rusttier.android.ui.PeerObservationStatus
import org.rusttier.android.ui.Profile
import org.rusttier.android.ui.R as UiR
import org.rusttier.android.ui.SpeedSupport
import org.rusttier.android.ui.defaultMoonId
import org.rusttier.android.ui.moonId
import org.rusttier.android.ui.speedNetworks
import org.rusttier.android.ui.underlayRank

@RunWith(AndroidJUnit4::class)
class VpnLifecycleTest {
    @Test
    fun onlySuccessfulNativeReadsReportAnEmptyPeerList() {
        var snapshot: ConnectionState? = null
        val host = TunnelHost(RustTierVpnService(), { snapshot = it }, {}, {}, {})
        fun publish(observed: Boolean, failed: Boolean) {
            host.publishStatus("""
                {"nodeId":"ffeeddccbb","online":true,"profiles":[],"peers":[],
                 "peersObserved":$observed,"peersFailed":$failed}
            """.trimIndent())
        }
        publish(false, false)
        assertEquals(PeerObservationStatus.Loading, snapshot?.peerObservation?.status)
        publish(false, true)
        assertEquals(PeerObservationStatus.Failed, snapshot?.peerObservation?.status)
        assertNull(snapshot?.peerObservation?.updatedAtMillis)
        publish(true, false)
        assertEquals(PeerObservationStatus.Empty, snapshot?.peerObservation?.status)
        assertNotNull(snapshot?.peerObservation?.updatedAtMillis)
    }

    @Test
    fun nativeSnapshotPreservesAllPeerNetworkAddresses() {
        var snapshot: ConnectionState? = null
        val host = TunnelHost(RustTierVpnService(), { snapshot = it }, {}, {}, {})
        host.publishStatus("""
            {
              "nodeId":"ffeeddccbb","online":true,"hasInterface":false,"profiles":[],
              "peersObserved":true,"peers":[{
                "id":"1122334455","role":"Moon","direct":true,"latency":17,
                "networkIps":[
                  {"networkId":"aabbccddee000001","address":"192.0.2.4"},
                  {"networkId":"aabbccddee000001","address":"fd00::4"}
                ]
              }]
            }
        """.trimIndent())
        val state = checkNotNull(snapshot)
        assertTrue(state.addresses.isEmpty())
        assertEquals(listOf(PeerIp("aabbccddee000001", "192.0.2.4"), PeerIp("aabbccddee000001", "fd00::4")),
            state.peers.single().networkIps)
    }

    @Test
    fun speedTestUsesMembershipCredentialsEvenWithoutLearnedPeerAddresses() {
        val shared = "aabbccddee000001"
        val denied = "aabbccddee000002"
        val unrelated = "aabbccddee000003"
        val peer = Peer("1122334455", null, "MOON", true, null,
            listOf(PeerIp(unrelated, "192.0.2.5")), listOf(shared, denied, shared))
        val connection = ConnectionState(profiles = mapOf(
            shared to ConnectionState(profileId = shared, status = "OK"),
            denied to ConnectionState(profileId = denied, status = "ACCESS_DENIED"),
            unrelated to ConnectionState(profileId = unrelated, status = "OK"),
        ))
        assertEquals(listOf(shared), speedNetworks(peer, connection).map { it.profileId })
        assertEquals(listOf(shared, unrelated),
            speedNetworks(peer.copy(speedTestNetworks = emptyList()), connection).map { it.profileId })
    }

    @Test
    fun peerSpeedSupportDoesNotUnlockMoonEndpointTests() {
        assertTrue(SpeedSupport.Peer.supports(moon = false))
        assertTrue(!SpeedSupport.Peer.supports(moon = true))
        assertTrue(SpeedSupport.Moon.supports(moon = true))
        assertTrue(!SpeedSupport.Unconfirmed.supports(moon = false))
        assertTrue(!SpeedSupport.Checking.supports(moon = false))
    }

    @Test
    fun compactMoonCardsHaveIndependentExactSpeedActions() = runBlocking<Unit> {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val root = "aabbccddee"
        val first = "tcp://first.example.net:9993"
        val second = "tcp://second.example.net:9993"
        val moon = MoonEntry("000000aabbccddee", name = "Moon", waiting = false, revision = 123L,
            roots = listOf(MoonRoot(root, listOf(first, second))))
        val activity = instrumentation.startActivitySync(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        ) as MainActivity
        val automation = instrumentation.uiAutomation
        val settings = AppBackend.moonStore(context)
        val previous = settings.view.value
        fun publish(entries: List<MoonEntry>) {
            settings.receive(org.json.JSONObject().put("entries", org.json.JSONArray(entries.map(MoonEntry::json)))
                .put("results", org.json.JSONObject()).toString())
        }
        var openedDetails: MoonEndpointRow? = null
        try {
            instrumentation.runOnMainSync {
                publish(listOf(moon))
                activity.setContent {
                    MaterialTheme {
                        Box(Modifier.width(320.dp)) {
                            val entry = settings.view.collectAsState().value.firstOrNull { it.id == moon.id } ?: moon
                            MoonDetail(entry, null, null, ConnectionState(selectedProfiles = setOf("aabbccddee000001")),
                                false, Modifier, openEndpoint = { openedDetails = it }, test = {}, remove = {},
                                prefer = { settings.prefer(moon.id, it) })
                        }
                    }
                }
            }
            val header = context.getString(UiR.string.rusttier_moon_root, root)
            val firstLabel = context.getString(UiR.string.rusttier_moon_endpoint_speed_description, first, root)
            val secondLabel = context.getString(UiR.string.rusttier_moon_endpoint_speed_description, second, root)
            val rowLabel = context.getString(UiR.string.rusttier_moon_endpoint_row_description, first, root,
                context.getString(UiR.string.rusttier_moon_not_tested))
            automation.waitForControl(header, clickable = false)
            automation.waitForControl(first, clickable = false)
            val row = Rect().also { automation.waitForControl(rowLabel).getBoundsInScreen(it) }
            val firstButton = Rect().also { automation.waitForControl(firstLabel).getBoundsInScreen(it) }
            val preferLabel = context.getString(UiR.string.rusttier_moon_endpoint_prefer_description, first, root)
            val prefButton = Rect().also { automation.waitForControl(preferLabel).getBoundsInScreen(it) }
            assertTrue("Speed action must be a separate rightmost control", firstButton.left >= prefButton.right)
            assertTrue("Preference must be independent from endpoint details", prefButton.left >= row.right)
            automation.clickControl(preferLabel)
            val clearLabel = context.getString(UiR.string.rusttier_moon_endpoint_restore_description, first, root)
            automation.waitForControl(clearLabel)
            assertEquals(MoonEndpointRow(root, first), settings.view.value.single { it.id == moon.id }.preferred)
            assertEquals(listOf(first), context.savedMoonEndpoints(moon.id))
            automation.clickControl(clearLabel)
            automation.waitForControl(preferLabel)
            assertNull(settings.view.value.single { it.id == moon.id }.preferred)
            assertTrue(context.savedMoonEndpoints(moon.id).isEmpty())
            assertNull("Preference action must not open endpoint details", openedDetails)
            assertTrue("Speed action must have a 48dp touch target",
                firstButton.height() >= (48 * context.resources.displayMetrics.density).toInt() - 1)
            automation.clickScrollableControl(secondLabel, header, "opening exact speed test")
            automation.waitForControl(second, clickable = false)
            assertNull("Speed action must not open endpoint details", openedDetails)
        } finally {
            instrumentation.runOnMainSync {
                settings.prefer(moon.id, null)
                activity.finish()
                publish(previous)
            }
        }
    }

    @Test
    fun navigatesMoonEndpointDetailsAndKeepsTabPositions() = runBlocking<Unit> {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val settings = AppBackend.moonStore(context)
        val previous = settings.view.value
        val id = "000000aabbccddee"
        val root = "aabbccddee"
        val endpoint = "tcp://moon.example.net:8443"
        val fixture = MoonEntry(id, name = "Endpoint card fixture", waiting = false, revision = 123L,
            roots = listOf(MoonRoot(root, listOf(endpoint, "udp://192.0.2.1:9993"))))
        fun publish(entries: List<MoonEntry>) {
            instrumentation.runOnMainSync {
                settings.receive(org.json.JSONObject().put("entries", org.json.JSONArray(entries.map(MoonEntry::json)))
                    .put("results", org.json.JSONObject()).toString())
            }
        }
        publish(listOf(fixture))
        val activity = instrumentation.startActivitySync(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        val automation = instrumentation.uiAutomation
        val peers = context.getString(UiR.string.rusttier_peers)
        val backToMoonList = context.getString(UiR.string.rusttier_back_moon)
        val backToMoonDetails = context.getString(UiR.string.rusttier_back_moon_endpoint)
        val endpointDescription = context.getString(UiR.string.rusttier_moon_endpoint_row_description, endpoint, root,
            context.getString(UiR.string.rusttier_moon_not_tested))
        val rootHeading = context.getString(UiR.string.rusttier_moon_root, root)
        val listBack = context.getString(UiR.string.rusttier_network_home)
        suspend fun waitForMoonList() {
            // The heading can wrap or scroll off screen on a compact emulator.
            // Check the Peers list navigation and its actual Moon card instead.
            automation.waitForControl(listBack)
            automation.waitForControl(fixture.name)
        }
        suspend fun openEndpoint(stage: String) {
            automation.waitForControl(rootHeading, clickable = false)
            automation.clickScrollableControl(endpointDescription, rootHeading, stage)
            automation.waitForControl(backToMoonDetails, stage = stage)
            automation.waitForControl(endpoint, clickable = false, stage = stage)
        }
        try {
            automation.clickControl(peers)
            val tabBounds = Rect().also { automation.waitForControl(peers, clickable = false).getBoundsInScreen(it) }
            automation.clickControl(fixture.name)
            automation.waitForControl(rootHeading, clickable = false)
            automation.clickControl(context.getString(UiR.string.rusttier_peer_speed_test))
            automation.waitForControl(context.getString(UiR.string.rusttier_moon_speed_choose_endpoint), clickable = false)
            automation.clickControl(endpoint)
            if (Build.VERSION.SDK_INT >= 30) {
                automation.waitForControl(context.getString(UiR.string.rusttier_moon_speed_endpoint_selected), clickable = false)
            }
            val start = automation.waitForControl(context.getString(UiR.string.rusttier_moon_speed_configure), clickable = false)
            assertTrue(generateSequence(start) { it.parent }.none { it.isClickable && it.isEnabled })
            automation.clickControl(context.getString(android.R.string.cancel))
            openEndpoint("after closing the speed-test picker")
            automation.clickControl(context.getString(UiR.string.rusttier_moon_prefer_endpoint))
            automation.waitForControl(context.getString(UiR.string.rusttier_moon_restore_automatic))
            assertEquals(MoonEndpointRow(root, endpoint), settings.view.value.single { it.id == id }.preferred)
            assertEquals(listOf(endpoint), context.savedMoonEndpoints(id))
            automation.clickControl(context.getString(UiR.string.rusttier_moon_restore_automatic))
            automation.waitForControl(context.getString(UiR.string.rusttier_moon_prefer_endpoint))
            assertNull(settings.view.value.single { it.id == id }.preferred)
            assertTrue(context.savedMoonEndpoints(id).isEmpty())
            val detailBounds = Rect().also { automation.waitForControl(peers, clickable = false).getBoundsInScreen(it) }
            assertEquals(tabBounds, detailBounds)
            instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
            // The root label also exists on endpoint details. Wait for the actual
            // parent screen before issuing a second back action.
            automation.clickControl(backToMoonList, stage = "after system Back from endpoint details")
            waitForMoonList()
            automation.clickControl(fixture.name)
            openEndpoint("after reopening the Moon")
            publish(listOf(fixture.copy(revision = 124L, roots = fixture.roots.map { root ->
                root.copy(endpoints = root.endpoints - endpoint)
            })))
            val remainingEndpoint = context.getString(
                UiR.string.rusttier_moon_endpoint_row_description, "udp://192.0.2.1:9993", root,
                context.getString(UiR.string.rusttier_moon_not_tested),
            )
            automation.waitForControl(remainingEndpoint, stage = "after the selected endpoint was removed")
            automation.clickControl(backToMoonList, stage = "after the selected endpoint was removed")
            waitForMoonList()
        } finally {
            instrumentation.runOnMainSync {
                settings.prefer(id, null)
                activity.finish()
            }
            publish(previous)
        }
    }

    private fun LocalProfileStore.fixture(id: String, title: String): Profile {
        save(Profile(id, title))
        return checkNotNull(find(id))
    }

    @Test
    fun oldConfirmationCannotRemoveAnIdenticalReplacementInAnotherStore() = runBlocking<Unit> {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        withContext(Dispatchers.Main) {
            val other = LocalProfileStore(context)
            val confirmed = other.fixture("ff5f685f69000000", "Removal fixture")
            val host = AppBackend.host(context)
            assertEquals(confirmed, host.profiles.value.single { it.id == confirmed.id })
            assertTrue(other.remove(confirmed))
            val replacement = other.fixture(confirmed.id, confirmed.title)
            try {
                val before = host.connection.value
                assertFalse(host.removeProfile(confirmed, isActive = true))
                assertEquals(before, host.connection.value)
                assertEquals(replacement, host.profiles.value.single { it.id == confirmed.id })
                assertEquals(replacement, LocalProfileStore(context).find(confirmed.id))
            } finally {
                other.remove(replacement)
                AppBackend.init(context)
            }
        }
    }

    @Test
    fun nativeVpnStartsTwoFixturesAndStopsWithoutAccessibilityClicks() = runBlocking<Unit> {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val profiles = LocalProfileStore(context)
        val first = profiles.fixture("ff5f645f65000000", "JNI fixture one")
        val second = profiles.fixture("ff5f665f67000000", "JNI fixture two")
        val activity = instrumentation.startActivitySync(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        try {
            val automation = instrumentation.uiAutomation
            automation.executeShellCommand("appops set ${context.packageName} ACTIVATE_VPN allow").let {
                ParcelFileDescriptor.AutoCloseInputStream(it).use { output -> output.readBytes() }
            }
            assertNull(VpnService.prepare(context))
            if (Build.VERSION.SDK_INT >= 33) {
                automation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
            }
            fun configure(ids: Set<String>) {
                instrumentation.runOnMainSync { RustTierVpnService.configure(context, ids) }
            }
            suspend fun awaitNetwork(ids: Set<String>): ConnectionState {
                val state = withTimeout(25000) {
                    RustTierVpnService.connection.first { snapshot ->
                        snapshot.status == "ERROR" || (snapshot.selectedProfiles == ids &&
                            ids.all { snapshot.profiles[it]?.interfaceReady == true })
                    }
                }
                assertTrue("Native VPN startup result: ${state.error}", state.status != "ERROR")
                return state
            }
            val one = setOf(first.id)
            val two = setOf(first.id, second.id)
            configure(one)
            val initial = awaitNetwork(one)
            assertNotNull(initial.nodeId)
            assertTrue(initial.addresses.isNotEmpty())
            val session = checkNotNull(RustTierVpnService.nativeSessionIdForTest)
            configure(two)
            val shared = awaitNetwork(two)
            assertEquals(initial.nodeId, shared.nodeId)
            assertEquals(session, RustTierVpnService.nativeSessionIdForTest)
            assertTrue(shared.addresses.containsAll(initial.addresses))
            assertTrue(shared.addresses.any { it !in initial.addresses })
            val connectivity = context.getSystemService(ConnectivityManager::class.java)
            connectivity.waitForVpnAddresses(shared.addresses)
            configure(emptySet())
            withTimeout(15000) {
                RustTierVpnService.connection.first { it.status == "DISCONNECTED" }
            }
            connectivity.waitForVpnAddresses(emptyList())
            assertNull(RustTierVpnService.nativeSessionIdForTest)
            configure(one)
            val restarted = awaitNetwork(one)
            assertEquals(initial.nodeId, restarted.nodeId)
            assertTrue(session != RustTierVpnService.nativeSessionIdForTest)
        } finally {
            instrumentation.runOnMainSync {
                RustTierVpnService.configure(context, emptySet())
                profiles.remove(first)
                profiles.remove(second)
                activity.finish()
            }
        }
    }

    @Test
    fun sharesOneVpnAcrossProfilesAndStopsCleanly() = runBlocking {
        // A validated fallback outranks both captive Wi-Fi and unvalidated Wi-Fi.
        val validatedCellular = underlayRank(1, validated = true, captive = false)
        assertTrue(validatedCellular > underlayRank(3, validated = false, captive = true))
        assertTrue(validatedCellular > underlayRank(3, validated = false, captive = false))
        assertTrue(underlayRank(3, validated = true, captive = false) > validatedCellular)
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        if (Build.VERSION.SDK_INT >= 26) {
            assertTrue(context.packageManager.getApplicationIcon(context.applicationInfo) is AdaptiveIconDrawable)
        }
        // Ad-hoc ZeroTier networks supply their configuration locally.
        val profiles = LocalProfileStore(context)
        val first = profiles.fixture("ff5f645f65000000", "First fixture")
        val second = profiles.fixture("ff5f665f67000000", "Second fixture")
        assertEquals(listOf(first, second), LocalProfileStore(context).entries.value)
        val activity = instrumentation.startActivitySync(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        val moons = AppBackend.moonStore(context)
        val automation = instrumentation.uiAutomation
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val firstSwitch = context.getString(UiR.string.rusttier_profile_connection_vpn, first.title)
        val secondSwitch = context.getString(UiR.string.rusttier_profile_connection_vpn, second.title)
        val back = context.getString(UiR.string.rusttier_back_networks)
        val seed = "a2b3c4d5e6"
        val world = checkNotNull(defaultMoonId(" A2B3C4D5E6 "))
        assertEquals("000000a2b3c4d5e6", world)
        assertEquals("ab223344556677cd", moonId(" aB223344556677Cd "))
        assertNull(defaultMoonId("0000000000"))

        try {
            instrumentation.runOnMainSync { moons.add(world, seed, "Moon fixture", null) }
            assertTrue(moons.view.value.any { it.id == world && it.queued })
            automation.executeShellCommand(
                "appops set ${context.packageName} ACTIVATE_VPN allow",
            ).let { descriptor ->
                ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { it.readBytes() }
            }
            assertNull(VpnService.prepare(context))
            if (Build.VERSION.SDK_INT >= 33) {
                automation.grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
            }
            automation.clickControl(firstSwitch)
            val initial = withTimeout(30_000) {
                RustTierVpnService.connection.first { it.profileId == first.id && it.interfaceReady }
            }
            assertNotNull(initial.nodeId)
            assertTrue(initial.addresses.any { it.startsWith("fc") })
            withTimeout(15_000) {
                moons.view.first { entries -> entries.any { it.id == world && !it.queued && it.waiting } }
            }
            instrumentation.runOnMainSync { moons.probe(world) }
            val pendingProbe = withTimeout(5_000) {
                moons.probes.first { it[world]?.running == false }.getValue(world)
            }
            assertTrue(pendingProbe.unavailable)
            assertTrue(pendingProbe.rows.isEmpty())

            val networksTab = context.getString(UiR.string.rusttier_networks)
            val networksBounds = Rect().also { automation.waitForControl(networksTab, clickable = false).getBoundsInScreen(it) }
            automation.clickControl(first.title)
            automation.waitForControl(back)
            val detailBounds = Rect().also { automation.waitForControl(networksTab, clickable = false).getBoundsInScreen(it) }
            assertEquals(networksBounds, detailBounds)
            instrumentation.sendKeyDownUpSync(KeyEvent.KEYCODE_BACK)
            automation.waitForControl(firstSwitch)
            assertEquals(first.id, RustTierVpnService.connection.value.profileId)
            automation.clickControl(first.title)
            automation.clickControl(back)
            automation.clickControl(context.getString(UiR.string.rusttier_peers))
            automation.clickControl(context.getString(UiR.string.rusttier_peers_refresh))
            withTimeout(10_000) { moons.refreshing.first { !it } }
            assertTrue(moons.view.value.any { it.id == world && it.waiting })
            automation.clickControl(context.getString(UiR.string.rusttier_network_home))
            automation.waitForControl(secondSwitch)

            automation.clickControl(secondSwitch)
            val shared = withTimeout(30_000) {
                RustTierVpnService.connection.first {
                    it.profiles[first.id]?.interfaceReady == true && it.profiles[second.id]?.interfaceReady == true
                }
            }
            assertEquals(initial.nodeId, shared.nodeId)
            assertEquals(setOf(first.id, second.id), shared.selectedProfiles)
            assertTrue(shared.addresses.containsAll(initial.addresses))
            assertTrue(shared.addresses.any { it.startsWith("fc") && it !in initial.addresses })
            connectivity.waitForVpnAddresses(shared.addresses)
            assertTrue(moons.view.value.any { it.id == world && it.seed == seed })
            instrumentation.runOnMainSync { moons.remove(world) }
            // Probes disappear immediately. Keep the VPN alive until native
            // confirms this edit and the new snapshot no longer has the Moon.
            withTimeout(15_000) {
                moons.view.first { entries -> entries.none { it.id == world } }
            }
            assertTrue(world !in moons.probes.value)

            automation.clickControl(firstSwitch)
            val remaining = withTimeout(15_000) {
                RustTierVpnService.connection.first {
                    it.selectedProfiles == setOf(second.id) && it.profiles[second.id]?.interfaceReady == true
                }
            }
            assertEquals(initial.nodeId, remaining.nodeId)
            assertTrue(remaining.addresses.none { it in initial.addresses })
            connectivity.waitForVpnAddresses(remaining.addresses, absent = initial.addresses)

            automation.clickControl(context.getString(UiR.string.rusttier_disable_all_networks))
            withTimeout(15_000) {
                RustTierVpnService.connection.first { it.status == "DISCONNECTED" }
            }

            automation.clickControl(context.getString(UiR.string.rusttier_enable_all_networks))
            val beforeRestart = withTimeout(30_000) {
                RustTierVpnService.connection.first {
                    it.selectedProfiles.size == 2 && it.profiles.values.all(ConnectionState::interfaceReady)
                }
            }
            val stoppedSession = checkNotNull(RustTierVpnService.nativeSessionIdForTest)
            // Issue both intents before the service handles the first one. The
            // Activity already shows CONNECTING when the old session stops.
            instrumentation.runOnMainSync {
                RustTierVpnService.configure(context, emptySet())
                RustTierVpnService.configure(context, beforeRestart.selectedProfiles)
            }
            withTimeout(30_000) {
                RustTierVpnService.connection.first {
                    it.selectionGeneration == beforeRestart.selectionGeneration + 2 &&
                        it.selectedProfiles == beforeRestart.selectedProfiles &&
                        it.profiles.values.all(ConnectionState::interfaceReady)
                }
            }
            val replacementSession = checkNotNull(RustTierVpnService.nativeSessionIdForTest)
            assertTrue(stoppedSession != replacementSession)
            automation.clickControl(context.getString(UiR.string.rusttier_disable_all_networks))
            withTimeout(15_000) {
                RustTierVpnService.connection.first { it.status == "DISCONNECTED" && it.selectedProfiles.isEmpty() }
            }
            connectivity.waitForVpnAddresses(emptyList())
            assertEquals(listOf(first, second), LocalProfileStore(context).entries.value)
        } finally {
            // A second, offline removal would persist into the next test.
            instrumentation.runOnMainSync {
                if (moons.view.value.any { it.id == world && !it.removing }) moons.remove(world)
            }
            RustTierVpnService.disconnect(context)
            profiles.remove(first)
            profiles.remove(second)
            instrumentation.runOnMainSync { activity.finish() }
        }
    }
}

private fun Context.savedMoonEndpoints(world: String): List<String> {
    val raw = getSharedPreferences("moon-orbits", 0).getString("endpoint-preferences", "[]")
    val choices = org.json.JSONArray(raw)
    return (0 until choices.length()).map(choices::getJSONObject)
        .filter { it.getString("world") == world }.map { it.getString("endpoint") }
}

@Suppress("DEPRECATION") // Use a snapshot to find each VPN network independently of the default route.
private suspend fun ConnectivityManager.waitForVpnAddresses(
    present: List<String>,
    absent: List<String> = emptyList(),
) {
    fun parse(prefix: String) =
        InetAddress.getByName(prefix.substringBefore('/')) to prefix.substringAfter('/').toInt()
    val required = present.map(::parse)
    val withdrawn = absent.map(::parse)
    var observed = emptyMap<String?, List<Pair<InetAddress, Int>>>()
    val ready = withTimeoutOrNull(10_000) {
        var matches = false
        while (!matches) {
            observed = allNetworks
                .filter { getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true }
                .mapNotNull(::getLinkProperties)
                .associate { link ->
                    link.interfaceName to link.linkAddresses.map { it.address to it.prefixLength }
                }
            val installed = observed.values.singleOrNull()
            matches = if (required.isEmpty()) observed.isEmpty()
                else installed != null && installed.containsAll(required) && withdrawn.none { it in installed }
            if (!matches) delay(100)
        }
        true
    }
    assertEquals("Expected one VPN with $present and without $absent (observed $observed)", true, ready)
}

private suspend fun UiAutomation.clickControl(label: String, stage: String = "") {
    val control = waitForControl(label, stage = stage)
    assertTrue("Could not click $label $stage", control.performAction(AccessibilityNodeInfo.ACTION_CLICK))
}

private suspend fun UiAutomation.clickScrollableControl(label: String, anchor: String, stage: String) {
    val control = withTimeoutOrNull(10_000) {
        var node = rootInActiveWindow?.findControl(label, clickable = true)
        while (node?.isVisibleToUser != true) {
            rootInActiveWindow?.let { window ->
                if (window.findControl(anchor, clickable = false) != null) {
                    val bounds = Rect().also(window::getBoundsInScreen)
                    val x = bounds.centerX()
                    val start = bounds.bottom - bounds.height() / 8
                    val end = bounds.centerY()
                    ParcelFileDescriptor.AutoCloseInputStream(
                        executeShellCommand("input swipe $x $start $x $end 250"),
                    ).use { it.readBytes() }
                }
            }
            delay(250)
            node = rootInActiveWindow?.findControl(label, clickable = true)
        }
        node
    } ?: error("Could not locate visible control $label $stage")
    assertTrue("Could not click $label $stage", control.performAction(AccessibilityNodeInfo.ACTION_CLICK))
}

private suspend fun UiAutomation.waitForControl(
    label: String, clickable: Boolean = true, stage: String = "",
): AccessibilityNodeInfo {
    return withTimeoutOrNull(10_000) {
        var node = rootInActiveWindow?.findControl(label, clickable)
        while (node == null) {
            delay(50)
            node = rootInActiveWindow?.findControl(label, clickable)
        }
        node
    } ?: error("Could not locate control: $label $stage (visible: ${rootInActiveWindow?.controlSummary()})")
}

private fun AccessibilityNodeInfo.findControl(label: String, clickable: Boolean): AccessibilityNodeInfo? {
    for (index in 0 until childCount) {
        getChild(index)?.findControl(label, clickable)?.let { return it }
    }
    if (contentDescription?.toString() == label ||
        (Build.VERSION.SDK_INT >= 30 && stateDescription?.toString() == label) ||
        text?.toString()?.split('\n', ',')?.any { it.trim() == label } == true
    ) {
        return if (clickable) generateSequence(this) { it.parent }.firstOrNull { it.isClickable && it.isEnabled } else this
    }
    return null
}

private fun AccessibilityNodeInfo.controlSummary(): List<String> = buildList {
    contentDescription?.let { add(it.toString()) }
    text?.let { add(it.toString()) }
    for (i in 0 until childCount) getChild(i)?.let { addAll(it.controlSummary()) }
}
