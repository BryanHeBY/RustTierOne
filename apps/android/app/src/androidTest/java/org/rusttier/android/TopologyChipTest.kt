package org.rusttier.android

import android.content.Intent
import android.graphics.Bitmap
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TopologyChipTest {
    @Test
    fun semanticTintsStayDistinctAndReadableInBothThemes() {
        // Lock both foreground and fill, not just the general hue. In particular the Android
        // Address color is shared by VPN IPs and Moon endpoints and is not the desktop tint.
        val light = mapOf(
            TopologyValueKind.Identifier to (0xFFECEDEEu to 0xFF42474Du),
            TopologyValueKind.NetworkName to (0xFFE6EFF8u to 0xFF344D67u),
            TopologyValueKind.NodeName to (0xFFF0E9F5u to 0xFF554262u),
            TopologyValueKind.Address to (0xFFE4F1F1u to 0xFF34585Bu),
        )
        val dark = mapOf(
            TopologyValueKind.Identifier to (0xFF2E3033u to 0xFFDEE1E5u),
            TopologyValueKind.NetworkName to (0xFF263341u to 0xFFD3E4F7u),
            TopologyValueKind.NodeName to (0xFF342C3Eu to 0xFFE9DDF2u),
            TopologyValueKind.Address to (0xFF22373Au to 0xFFCDE9E8u),
        )
        for ((isDark, palette) in listOf(false to light, true to dark)) {
            assertEquals(TopologyValueKind.entries.toSet(), palette.keys)
            assertEquals(palette.size, palette.values.map { it.first }.toSet().size)
            for ((kind, expected) in palette) {
                val (fill, text) = topologyChipColors(kind, isDark)
                assertEquals("$kind fill (dark=$isDark)", expected.first.toInt(), fill.toArgb())
                assertEquals("$kind text (dark=$isDark)", expected.second.toInt(), text.toArgb())
                val brighter = maxOf(fill.luminance(), text.luminance())
                val darker = minOf(fill.luminance(), text.luminance())
                assertTrue("$kind needs at least 4.5:1 contrast", (brighter + 0.05f) / (darker + 0.05f) >= 4.5f)
            }
        }
    }

    @Test
    fun vpnAddressesAreSeparateReadOnlyValuesInLightAndDark() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        val activity = inst.startActivitySync(Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        val enableCapture = InstrumentationRegistry.getArguments().getString("captureTopologyChips") == "true"
        val dark = mutableStateOf(false)
        val addresses = listOf("192.0.2.40/24", "2001:db8::40/64")
        val profile = Profile("8056c2e21c000001", "Example network")
        val connection = ConnectionState(status = "OK", online = true, interfaceReady = true,
            nodeId = "0000000001", addresses = addresses)
        try {
            inst.runOnMainSync {
                activity.setContent {
                    MaterialTheme(colorScheme = if (dark.value) darkColorScheme() else lightColorScheme()) {
                        Surface(Modifier.fillMaxSize().statusBarsPadding()) {
                            NetworkDetails(profile, connection, vpnActive = true, canChangeVpn = true,
                                changeVpn = {}, update = {}, remove = {})
                        }
                    }
                }
            }
            val automation = inst.uiAutomation
            for (appearance in listOf("light", "dark")) {
                inst.runOnMainSync { dark.value = appearance == "dark" }
                val deadline = SystemClock.uptimeMillis() + 5_000
                var visible = emptyList<AccessibilityNodeInfo>()
                while (SystemClock.uptimeMillis() < deadline) {
                    inst.waitForIdleSync()
                    val root = automation.rootInActiveWindow
                    visible = addresses.mapNotNull { find(root, it) }
                    if (visible.size == addresses.size) break
                    SystemClock.sleep(30)
                }
                assertTrue("Each VPN address should be visible: $appearance", visible.size == addresses.size)
                visible.forEach { assertFalse(it.isClickable) }
                if (enableCapture) {
                    SystemClock.sleep(200)
                    val image = checkNotNull(automation.takeScreenshot())
                    File(activity.filesDir, "topology-network-$appearance.png").outputStream().use {
                        assertTrue(image.compress(Bitmap.CompressFormat.PNG, 100, it))
                    }
                }
            }
        } finally {
            inst.runOnMainSync { activity.finish() }
        }
    }

    @Test
    fun productionMoonAndPeersUseReadableChipsInBothThemes() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        val activity = inst.startActivitySync(Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        val capture = InstrumentationRegistry.getArguments().getString("captureTopologyChips") == "true"
        val dark = mutableStateOf(false)
        val showMoon = mutableStateOf(true)
        val root = MoonRoot("0000000001", listOf("udp://192.0.2.10:9993"))
        val moon = MoonEntry("0000008000000042", name = "Example Moon", waiting = false,
            roots = listOf(root), revision = 1)
        val moonPeer = Peer(root.id, "Harbour", "MOON", true, 16, emptyList(), emptyList())
        val peerIp = "192.0.2.40/24"
        val peer = Peer("0000000002", "Cedar", "LEAF", true, 21,
            listOf(PeerIp("8056c2e21c000001", peerIp)), emptyList())
        val moonUrl = root.endpoints.first()
        try {
            inst.runOnMainSync {
                activity.setContent {
                    MaterialTheme(colorScheme = if (dark.value) darkColorScheme() else lightColorScheme()) {
                        Surface(Modifier.fillMaxSize().statusBarsPadding()) {
                            if (showMoon.value) {
                                Column(Modifier.padding(16.dp)) {
                                    MoonWorldOverview(moon, moon.rootCards(listOf(moonPeer)),
                                        probe = null, sessionActive = true, openWorld = {}, openEndpoint = {})
                                }
                            } else {
                                Peers(ConnectionState(peers = listOf(peer)), Modifier.fillMaxSize(),
                                    visible = false, moonNavigation = MoonNavigation(), navigate = {})
                            }
                        }
                    }
                }
            }
            val automation = inst.uiAutomation
            for ((screen, value) in listOf("moon" to moonUrl, "peers" to peerIp)) {
                for (isDark in listOf(false, true)) {
                    inst.runOnMainSync { showMoon.value = screen == "moon"; dark.value = isDark }
                    val deadline = SystemClock.uptimeMillis() + 5_000
                    var item: AccessibilityNodeInfo? = null
                    while (SystemClock.uptimeMillis() < deadline) {
                        inst.waitForIdleSync()
                        item = find(automation.rootInActiveWindow, value)
                        if (item != null) break
                        SystemClock.sleep(30)
                    }
                    assertTrue("$screen address is visible, dark=$isDark", item != null)
                    if (capture) {
                        SystemClock.sleep(250)
                        val image = checkNotNull(automation.takeScreenshot())
                        try {
                            val mode = if (isDark) "dark" else "light"
                            File(activity.filesDir, "topology-$screen-$mode.png").outputStream().use {
                                assertTrue(image.compress(Bitmap.CompressFormat.PNG, 100, it))
                            }
                        } finally {
                            image.recycle()
                        }
                    }
                }
            }
        } finally {
            inst.runOnMainSync { activity.finish() }
        }
    }

    @Test
    fun captureSharedChipsInLightAndDark() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        val activity = inst.startActivitySync(Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        val enableCapture = InstrumentationRegistry.getArguments().getString("captureTopologyChips") == "true"
        val dark = mutableStateOf(false)
        val panelValues = listOf("Example network", "8056c2e21c000001", "Harbour", "0000000001",
            "192.0.2.40/24", "2001:db8::40/64")
        val automation = inst.uiAutomation
        try {
            inst.runOnMainSync {
                activity.setContent {
                    MaterialTheme(colorScheme = if (dark.value) darkColorScheme() else lightColorScheme()) {
                        Surface(Modifier.fillMaxSize().statusBarsPadding()) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                TopologyValueChip(panelValues[0], TopologyValueKind.NetworkName,
                                    style = MaterialTheme.typography.titleMedium)
                                NetworkIdValue(panelValues[1])
                                PeerIdentityCard(panelValues[2], panelValues[3], "MOON", StatusTone.Moon) {
                                    TopologyValueChip(panelValues[4], TopologyValueKind.Address)
                                    TopologyValueChip(panelValues[5], TopologyValueKind.Address)
                                }
                            }
                        }
                    }
                }
            }
            for (appearance in listOf("light", "dark")) {
                inst.runOnMainSync { dark.value = appearance == "dark" }
                val deadline = SystemClock.uptimeMillis() + 5_000
                var seenAll = false
                while (SystemClock.uptimeMillis() < deadline) {
                    inst.waitForIdleSync()
                    val root = automation.rootInActiveWindow
                    seenAll = panelValues.all { find(root, it) != null }
                    if (seenAll) break
                    SystemClock.sleep(30)
                }
                assertTrue("Expected all shared chip fixture values: $appearance", seenAll)
                if (enableCapture) {
                    SystemClock.sleep(200)
                    val image = checkNotNull(automation.takeScreenshot())
                    File(activity.filesDir, "topology-palette-$appearance.png").outputStream().use {
                        assertTrue(image.compress(Bitmap.CompressFormat.PNG, 100, it))
                    }
                }
            }
        } finally {
            inst.runOnMainSync { activity.finish() }
        }
    }

    private fun find(node: AccessibilityNodeInfo?, value: String): AccessibilityNodeInfo? {
        node ?: return null
        if (node.text?.toString() == value) return node
        return (0 until node.childCount).firstNotNullOfOrNull { find(node.getChild(it), value) }
    }
}
