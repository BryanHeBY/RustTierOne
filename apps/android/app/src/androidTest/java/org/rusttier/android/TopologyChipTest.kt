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
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TopologyChipTest {
    @Test
    fun semanticTintsStayDistinctAndReadableInBothThemes() {
        for (dark in listOf(false, true)) {
            val gray = topologyChipColors(TopologyValueKind.Identifier, dark).first
            val blue = topologyChipColors(TopologyValueKind.NetworkName, dark).first
            val violet = topologyChipColors(TopologyValueKind.NodeName, dark).first
            val teal = topologyChipColors(TopologyValueKind.Address, dark).first
            assertTrue(gray.blue - gray.red < 0.04f)
            assertTrue(blue.blue > blue.green && blue.green > blue.red)
            assertTrue(violet.blue > violet.red && violet.red > violet.green)
            assertTrue(teal.blue >= teal.green && teal.green > teal.red)
            for (kind in TopologyValueKind.entries) {
                val (fill, text) = topologyChipColors(kind, dark)
                val light = maxOf(fill.luminance(), text.luminance())
                val shadow = minOf(fill.luminance(), text.luminance())
                assertTrue("$kind needs at least 4.5:1 contrast", (light + 0.05f) / (shadow + 0.05f) >= 4.5f)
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
