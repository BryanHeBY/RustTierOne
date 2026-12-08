package org.rusttier.android

import android.content.Intent
import android.graphics.Bitmap
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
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

    private fun find(node: AccessibilityNodeInfo?, value: String): AccessibilityNodeInfo? {
        node ?: return null
        if (node.text?.toString() == value) return node
        return (0 until node.childCount).firstNotNullOfOrNull { find(node.getChild(it), value) }
    }
}
