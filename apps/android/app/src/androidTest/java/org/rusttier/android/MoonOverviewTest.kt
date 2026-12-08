package org.rusttier.android

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Rect
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MoonOverviewTest {
    private val v4Root = MoonRoot("0000000001", listOf("udp://moon-v4.example:9993", "tcp://192.0.2.10:9993"))
    private val v6Root = MoonRoot("0000000002", listOf("udp://[2001:db8::18]:9993"))
    private val unknownRoot = MoonRoot("0000000003", emptyList())
    private val world = MoonEntry("0000008000000042", name = "Example Moon", waiting = false,
        roots = listOf(v4Root, v6Root, unknownRoot), revision = 1)
    private val samplePeers = listOf(
        Peer(v4Root.id, "Harbour", "MOON", true, 16, emptyList(), emptyList()),
        Peer(v6Root.id, "Cedar", "MOON", false, null, emptyList(), emptyList()),
        Peer(unknownRoot.id, "", "MOON", false, null, emptyList(), emptyList()),
    )
    private val observations = MoonProbeState(rows = listOf(
        MoonProbeRow(v4Root.id, v4Root.endpoints.first(), "192.0.2.10:9993", "verified", 16),
        MoonProbeRow(v6Root.id, v6Root.endpoints.first(), "[2001:db8::18]:9993", "unverified", null),
    ))

    @Test
    fun rootCardsKeepNamesAndEndpointEvidenceScopedToEachRoot() {
        val cards = world.rootCards(samplePeers)
        assertEquals(listOf("Harbour", "Cedar", null), cards.map { it.name })
        assertEquals(listOf(v4Root.id, v6Root.id, unknownRoot.id), cards.map { it.node })
        assertEquals(listOf(2, 1, 0), cards.map { it.endpoints.size })
        assertEquals(MoonEndpointPreview("udp://192.0.2.10:9993", true), cards.first().endpointPreview(observations))
        assertEquals(MoonEndpointPreview(v6Root.endpoints.first(), false), cards[1].endpointPreview(observations))
        assertNull(cards.last().endpointPreview(observations))
        assertFalse(cards.first().endpointPreview(observations.copy(rows = listOf(
            observations.rows.first().copy(root = unknownRoot.id),
        )))!!.verified)
        assertEquals(3, world.copy(roots = world.roots + v4Root).rootCards(samplePeers).size)
    }

    @Test
    fun worldCardExpandsOnlyItsOwnCandidatesAndCapturesFixture() {
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        val activity = inst.startActivitySync(Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as MainActivity
        val detailClicks = AtomicInteger()
        val opened = AtomicReference<MoonEndpointRow?>()
        val capture = InstrumentationRegistry.getArguments().getString("captureMoonOverview") == "true"
        try {
            inst.runOnMainSync {
                activity.setContent {
                    MaterialTheme {
                        Surface(Modifier.fillMaxSize().statusBarsPadding()) {
                            Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp)) {
                                MoonWorldOverview(world, world.rootCards(samplePeers), observations,
                                    sessionActive = true, openWorld = { detailClicks.incrementAndGet() }, openEndpoint = opened::set)
                            }
                        }
                    }
                }
            }
            val automation = inst.uiAutomation
            val first = activity.resources.getQuantityString(R.plurals.moon_endpoint_count, 2, 2)
            val expand = activity.getString(R.string.moon_show_endpoints, first)
            val collapse = activity.getString(R.string.moon_hide_endpoints, first)
            fun await(label: String): AccessibilityNodeInfo {
                val deadline = SystemClock.uptimeMillis() + 5_000
                while (SystemClock.uptimeMillis() < deadline) {
                    inst.waitForIdleSync()
                    find(automation.rootInActiveWindow, label)?.let { return it }
                    SystemClock.sleep(30)
                }
                error("Missing label $label")
            }
            fun screenshot(name: String) {
                if (!capture) return
                val image = checkNotNull(automation.takeScreenshot())
                File(activity.filesDir, "$name.png").outputStream().use {
                    assertTrue(image.compress(Bitmap.CompressFormat.PNG, 100, it))
                }
            }
            val expandButton = await(expand)
            assertNull(find(automation.rootInActiveWindow, v4Root.endpoints[1]))
            screenshot("moon-overview-collapsed")
            fun tap(node: AccessibilityNodeInfo) {
                val bounds = Rect().also(node::getBoundsInScreen)
                val down = SystemClock.uptimeMillis()
                for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
                    val event = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action,
                        bounds.exactCenterX(), bounds.exactCenterY(), 0)
                    event.source = InputDevice.SOURCE_TOUCHSCREEN
                    try { assertTrue(automation.injectInputEvent(event, true)) } finally { event.recycle() }
                }
            }
            tap(expandButton)
            await(collapse)
            await(v4Root.endpoints[1])
            SystemClock.sleep(220) // Wait for the click ripple before capturing the fixture.
            screenshot("moon-overview-expanded")
            assertEquals(0, detailClicks.get())
            assertNull(opened.get())
            tap(await(v4Root.endpoints[1]))
            inst.waitForIdleSync()
            assertEquals(MoonEndpointRow(v4Root.id, v4Root.endpoints[1]), opened.get())
            tap(await(activity.getString(R.string.moon_world_details)))
            inst.waitForIdleSync()
            assertEquals(1, detailClicks.get())
        } finally {
            inst.runOnMainSync { activity.finish() }
        }
    }

    private fun find(node: AccessibilityNodeInfo?, label: String): AccessibilityNodeInfo? {
        node ?: return null
        val text = node.text?.toString().orEmpty()
        if (text == label || text.lines().contains(label)) return node
        return (0 until node.childCount).firstNotNullOfOrNull { find(node.getChild(it), label) }
    }
}
