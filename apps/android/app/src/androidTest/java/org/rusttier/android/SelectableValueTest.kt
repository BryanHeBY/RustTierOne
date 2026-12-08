package org.rusttier.android

import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Rect
import android.os.SystemClock
import android.view.InputDevice
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SelectableValueTest {
    @Test
    fun copyNetworkIdUsesExactValueAndDoesNotActivateParentCard() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val activity = instrumentation.startActivitySync(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        ) as MainActivity
        val clicks = AtomicInteger()
        val raw = "8056c2e21c000001"
        try {
            instrumentation.runOnMainSync {
                activity.setContent {
                    MaterialTheme {
                        Card(onClick = { clicks.incrementAndGet() }, modifier = Modifier.padding(24.dp)) {
                            Column(Modifier.padding(12.dp)) {
                                Text("Friendly label")
                                NetworkIdValue(raw)
                            }
                        }
                    }
                }
            }
            val automation = instrumentation.uiAutomation
            val label = context.getString(R.string.copy_network_id)
            var bounds: Rect? = null
            val deadline = SystemClock.uptimeMillis() + 5_000
            while (bounds == null && SystemClock.uptimeMillis() < deadline) {
                instrumentation.waitForIdleSync()
                bounds = find(automation.rootInActiveWindow, label)
                if (bounds == null) SystemClock.sleep(30)
            }
            val button = checkNotNull(bounds) { "No accessible network copy action" }
            val down = SystemClock.uptimeMillis()
            for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
                val event = MotionEvent.obtain(down, SystemClock.uptimeMillis(), action,
                    button.exactCenterX(), button.exactCenterY(), 0)
                event.source = InputDevice.SOURCE_TOUCHSCREEN
                try { assertTrue(automation.injectInputEvent(event, true)) } finally { event.recycle() }
            }
            instrumentation.waitForIdleSync()
            instrumentation.runOnMainSync {
                val clipboard = context.getSystemService(ClipboardManager::class.java)
                assertEquals(raw, clipboard.primaryClip?.getItemAt(0)?.text?.toString())
                assertEquals(0, clicks.get())
            }
        } finally {
            instrumentation.runOnMainSync { activity.finish() }
        }
    }

    private fun find(node: AccessibilityNodeInfo?, label: String): Rect? {
        node ?: return null
        if (node.contentDescription?.toString() == label) return Rect().also(node::getBoundsInScreen)
        return (0 until node.childCount).firstNotNullOfOrNull { find(node.getChild(it), label) }
    }
}
