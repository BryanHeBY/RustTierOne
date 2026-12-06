// Exercise live test telemetry in the same Compose panel users see while measuring.
package org.rusttier.android

import android.content.Intent
import android.graphics.Rect
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LiveSpeedPanelTest {
    private fun sample(
        phase: String, elapsed: Long = 0L, mbps: Double? = null,
        latency: Double? = null, loaded: Double? = null, jitter: Double? = null,
    ) =
        JSONObject().put("phase", phase).put("elapsedMs", elapsed)
            .put("mbps", mbps ?: JSONObject.NULL).put("latencyMs", latency ?: JSONObject.NULL)
            .put("loadedLatencyMs", loaded ?: JSONObject.NULL).put("jitterMs", jitter ?: JSONObject.NULL)

    @Test
    fun progressOnlyAddsMeasuredSamplesAndRejectsOutOfOrderUpdates() {
        val initial = SpeedLive()
        assertNull(initial.latencyMs)
        assertTrue(initial.samples.isEmpty())
        val ping = initial.update(sample("latency", latency = 15.3))
        assertNull(ping.mbps)
        assertEquals(15.3, ping.latencyMs!!, 0.0)
        val upload = ping.update(sample("upload")).update(sample("upload", 130, 3.75))
        assertEquals(listOf(SpeedSample(SpeedPhase.Upload, 130, 3.75)), upload.samples)
        assertSame(upload, upload.update(sample("upload", 120, 1.0)))
        val loaded = upload.update(sample("upload", 280, loaded = 22.5))
        assertEquals(3.75, loaded.mbps!!, 0.0)
        assertEquals(22.5, loaded.loadedLatencyMs!!, 0.0)
        assertEquals(upload.samples, loaded.samples)
        val download = loaded.update(sample("download"))
        assertNull(download.loadedLatencyMs)
        assertNull(download.mbps)
        assertSame(download, download.update(sample("upload", 500, 1.0)))
        assertEquals(2, download.update(sample("download", 133, 0.0)).samples.size)
    }

    @Test
    fun uncappedMeasurementsScaleBothGaugesToRealThroughput() {
        val download = SpeedLive().update(sample("download", 20, 452.0))
        val upload = download.update(sample("upload", 20, 31.0))
        assertEquals(452.0, upload.peakMbps, 0.0)
        assertTrue(speedGaugeScale(upload.peakMbps) > 452.0)
        assertEquals(10.0, speedGaugeScale(0.0), 0.0)
    }

    @Test
    fun visiblePanelUpdatesGaugeLatencyAndChartWhileTestIsRunning() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val activity = instrumentation.startActivitySync(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        ) as MainActivity
        val live = mutableStateOf(SpeedLive())
        val running = mutableStateOf(false)
        val result = mutableStateOf<SpeedMeasurement?>(null)
        try {
            instrumentation.runOnMainSync {
                activity.setContent { MaterialTheme { LiveSpeedPanel(live.value, 2, running.value, result.value) } }
            }
            fun bounds(expected: String): Rect {
                val deadline = SystemClock.elapsedRealtime() + 5_000
                while (SystemClock.elapsedRealtime() < deadline) {
                    val root = instrumentation.uiAutomation.rootInActiveWindow
                    val result = root?.let { find(it, expected) }
                    if (result != null) return result
                    SystemClock.sleep(50)
                }
                error("Missing live speed UI content: " + expected)
            }
            fun text(resource: Int, vararg args: Any) = activity.getString(resource, *args)
            fun layout(count: Int) = listOf(
                bounds(text(R.string.peer_speed_phase_progress, text(R.string.peer_speed_download))),
                bounds(text(R.string.peer_speed_phase_progress, text(R.string.peer_speed_upload))),
                bounds(text(R.string.peer_speed_metric_latency)),
                bounds(text(R.string.peer_speed_metric_jitter)),
                bounds(text(R.string.peer_speed_graph_description, count)),
            )
            val idle = layout(0)
            val downloadLabel = bounds(text(R.string.peer_speed_download))
            val uploadLabel = bounds(text(R.string.peer_speed_upload))
            assertTrue(idle[2].bottom <= downloadLabel.top)
            assertTrue(idle[3].bottom <= uploadLabel.top)
            assertTrue(downloadLabel.bottom < idle[0].top)
            assertTrue(uploadLabel.bottom < idle[1].top)
            assertTrue(idle[0].bottom < idle[4].top)
            instrumentation.runOnMainSync {
                running.value = true
                live.value = live.value.update(sample("latency", latency = 15.3, jitter = 3.1))
            }
            bounds(text(R.string.peer_speed_ms_value, 15.3))
            bounds(text(R.string.peer_speed_ms_value, 3.1))
            assertEquals(idle, layout(0))
            instrumentation.runOnMainSync {
                live.value = live.value.update(sample("download"))
                    .update(sample("download", 130, 3.75))
            }
            bounds(text(R.string.peer_speed_mbps_value, 3.75))
            assertEquals(idle, layout(1))
            instrumentation.runOnMainSync {
                live.value = live.value.update(sample("download", 280, loaded = 22.5))
                    .update(sample("upload")).update(sample("upload", 135, 1.25))
            }
            bounds(text(R.string.peer_speed_mbps_value, 1.25))
            assertEquals(idle, layout(2))
            instrumentation.runOnMainSync {
                running.value = false
                result.value = SpeedMeasurement(1.1, 3.4, 2000.0, 2000.0, 15.3, 0L, null)
            }
            bounds(text(R.string.peer_speed_complete))
            bounds(text(R.string.peer_speed_mbps_value, 3.4))
            assertEquals(idle, layout(2))
        } finally {
            instrumentation.runOnMainSync { activity.finish() }
        }
    }

    private fun find(node: AccessibilityNodeInfo, expected: String): Rect? {
        if (node.text?.toString() == expected || node.contentDescription?.toString() == expected) {
            return Rect().also(node::getBoundsInScreen)
        }
        return (0 until node.childCount).firstNotNullOfOrNull { node.getChild(it)?.let { child -> find(child, expected) } }
    }
}
