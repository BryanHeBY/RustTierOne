// Exercise live test telemetry in the same Compose panel users see while measuring.
package org.rusttier.android

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Rect
import java.io.File
import android.os.SystemClock
import android.text.format.DateUtils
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
        val testedAt = 1_796_630_400_000L
        try {
            instrumentation.runOnMainSync {
                activity.setContent {
                    MaterialTheme {
                        val state = if (running.value || result.value != null) {
                            PeerSpeedState("sample", "mock", running.value, result.value, live = live.value)
                        } else null
                        SpeedTestDialogContent("sample", "Test telemetry (no network)", emptyList(), null,
                            "sample", running.value, state) {}
                    }
                }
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
            fun fullLayout(count: Int) = layout(count) + listOf(
                bounds(text(R.string.peer_speed_test)),
                bounds(text(R.string.moon_speed_start)),
                bounds(text(android.R.string.cancel)),
            )
            fun capture(stage: String) {
                if (InstrumentationRegistry.getArguments().getString("captureSpeedDialog") != "true") return
                instrumentation.waitForIdleSync()
                // Accessibility reflects composition before the emulator compositor presents it.
                SystemClock.sleep(250)
                instrumentation.waitForIdleSync()
                val bitmap = checkNotNull(instrumentation.uiAutomation.takeScreenshot())
                try {
                    File(context.filesDir, "speed-$stage.png").outputStream().use {
                        check(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it))
                    }
                } finally {
                    bitmap.recycle()
                }
            }
            val idle = fullLayout(0)
            capture("01-idle")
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
            assertEquals(idle, fullLayout(0))
            capture("02-latency")
            instrumentation.runOnMainSync {
                live.value = live.value.update(sample("download"))
                    .update(sample("download", 130, 18.0))
                    .update(sample("download", 360, 32.5))
                    .update(sample("download", 640, 45.0))
                    .update(sample("download", 900, 3.75))
            }
            bounds(text(R.string.peer_speed_mbps_value, 3.75))
            assertEquals(idle, fullLayout(4))
            bounds(text(R.string.peer_speed_local_received))
            capture("03-download")
            instrumentation.runOnMainSync {
                live.value = live.value.update(sample("download", 1150, loaded = 22.5))
                    .update(sample("download", 1600, 0.0))
                    .update(sample("upload"))
                    .update(sample("upload", 240, 15.0))
                    .update(sample("upload", 420, 32.0))
                    .update(sample("upload", 680, 39.0))
                    .update(sample("upload", 1200, 47.77))
            }
            bounds(text(R.string.peer_speed_mbps_value, 47.77))
            bounds(text(R.string.peer_speed_mbps_value, 3.75))
            assertEquals(idle, fullLayout(9))
            bounds(text(R.string.peer_speed_local_sent))
            capture("04-upload")
            instrumentation.runOnMainSync {
                running.value = false
                result.value = SpeedMeasurement(1.5, 1.59, 2000.0, 2000.0, 15.3, testedAt, "192.0.2.13:9993")
            }
            bounds(text(R.string.peer_speed_complete_confirmed))
            bounds(text(R.string.peer_speed_recent_sample, 47.77))
            bounds(text(R.string.peer_speed_mbps_value, 1.5))
            bounds("192.0.2.13:9993")
            val date = DateUtils.formatDateTime(activity, testedAt,
                DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR)
            bounds(text(R.string.moon_tested_at, date))
            bounds(text(R.string.peer_speed_mbps_value, 1.59))
            assertEquals(idle, fullLayout(9))
            capture("05-completed")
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
