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
    fun diagnosticsCaptureFailedAndCancelledTestsWithoutAddressesOrCredentials() {
        val samples = SpeedDiagnostics("moon-tcp", 2000, 100L)
            .observe(JSONObject().put("kind", "diagnostic").put("stage", "tcp-connect")
                .put("address", "192.0.2.11:9993").put("token", "internal-token"), 120L)
            .observe(sample("download", 325L, 2.29).put("kind", "progress")
                .put("network", "0123456789abcdef"), 500L)
        val finished = samples.finish(JSONObject().put("error", "timeout").put("uploadBytesSent", 42)
            .put("peer", "0123456789"), 4100L)
        val encoded = finished.toJson()
        val report = JSONObject(encoded)
        assertEquals(2000, report.getInt("directionDurationMs"))
        assertEquals("tcp-connect", report.getJSONArray("events").getJSONObject(0).getString("stage"))
        assertEquals(2.29, report.getJSONArray("events").getJSONObject(1).getDouble("mbps"), 0.0)
        assertEquals("timeout", report.getJSONObject("terminal").getString("outcome"))
        assertEquals(42L, report.getJSONObject("terminal").getLong("uploadBytesSent"))
        assertTrue(listOf("192.0.2.11", "internal-token", "0123456789").none(encoded::contains))
        val cancelled = samples.finish(JSONObject().put("error", "cancelled"), 560L)
        assertEquals("cancelled", JSONObject(cancelled.toJson()).getJSONObject("terminal").getString("outcome"))
        assertSame(cancelled, cancelled.observe(sample("upload", 10, 42.0).put("kind", "progress"), 570L))
    }

    @Test
    fun diagnosticsBoundHistoryAndDoNotLoseTheOutcome() {
        var record = SpeedDiagnostics("moon-udp", 2000, 0)
        repeat(250) { record = record.observe(sample("upload", it.toLong(), 0.0)
            .put("kind", "progress"), it.toLong()) }
        val exported = JSONObject(record.finish(JSONObject(), 250L).toJson())
        assertEquals(192, exported.getJSONArray("events").length())
        assertEquals(58, exported.getInt("droppedEvents"))
        assertEquals("complete", exported.getJSONObject("terminal").getString("outcome"))
    }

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
        assertSame(loaded, loaded.update(sample("upload", 240, loaded = 1.0, jitter = 0.0)))
        val download = loaded.update(sample("download"))
        assertNull(download.loadedLatencyMs)
        assertNull(download.mbps)
        assertSame(download, download.update(sample("upload", 500, 1.0)))
        assertEquals(2, download.update(sample("download", 133, 0.0)).samples.size)
    }

    @Test
    fun gaugeFreezesAtTransferWindowButKeepsEveryChartSample() {
        val active = SpeedLive().update(sample("download", 300, 3.75))
        val withTail = active.update(sample("download", 2001, 0.0))
        assertEquals(3.75, withTail.lastPhaseRate(SpeedPhase.Download, 2000L)!!, 0.0)
        assertEquals(0.0, withTail.samples.last().mbps, 0.0)
        val withLateTraffic = withTail.update(sample("download", 3750, 8.0))
        assertEquals(3.75, withLateTraffic.lastPhaseRate(SpeedPhase.Download, 2000L)!!, 0.0)
        assertEquals(8.0, withLateTraffic.samples.last().mbps, 0.0)
        val realZero = active.update(sample("download", 2000, 0.0)).update(sample("download", 2001, 0.0))
        assertEquals(0.0, realZero.lastPhaseRate(SpeedPhase.Download, 2000L)!!, 0.0)
        val noSample = SpeedLive().update(sample("upload", 2001, 0.0))
        assertNull(noSample.lastPhaseRate(SpeedPhase.Upload, 2000L))
    }

    @Test
    fun timeoutRetainsOnlyConfirmedDirectionsAndNeverBecomesSuccess() {
        val state = PeerSpeedState("sample", "mock")
        val timeout = JSONObject().put("error", "timeout")
            .put("confirmedDownloadMbps", 0.0).put("confirmedJitterMs", 4.2)
        val partial = state.finish(timeout, 1L)
        assertEquals("timeout", partial.error)
        assertNull(partial.measurement)
        assertEquals(0.0, partial.confirmedPartial!!.downloadMbps!!, 0.0)
        assertNull(partial.confirmedPartial!!.uploadMbps)
        assertEquals(4.2, partial.confirmedPartial!!.jitterMs!!, 0.0)
        assertNull(state.finish(JSONObject().put("error", "timeout").put("confirmedJitterMs", 4.2), 1L).confirmedPartial)
        for (error in listOf("network-changed", "unauthorized", "cancelled")) {
            assertNull(state.finish(timeout.put("error", error), 1L).confirmedPartial)
        }
    }

    @Test
    fun clientEventsPublishEachConfirmationAndIgnoreOldRunsAfterTimeout() {
        fun JSONObject.inRun(token: String = "new") = put("token", token)
        val run = PeerSpeedState("sample", "new")
        val download = run.receiveEvent(
            JSONObject().inRun().put("kind", "confirmed").put("confirmedDownloadMbps", 14.5),
            1L, 10L,
        )
        assertTrue(download.running)
        assertEquals(14.5, download.confirmedPartial!!.downloadMbps!!, 0.0)
        assertNull(download.confirmedPartial!!.uploadMbps)
        assertNull(download.confirmedPartial!!.jitterMs)
        val liveUpload = download.receiveEvent(sample("upload", 100, 100.0).inRun().put("kind", "progress"), 2L, 10L)
        val upload = JSONObject().inRun().put("kind", "confirmed").put("confirmedUploadMbps", 0.0)
        assertSame(liveUpload, liveUpload.receiveEvent(JSONObject(upload.toString()).inRun("old"), 3L, 10L))
        val both = liveUpload.receiveEvent(upload, 4L, 10L)
        assertEquals(14.5, both.confirmedPartial!!.downloadMbps!!, 0.0)
        assertEquals(0.0, both.confirmedPartial!!.uploadMbps!!, 0.0)
        val timedOut = liveUpload.receiveEvent(JSONObject().inRun().put("error", "timeout"), 5L, 10L)
        assertEquals("timeout", timedOut.error)
        assertEquals(14.5, timedOut.confirmedPartial!!.downloadMbps!!, 0.0)
        assertNull(timedOut.confirmedPartial!!.uploadMbps)
        assertSame(timedOut, timedOut.receiveEvent(upload, 6L, 10L))
        val cancelled = liveUpload.receiveEvent(JSONObject().inRun().put("error", "cancelled"), 7L, 10L)
        assertNull(cancelled.confirmedPartial)
    }

    @Test
    fun exactUdpUploadHidesAdmissionButPreservesPeerReport() {
        val download = SpeedSample(SpeedPhase.Download, 2_000, 8.0)
        val admitted = SpeedSample(SpeedPhase.Upload, 2_000, 900.0)
        val live = SpeedLive(samples = listOf(download, admitted), peakMbps = 900.0)
        assertEquals(listOf(download, admitted), live.displayedSamples(false))
        assertEquals(listOf(download), live.displayedSamples(true))
        val visibleUpload = live.displayedSamples(true).lastPhaseRate(SpeedPhase.Upload, 2_000)
        assertNull(settledGaugeRate(null, visibleUpload, false))
        assertNull(settledGaugeRate(null, visibleUpload, true))
        assertEquals(1.769472, settledGaugeRate(1.769472, visibleUpload, true)!!, 0.0)
    }

    @Test
    fun terminalTimeoutKeepsConfirmedRatesButDoesNotPresentLiveUploadAsAResult() {
        assertEquals(23.1, settledGaugeRate(23.1, 0.0, true)!!, 0.0)
        assertEquals(0.0, settledGaugeRate(0.0, 124.9, true)!!, 0.0)
        assertNull(settledGaugeRate(null, 0.0, true))
        assertNull(settledGaugeRate(null, 124.9, true))
        assertEquals(124.9, settledGaugeRate(null, 124.9, false)!!, 0.0)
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
        val failure = mutableStateOf<JSONObject?>(null)
        val confirmed = mutableStateOf<ConfirmedSpeedDirections?>(null)
        val testedAt = 1_796_630_400_000L
        try {
            instrumentation.runOnMainSync {
                activity.setContent {
                    MaterialTheme {
                        val state = if (running.value || result.value != null || failure.value != null) {
                            val snapshot = PeerSpeedState("sample", "mock", running.value, result.value, live = live.value,
                                confirmedPartial = confirmed.value)
                            failure.value?.let { snapshot.finish(it, testedAt) } ?: snapshot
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
                // Stop and Cancel have different text widths, but share the same action row.
                bounds(text(if (running.value) R.string.peer_speed_stop else android.R.string.cancel))
                    .let { Rect(0, it.top, 0, it.bottom) },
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
            fun legends(count: Int): List<Rect> {
                val graph = bounds(text(R.string.peer_speed_graph_description, count))
                val root = checkNotNull(instrumentation.uiAutomation.rootInActiveWindow)
                return listOf(R.string.peer_speed_download, R.string.peer_speed_upload).map { label ->
                    findAll(root, text(label)).first { it.top >= graph.bottom }
                }
            }
            val idleLegends = legends(0)
            assertTrue(idleLegends[0].centerX() < idleLegends[1].centerX())
            assertTrue(kotlin.math.abs(idle[0].centerX() - idleLegends[0].centerX()) <= 1)
            assertTrue(kotlin.math.abs(idle[1].centerX() - idleLegends[1].centerX()) <= 1)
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
                    .update(sample("download", 2200, 0.0))
                    .update(sample("download", 3750, 8.0))
            }
            bounds(text(R.string.peer_speed_mbps_value, 3.75))
            val downloadBeforeUpload = live.value
            instrumentation.runOnMainSync {
                running.value = false
                failure.value = JSONObject().put("error", "timeout").put("confirmedDownloadMbps", 1.59)
            }
            bounds(text(R.string.peer_speed_upload_timeout))
            bounds(text(R.string.peer_speed_mbps_value, 1.59))
            assertEquals(idle, fullLayout(6))
            instrumentation.runOnMainSync {
                failure.value = null
                running.value = true
                live.value = downloadBeforeUpload.update(sample("upload"))
                    .update(sample("upload", 240, 15.0))
                    .update(sample("upload", 420, 32.0))
                    .update(sample("upload", 680, 39.0))
                    .update(sample("upload", 1200, 47.77))
            }
            bounds(text(R.string.peer_speed_mbps_value, 47.77))
            bounds(text(R.string.peer_speed_mbps_value, 3.75))
            instrumentation.runOnMainSync {
                confirmed.value = JSONObject().put("confirmedDownloadMbps", 1.59).confirmedSpeedDirections()
            }
            bounds(text(R.string.peer_speed_mbps_value, 1.59))
            bounds(text(R.string.peer_speed_mbps_value, 47.77))
            assertEquals(idle, fullLayout(10))
            bounds(text(R.string.peer_speed_local_sent))
            capture("04-upload")
            instrumentation.runOnMainSync {
                confirmed.value = JSONObject().put("confirmedDownloadMbps", 1.59)
                    .put("confirmedUploadMbps", 1.5).confirmedSpeedDirections()
            }
            bounds(text(R.string.peer_speed_mbps_value, 1.59))
            bounds(text(R.string.peer_speed_mbps_value, 1.5))
            assertEquals(idle, fullLayout(10))
            instrumentation.runOnMainSync {
                running.value = false
                result.value = SpeedMeasurement(1.5, 1.59, 2000.0, 2000.0, 15.3, testedAt,
                    "192.0.2.13:9993", jitterMs = 4.2)
            }
            bounds(text(R.string.peer_speed_complete_confirmed))
            bounds(text(R.string.peer_speed_recent_sample, text(R.string.peer_speed_mbps_value, 47.77)))
            bounds(text(R.string.peer_speed_ms_value, 4.2))
            bounds(text(R.string.peer_speed_mbps_value, 1.5))
            bounds("192.0.2.13:9993")
            val date = DateUtils.formatDateTime(activity, testedAt,
                DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR)
            bounds(text(R.string.moon_tested_at, date))
            bounds(text(R.string.peer_speed_mbps_value, 1.59))
            assertEquals(idle, fullLayout(10))
            capture("05-completed")
            instrumentation.runOnMainSync {
                result.value = checkNotNull(result.value).copy(downloadMbps = 0.0, uploadMbps = 0.004)
            }
            bounds(text(R.string.peer_speed_mbps_value, 0.0))
            bounds("<" + text(R.string.peer_speed_mbps_value, 0.01))
            assertEquals(idle, fullLayout(10))
            instrumentation.runOnMainSync {
                // A different run times out; keep its live samples, not the
                // successful run's already-confirmed upload and download.
                result.value = null
                confirmed.value = null
                failure.value = JSONObject().put("error", "timeout")
            }
            bounds(text(R.string.peer_speed_upload_timeout))
            assertEquals(idle, fullLayout(10))
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let { find(it, text(R.string.peer_speed_ready)) })
            // Timeout keeps the chart/layout but never promotes live samples to results.
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let {
                find(it, text(R.string.peer_speed_mbps_value, 3.75))
            })
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let {
                find(it, text(R.string.peer_speed_mbps_value, 47.77))
            })
            instrumentation.runOnMainSync {
                failure.value = JSONObject().put("error", "timeout")
                    .put("confirmedDownloadMbps", 1.59).put("confirmedJitterMs", 4.2)
            }
            bounds(text(R.string.peer_speed_mbps_value, 1.59))
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let {
                find(it, text(R.string.peer_speed_mbps_value, 47.77))
            })
            bounds(text(R.string.peer_speed_ms_value, 4.2))
            bounds(text(R.string.peer_speed_upload_timeout))
            assertEquals(idle, fullLayout(10))
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let {
                find(it, text(R.string.peer_speed_complete_confirmed))
            })
            // Legacy peers can report upload first; the visible columns must not swap.
            instrumentation.runOnMainSync {
                failure.value = null
                confirmed.value = null
                running.value = true
                live.value = SpeedLive().update(sample("upload")).update(sample("upload", 120, 14.5))
            }
            bounds(text(R.string.peer_speed_mbps_value, 14.5))
            assertEquals(idleLegends, legends(1))
            assertEquals(idle, fullLayout(1))
        } finally {
            instrumentation.runOnMainSync { activity.finish() }
        }
    }

    private fun findAll(node: AccessibilityNodeInfo, expected: String): List<Rect> =
        buildList {
            if (node.text?.toString() == expected) add(Rect().also(node::getBoundsInScreen))
            for (i in 0 until node.childCount) node.getChild(i)?.let { addAll(findAll(it, expected)) }
        }

    private fun find(node: AccessibilityNodeInfo, expected: String): Rect? {
        if (node.text?.toString() == expected || node.contentDescription?.toString() == expected) {
            return Rect().also(node::getBoundsInScreen)
        }
        return (0 until node.childCount).firstNotNullOfOrNull { node.getChild(it)?.let { child -> find(child, expected) } }
    }
}
