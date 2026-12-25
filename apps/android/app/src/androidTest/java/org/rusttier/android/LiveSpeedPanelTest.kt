// Exercise live test telemetry in the same Compose panel users see while measuring.
package org.rusttier.android

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Rect
import android.os.SystemClock
import android.text.format.DateUtils
import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.mutableStateOf
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.rusttier.android.ui.ConfirmedSpeedDirections
import org.rusttier.android.ui.PeerSpeedState
import org.rusttier.android.ui.R as UiR
import org.rusttier.android.ui.SpeedDiagnostics
import org.rusttier.android.ui.SpeedLive
import org.rusttier.android.ui.SpeedMeasurement
import org.rusttier.android.ui.SpeedPhase
import org.rusttier.android.ui.SpeedSample
import org.rusttier.android.ui.SpeedTestDialogContent
import org.rusttier.android.ui.finish
import org.rusttier.android.ui.speedGaugeScale
import org.rusttier.android.ui.speedGaugeValue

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
    fun sequenceExportAvailableOnTimeoutOnlyAfterNativeWriterConfirmation() {
        val initial = PeerSpeedState("moon", "run")
        val timeout = JSONObject().put("error", "timeout")
        assertTrue(!initial.finish(timeout, 123L).sequenceReady)
        val captured = initial.finish(timeout.put("sequenceReady", true), 124L)
        assertTrue(captured.sequenceReady)
        assertEquals("timeout", captured.error)
        assertTrue(!captured.running)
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
    fun measurementUnconfirmedKeepsConfirmedDownloadWithoutProvisionalGauges() {
        val live = SpeedLive().update(sample("download", 100, 34.0)).update(sample("upload", 100, 56.0))
        val state = PeerSpeedState("sample", "mock", live = live)
        val terminal = JSONObject().put("error", "measurement-unconfirmed")
        val partial = state.finish(terminal.put("confirmedDownloadMbps", 1.59)
            .put("confirmedUploadMbps", 88.0).put("confirmedJitterMs", 4.2), 1L)
        assertEquals("measurement-unconfirmed", partial.error)
        assertTrue(!partial.running)
        assertNull(partial.measurement)
        assertEquals(ConfirmedSpeedDirections(1.59, null, null), partial.confirmedPartial)
        assertEquals(1.59, speedGaugeValue(partial.confirmedPartial?.downloadMbps,
            live.lastPhaseRate(SpeedPhase.Download, 2000), terminalUnconfirmed = true)!!, 0.0)
        assertEquals(56.0, live.lastPhaseRate(SpeedPhase.Upload, 2000)!!, 0.0)
        assertNull(speedGaugeValue(partial.confirmedPartial?.uploadMbps,
            live.lastPhaseRate(SpeedPhase.Upload, 2000), terminalUnconfirmed = true))
        val noProof = state.finish(JSONObject().put("error", "measurement-unconfirmed")
            .put("downloadMbps", 77.0).put("confirmedUploadMbps", 88.0), 1L)
        assertNull(noProof.confirmedPartial)
        assertNull(speedGaugeValue(noProof.confirmedPartial?.downloadMbps,
            live.lastPhaseRate(SpeedPhase.Download, 2000), terminalUnconfirmed = true))
        assertEquals(0.0, state.finish(terminal.put("confirmedDownloadMbps", 0.0), 1L)
            .confirmedPartial!!.downloadMbps!!, 0.0)
        assertEquals(56.0, speedGaugeValue(null, 56.0, terminalUnconfirmed = false)!!, 0.0)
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
        val testedAt = 1_796_630_400_000L
        try {
            instrumentation.runOnMainSync {
                activity.setContent {
                    MaterialTheme {
                        val state = if (running.value || result.value != null || failure.value != null) {
                            val snapshot = PeerSpeedState("sample", "mock", running.value, result.value, live = live.value)
                            failure.value?.let { snapshot.finish(it, testedAt) } ?: snapshot
                        } else null
                        SpeedTestDialogContent(
                            peerId = "sample",
                            peerName = "Test telemetry (no network)",
                            networks = emptyList(),
                            moon = null,
                            target = "sample",
                            anyRunning = running.value,
                            state = state,
                            dismiss = {},
                        )
                    }
                }
            }
            fun bounds(expected: String): Rect {
                val deadline = SystemClock.elapsedRealtime() + 5_000
                while (SystemClock.elapsedRealtime() < deadline) {
                    val root = instrumentation.uiAutomation.rootInActiveWindow
                    val rect = root?.let { find(it, expected) }
                    if (rect != null) return rect
                    SystemClock.sleep(50)
                }
                error("Missing live speed UI content: $expected")
            }
            fun text(resource: Int, vararg args: Any) = activity.getString(resource, *args)
            fun layout(count: Int) = listOf(
                bounds(text(UiR.string.rusttier_peer_speed_phase_progress, text(UiR.string.rusttier_peer_speed_download))),
                bounds(text(UiR.string.rusttier_peer_speed_phase_progress, text(UiR.string.rusttier_peer_speed_upload))),
                bounds(text(UiR.string.rusttier_peer_speed_metric_latency)),
                bounds(text(UiR.string.rusttier_peer_speed_metric_jitter)),
                bounds(text(UiR.string.rusttier_peer_speed_graph_description, count)),
            )
            fun fullLayout(count: Int) = layout(count) + listOf(
                bounds(text(UiR.string.rusttier_peer_speed_test)),
                bounds(text(UiR.string.rusttier_moon_speed_start)),
                bounds(text(if (running.value) UiR.string.rusttier_peer_speed_stop else android.R.string.cancel))
                    .let { Rect(0, it.top, 0, it.bottom) },
            )
            fun capture(stage: String) {
                if (InstrumentationRegistry.getArguments().getString("captureSpeedDialog") != "true") return
                instrumentation.waitForIdleSync()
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
            val downloadLabel = bounds(text(UiR.string.rusttier_peer_speed_download))
            val uploadLabel = bounds(text(UiR.string.rusttier_peer_speed_upload))
            fun legends(count: Int): List<Rect> {
                val graph = bounds(text(UiR.string.rusttier_peer_speed_graph_description, count))
                val root = checkNotNull(instrumentation.uiAutomation.rootInActiveWindow)
                return listOf(UiR.string.rusttier_peer_speed_download, UiR.string.rusttier_peer_speed_upload).map { label ->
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
            bounds(text(UiR.string.rusttier_peer_speed_ms_value, 15.3))
            bounds(text(UiR.string.rusttier_peer_speed_ms_value, 3.1))
            assertEquals(idle, fullLayout(0))
            capture("02-latency")
            instrumentation.runOnMainSync {
                live.value = live.value.update(sample("download"))
                    .update(sample("download", 130, 18.0))
                    .update(sample("download", 360, 32.5))
                    .update(sample("download", 640, 45.0))
                    .update(sample("download", 900, 3.75))
            }
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 3.75))
            assertEquals(idle, fullLayout(4))
            bounds(text(UiR.string.rusttier_peer_speed_local_received))
            capture("03-download")
            instrumentation.runOnMainSync {
                live.value = live.value.update(sample("download", 1150, loaded = 22.5))
                    .update(sample("download", 2200, 0.0))
                    .update(sample("download", 3750, 8.0))
            }
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 3.75))
            instrumentation.runOnMainSync {
                live.value = live.value.update(sample("upload"))
                    .update(sample("upload", 240, 15.0))
                    .update(sample("upload", 420, 32.0))
                    .update(sample("upload", 680, 39.0))
                    .update(sample("upload", 1200, 47.77))
            }
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 47.77))
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 3.75))
            assertEquals(idle, fullLayout(10))
            bounds(text(UiR.string.rusttier_peer_speed_local_sent))
            capture("04-upload")
            instrumentation.runOnMainSync {
                running.value = false
                result.value = SpeedMeasurement(1.5, 1.59, 2000.0, 2000.0, 15.3, testedAt,
                    "192.0.2.13:9993", jitterMs = 4.2)
            }
            bounds(text(UiR.string.rusttier_peer_speed_complete_confirmed))
            bounds(text(UiR.string.rusttier_peer_speed_recent_sample, text(UiR.string.rusttier_peer_speed_mbps_value, 47.77)))
            bounds(text(UiR.string.rusttier_peer_speed_ms_value, 4.2))
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 1.5))
            bounds("192.0.2.13:9993")
            val date = DateUtils.formatDateTime(activity, testedAt,
                DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR)
            bounds(text(UiR.string.rusttier_moon_tested_at, date))
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 1.59))
            assertEquals(idle, fullLayout(10))
            capture("05-completed")
            instrumentation.runOnMainSync {
                result.value = checkNotNull(result.value).copy(downloadMbps = 0.0, uploadMbps = 0.004)
            }
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 0.0))
            bounds("<" + text(UiR.string.rusttier_peer_speed_mbps_value, 0.01))
            assertEquals(idle, fullLayout(10))
            instrumentation.runOnMainSync {
                result.value = null
                failure.value = JSONObject().put("error", "timeout")
            }
            bounds(text(UiR.string.rusttier_peer_speed_timeout))
            assertEquals(idle, fullLayout(10))
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let { find(it, text(UiR.string.rusttier_peer_speed_ready)) })
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let {
                find(it, text(UiR.string.rusttier_peer_speed_mbps_value, 3.75))
            })
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let {
                find(it, text(UiR.string.rusttier_peer_speed_mbps_value, 47.77))
            })
            instrumentation.runOnMainSync {
                failure.value = JSONObject().put("error", "timeout")
                    .put("confirmedDownloadMbps", 1.59).put("confirmedJitterMs", 4.2)
            }
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 1.59))
            bounds(text(UiR.string.rusttier_peer_speed_recent_sample, text(UiR.string.rusttier_peer_speed_mbps_value, 3.75)))
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let {
                find(it, text(UiR.string.rusttier_peer_speed_mbps_value, 47.77))
            })
            bounds(text(UiR.string.rusttier_peer_speed_ms_value, 4.2))
            bounds(text(UiR.string.rusttier_peer_speed_timeout))
            assertEquals(idle, fullLayout(10))
            assertNull(instrumentation.uiAutomation.rootInActiveWindow?.let {
                find(it, text(UiR.string.rusttier_peer_speed_complete_confirmed))
            })
            instrumentation.runOnMainSync {
                failure.value = null
                running.value = true
                live.value = SpeedLive().update(sample("upload")).update(sample("upload", 120, 14.5))
            }
            bounds(text(UiR.string.rusttier_peer_speed_mbps_value, 14.5))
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
