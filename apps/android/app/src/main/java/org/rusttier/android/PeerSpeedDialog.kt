// Measure the authenticated current peer path through one of its shared networks.
package org.rusttier.android

import android.os.SystemClock
import android.text.format.DateUtils
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

internal fun speedNetworks(peer: Peer, connection: ConnectionState): List<ConnectionState> {
    if (peer.role.equals("planet", ignoreCase = true)) return emptyList()
    val active = connection.profiles.values.filter { it.status == "OK" }
    val verified = active.filter { it.profileId in peer.speedTestNetworks }
    // A known peer can still exchange certificates on a selected local network.
    return verified.ifEmpty { active }
}

internal data class SpeedMeasurement(
    val uploadMbps: Double, val downloadMbps: Double,
    val uploadDurationMs: Double, val downloadDurationMs: Double,
    val latencyMs: Double, val testedAt: Long, val address: String?, val jitterMs: Double? = null,
)

internal data class MoonSpeedPath(val world: String, val endpoint: MoonEndpointRow, val observedAddress: String?)

internal enum class SpeedPhase { Latency, Upload, Download }

internal data class SpeedSample(val phase: SpeedPhase, val elapsedMs: Long, val mbps: Double)
internal data class SpeedLive(
    val phase: SpeedPhase = SpeedPhase.Latency,
    val mbps: Double? = null,
    val latencyMs: Double? = null,
    val loadedLatencyMs: Double? = null,
    val peakMbps: Double = 0.0,
    val samples: List<SpeedSample> = emptyList(),
    val jitterMs: Double? = null,
    val elapsedMs: Long = 0,
    val transferOrder: List<SpeedPhase> = emptyList(),
) {
    fun update(value: JSONObject): SpeedLive {
        val next = when (value.optString("phase")) {
            "latency" -> SpeedPhase.Latency
            "upload" -> SpeedPhase.Upload
            "download" -> SpeedPhase.Download
            else -> return this
        }
        if (next != phase && (next == SpeedPhase.Latency || next in transferOrder)) return this
        val rate = value.optDouble("mbps").takeIf { it.isFinite() && it >= 0 }
        val elapsed = value.optLong("elapsedMs", -1)
        if (next == phase && elapsed >= 0 && elapsed < elapsedMs) return this
        val previous = samples.lastOrNull { it.phase == next }
        if (rate != null && (elapsed < 0 || (previous != null && elapsed <= previous.elapsedMs))) return this
        val nextSamples = if (rate != null && next != SpeedPhase.Latency) {
            (samples + SpeedSample(next, elapsed, rate)).takeLast(192)
        } else samples
        return copy(
            phase = next,
            mbps = rate ?: mbps.takeIf { next == phase },
            latencyMs = value.optDouble("latencyMs").takeIf { it.isFinite() && it >= 0 } ?: latencyMs,
            loadedLatencyMs = value.optDouble("loadedLatencyMs").takeIf { it.isFinite() && it >= 0 }
                ?: loadedLatencyMs.takeIf { next == phase },
            jitterMs = value.optDouble("jitterMs").takeIf { it.isFinite() && it >= 0 } ?: jitterMs,
            elapsedMs = elapsed.coerceAtLeast(if (next == phase) elapsedMs else 0),
            transferOrder = if (next != SpeedPhase.Latency && next !in transferOrder) transferOrder + next else transferOrder,
            peakMbps = if (next == SpeedPhase.Latency) peakMbps else maxOf(peakMbps, rate ?: 0.0),
            samples = nextSamples,
        )
    }
}

internal data class ConfirmedSpeedDirections(
    val downloadMbps: Double?,
    val uploadMbps: Double?,
    val jitterMs: Double?,
)

internal data class PeerSpeedState(
    val target: String, val token: String, val running: Boolean = true,
    val measurement: SpeedMeasurement? = null, val error: String? = null,
    val live: SpeedLive = SpeedLive(),
    val confirmedPartial: ConfirmedSpeedDirections? = null,
    val diagnostics: SpeedDiagnostics? = null,
    val sequenceReady: Boolean = false,
)

internal fun JSONObject.confirmedSpeedDirections(): ConfirmedSpeedDirections? {
    fun nonnegative(name: String): Double? = optDouble(name).takeIf { it.isFinite() && it >= 0 }
    val download = nonnegative("confirmedDownloadMbps")
    val upload = nonnegative("confirmedUploadMbps")
    return if (download != null || upload != null) {
        ConfirmedSpeedDirections(download, upload, nonnegative("confirmedJitterMs"))
    } else null
}

private fun ConfirmedSpeedDirections?.mergeConfirmed(
    newer: ConfirmedSpeedDirections?,
): ConfirmedSpeedDirections? {
    if (this == null) return newer
    if (newer == null) return this
    return ConfirmedSpeedDirections(
        newer.downloadMbps ?: downloadMbps,
        newer.uploadMbps ?: uploadMbps,
        newer.jitterMs ?: jitterMs,
    )
}

internal fun PeerSpeedState.finish(value: JSONObject, testedAt: Long): PeerSpeedState {
    val error = value.optString("error").ifBlank { null }
    fun nonnegative(name: String): Double? = value.optDouble(name).takeIf { it.isFinite() && it >= 0 }
    val measurement = if (error == null) SpeedMeasurement(
        uploadMbps = value.getDouble("uploadMbps"),
        downloadMbps = value.getDouble("downloadMbps"),
        uploadDurationMs = value.getDouble("uploadDurationMs"),
        downloadDurationMs = value.getDouble("downloadDurationMs"),
        latencyMs = value.getDouble("latencyMs"),
        jitterMs = nonnegative("jitterMs"),
        testedAt = testedAt,
        address = value.optString("address").takeIf { !value.isNull("address") },
    ) else null
    val confirmed = if (error == "timeout") confirmedPartial.mergeConfirmed(value.confirmedSpeedDirections()) else null
    return copy(running = false, measurement = measurement, error = error, confirmedPartial = confirmed,
        diagnostics = diagnostics?.finish(value, SystemClock.elapsedRealtime()),
        sequenceReady = value.optBoolean("sequenceReady"))
}

internal fun PeerSpeedState.receiveEvent(value: JSONObject, observedAt: Long, testedAt: Long): PeerSpeedState {
    if (!running || token != value.optString("token")) return this
    return when (val kind = value.optString("kind")) {
        "confirmed" -> copy(confirmedPartial = confirmedPartial.mergeConfirmed(value.confirmedSpeedDirections()))
        "progress", "diagnostic" -> copy(
            live = if (kind == "progress") live.update(value) else live,
            diagnostics = diagnostics?.observe(value, observedAt),
        )
        else -> finish(value, testedAt)
    }
}

internal object PeerSpeedTests {
    private val state = MutableStateFlow<PeerSpeedState?>(null)
    val view = state.asStateFlow()

    fun start(context: android.content.Context, target: String, peer: String, network: String, seconds: Int, moon: MoonSpeedPath?) {
        if (state.value?.running == true) return
        if (!PeerSpeedCapabilities.canAttempt(SpeedSupportTarget(peer, network), moon != null)) return
        val transport = when {
            moon == null -> "peer"
            moon.endpoint.url.startsWith("tcp://", ignoreCase = true) -> "moon-tcp"
            else -> "moon-udp"
        }
        val next = PeerSpeedState(target, UUID.randomUUID().toString(),
            diagnostics = SpeedDiagnostics(transport, seconds * 1000, SystemClock.elapsedRealtime()))
        state.value = next
        val request = JSONObject().put("peer", peer).put("network", network)
            .put("token", next.token).put("seconds", seconds)
        moon?.let {
            request.put("moon", JSONObject().put("world", it.world).put("endpoint", it.endpoint.url)
                .put("observedAddress", it.observedAddress))
        }
        if (moon != null) {
            val directory = java.io.File(context.cacheDir, "speed-sequence")
            if (directory.isDirectory || directory.mkdirs()) {
                // Keep only the most recent completed traces, never one currently being written.
                directory.listFiles()?.filter { it.isFile && it.name.matches(Regex("[a-f0-9-]{36}\\.tsv")) }
                    ?.sortedByDescending { it.lastModified() }?.drop(2)?.forEach { it.delete() }
                request.put("sequence_path", java.io.File(directory, "${next.token}.tsv").absolutePath)
            }
        }
        if (!RustTierVpnService.testPeerSpeed(request.toString())) {
            state.update { current ->
                if (current?.token == next.token && current.running) {
                    current.finish(JSONObject().put("error", "service"), System.currentTimeMillis())
                } else current
            }
        }
    }

    fun cancel(target: String) {
        val current = state.value?.takeIf { it.target == target && it.running } ?: return
        // Freeze the cancelled session before native callbacks can arrive.
        val cancelled = current.finish(JSONObject().put("error", "cancelled"), System.currentTimeMillis())
        if (state.compareAndSet(current, cancelled)) RustTierVpnService.testPeerSpeed("")
    }

    fun clear(target: String? = null) {
        val current = state.value ?: return
        if (target != null && current.target != target) return
        state.value = null
        if (current.running) RustTierVpnService.testPeerSpeed("")
    }

    fun receive(encoded: String) {
        val value = runCatching { JSONObject(encoded) }.getOrNull() ?: return
        if (value.optString("kind") == "support") {
            PeerSpeedCapabilities.receive(value)
            return
        }
        val observedAt = SystemClock.elapsedRealtime()
        val testedAt = System.currentTimeMillis()
        state.update { current -> current?.receiveEvent(value, observedAt, testedAt) }
    }
}

@Composable
internal fun SpeedTestDialog(
    peerId: String, peerName: String?, networks: List<ConnectionState>,
    moon: MoonSpeedPath? = null, dismiss: () -> Unit,
) {
    val target = moon?.let { "${it.world}/$peerId/${it.endpoint.url}" } ?: peerId
    val results by PeerSpeedTests.view.collectAsState()
    val state = results?.takeIf { it.target == target }
    SpeedTestDialogContent(peerId, peerName, networks, moon, target, results?.running == true, state, dismiss)
    DisposableEffect(target) {
        onDispose { PeerSpeedTests.clear(target) }
    }
}

@Composable
internal fun SpeedTestDialogContent(
    peerId: String, peerName: String?, networks: List<ConnectionState>, moon: MoonSpeedPath?,
    target: String, anyRunning: Boolean, state: PeerSpeedState?, dismiss: () -> Unit,
) {
    val running = state?.running == true
    val context = LocalContext.current
    val diagnosticsLabel = stringResource(R.string.peer_speed_export_diagnostics)
    val scope = rememberCoroutineScope()
    var pendingReport by rememberSaveable(target) { mutableStateOf<String?>(null) }
    var pendingSequence by rememberSaveable(target) { mutableStateOf<String?>(null) }
    val exportSequence = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/tab-separated-values")) { uri ->
        val token = pendingSequence
        pendingSequence = null
        if (uri != null && token != null) scope.launch {
            val saved = withContext(Dispatchers.IO) {
                runCatching {
                    val source = java.io.File(context.cacheDir, "speed-sequence/$token.tsv")
                    source.inputStream().use { input ->
                        checkNotNull(context.contentResolver.openOutputStream(uri, "wt"))
                            .use { output -> input.copyTo(output) }
                    }
                }.isSuccess
            }
            if (!saved) Toast.makeText(context, R.string.peer_speed_export_failed, Toast.LENGTH_SHORT).show()
        }
    }
    val export = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        val report = pendingReport
        pendingReport = null
        if (uri != null && report != null) scope.launch {
            val saved = withContext(Dispatchers.IO) {
                runCatching {
                    val output = checkNotNull(context.contentResolver.openOutputStream(uri, "wt"))
                    output.bufferedWriter(Charsets.UTF_8).use { it.write(report) }
                }.isSuccess
            }
            if (!saved) Toast.makeText(context, R.string.peer_speed_export_failed, Toast.LENGTH_SHORT).show()
        }
    }
    val colors = MaterialTheme.colorScheme
    val defaultNetwork = networks.firstOrNull { entry ->
        entry.profileId?.let { PeerSpeedCapabilities.supports(SpeedSupportTarget(peerId, it), moon != null) } == true
    } ?: networks.firstOrNull()
    var network by rememberSaveable(target) { mutableStateOf(defaultNetwork?.profileId) }
    var seconds by rememberSaveable(target) { mutableStateOf(2) }
    val selected = networks.firstOrNull { it.profileId == network } ?: defaultNetwork
    val supportTarget = selected?.profileId?.let { SpeedSupportTarget(peerId, it) }
    val support = observeSpeedSupport(supportTarget.takeUnless { running })
    AlertDialog(
        onDismissRequest = dismiss,
        title = {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.peer_speed_test), Modifier.weight(1f))
                TextButton(
                    enabled = state?.diagnostics != null && pendingReport == null,
                    onClick = {
                        state?.diagnostics?.toJson()?.let { report ->
                            pendingReport = report
                            try {
                                export.launch("rusttier-speed-diagnostics.json")
                            } catch (_: android.content.ActivityNotFoundException) {
                                pendingReport = null
                                Toast.makeText(context, R.string.peer_speed_export_failed, Toast.LENGTH_SHORT).show()
                            }
                        }
                    },
                ) { Text(diagnosticsLabel) }
            }
        },
        text = {
            Column(Modifier.fillMaxWidth().height(496.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Column(Modifier.fillMaxWidth().weight(1f).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(moon?.endpoint?.url ?: peerName ?: peerId, style = MaterialTheme.typography.titleSmall)
                    if (state?.sequenceReady == true) {
                        TextButton(enabled = pendingSequence == null, onClick = {
                            pendingSequence = state.token
                            try {
                                exportSequence.launch("rusttier-speed-sequence-${state.token.take(8)}.tsv")
                            } catch (_: android.content.ActivityNotFoundException) {
                                pendingSequence = null
                                Toast.makeText(context, R.string.peer_speed_export_failed, Toast.LENGTH_SHORT).show()
                            }
                        }) { Text(stringResource(R.string.peer_speed_export_sequence)) }
                    }
                    if (peerName != null || moon != null) Text(peerId, fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelMedium)
                    Text(stringResource(if (moon == null) R.string.peer_speed_current_path else R.string.moon_speed_exact_path),
                        color = colors.onSurfaceVariant)
                    val failure = state?.error?.let { error ->
                        when (error) {
                            "unavailable" -> R.string.peer_speed_unavailable
                            "unauthorized" -> R.string.peer_speed_no_authorization
                            "busy" -> R.string.peer_speed_busy
                            "timeout" -> if ((state.live.phase == SpeedPhase.Upload ||
                                state.confirmedPartial?.downloadMbps != null) &&
                                state.confirmedPartial?.uploadMbps == null) {
                                R.string.peer_speed_upload_timeout
                            } else R.string.peer_speed_timeout
                            "cancelled" -> R.string.peer_speed_cancelled
                            "network-changed" -> R.string.moon_speed_network_changed
                            "measurement-unconfirmed" -> R.string.peer_speed_measurement_unconfirmed
                            else -> R.string.peer_speed_failed
                        }
                    }
                    LiveSpeedPanel(state?.live ?: SpeedLive(), seconds, running, state?.measurement, failure, state?.confirmedPartial)
                    if (state?.measurement != null) {
                        TextButton(onClick = { PeerSpeedTests.clear(target) }) {
                            Text(stringResource(R.string.peer_speed_edit_options))
                        }
                    }
                    if (!running && state?.measurement == null) {
                        Text(stringResource(R.string.peer_speed_network), style = MaterialTheme.typography.labelLarge)
                        networks.forEach { entry ->
                            Row(Modifier.fillMaxWidth().clickable(enabled = !running) { network = entry.profileId },
                                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                RadioButton(selected = entry.profileId == selected?.profileId, onClick = null, enabled = !running)
                                Column(Modifier.weight(1f)) {
                                    entry.networkName?.takeIf(String::isNotBlank)?.let { Text(it) }
                                    Text(entry.profileId.orEmpty(), fontFamily = FontFamily.Monospace,
                                        color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                        Text(stringResource(R.string.peer_speed_duration), style = MaterialTheme.typography.labelLarge)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf(2, 5, 10).forEach { duration ->
                                FilterChip(selected = seconds == duration, onClick = { seconds = duration },
                                    enabled = !running, label = { Text(stringResource(R.string.peer_speed_seconds, duration)) })
                            }
                        }
                        // The legacy shared-network check is not proof that the exact
                        // Moon endpoint supports the independent measurement protocol.
                        if (moon == null || support?.canAttempt(true) != true) {
                            SpeedSupportStatus(supportTarget, support, moon != null)
                        }
                    }
                }
                // Reserve the same footer in every phase; result metadata never lives below the scroll viewport.
                val measurement = state?.measurement
                val testedAt = measurement?.let {
                    DateUtils.formatDateTime(LocalContext.current, it.testedAt,
                        DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR)
                }
                Column(Modifier.fillMaxWidth()) {
                    Text(measurement?.address ?: " ", fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(testedAt?.let { stringResource(R.string.moon_tested_at, it) } ?: " ",
                        color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        },
        confirmButton = {
            Button(onClick = { selected?.profileId?.let { PeerSpeedTests.start(context, target, peerId, it, seconds, moon) } },
                enabled = support?.canAttempt(moon != null) == true && !anyRunning) {
                Text(stringResource(R.string.moon_speed_start))
            }
        },
        dismissButton = {
            TextButton(onClick = { if (running) PeerSpeedTests.cancel(target) else dismiss() }) {
                Text(stringResource(if (running) R.string.peer_speed_stop else android.R.string.cancel))
            }
        },
    )
}

internal fun SpeedLive.lastPhaseRate(phase: SpeedPhase, windowMs: Long): Double? =
    // Late traffic stays in the chart, but the live numeric gauge reports only the selected
    // transfer window; a real zero measured at its deadline is still a valid gauge sample.
    samples.lastOrNull { it.phase == phase && it.elapsedMs <= windowMs }?.mbps

@Composable
private fun speedRateText(mbps: Double): String =
    if (mbps > 0.0 && mbps < 0.01) "<" + stringResource(R.string.peer_speed_mbps_value, 0.01)
    else stringResource(R.string.peer_speed_mbps_value, mbps)

// One rhythm for both metric columns, gauges and the chart legend.
internal fun settledGaugeRate(confirmed: Double?, sample: Double?, timedOut: Boolean): Double? =
    confirmed ?: sample.takeUnless { timedOut }

private val speedPanelRowGap = 8.dp
private val speedPanelDetailGap = 4.dp
private val speedGaugeEdgeInset = 4.dp
private val speedChartHeight = 48.dp
private val speedDirections = listOf(SpeedPhase.Download, SpeedPhase.Upload)

@Composable
internal fun LiveSpeedPanel(
    live: SpeedLive,
    seconds: Int,
    running: Boolean = true,
    result: SpeedMeasurement? = null,
    failure: Int? = null,
    confirmedPartial: ConfirmedSpeedDirections? = null,
) {
    val colors = MaterialTheme.colorScheme
    val label = when {
        failure != null -> failure
        result != null -> R.string.peer_speed_complete_confirmed
        !running -> R.string.peer_speed_ready
        live.phase == SpeedPhase.Upload -> R.string.peer_speed_upload
        live.phase == SpeedPhase.Download -> R.string.peer_speed_download
        else -> R.string.peer_speed_phase_latency
    }
    val peak = maxOf(live.peakMbps, result?.uploadMbps ?: confirmedPartial?.uploadMbps ?: 0.0,
        result?.downloadMbps ?: confirmedPartial?.downloadMbps ?: 0.0)
    // Scale the drawings, not the traffic. Shared bands keep the two gauges comparable.
    val gaugeScale = speedGaugeScale(peak)
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(speedPanelRowGap)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(speedPanelRowGap)) {
            SpeedMetric(stringResource(R.string.peer_speed_metric_latency), result?.latencyMs ?: live.latencyMs,
                Modifier.weight(1f))
            val jitterMs = if (result != null) result.jitterMs else confirmedPartial?.jitterMs ?: live.jitterMs
            SpeedMetric(stringResource(R.string.peer_speed_metric_jitter), jitterMs, Modifier.weight(1f))
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(speedPanelRowGap)) {
            for (phase in speedDirections) {
                val upload = phase == SpeedPhase.Upload
                val confirmedRate = if (upload) confirmedPartial?.uploadMbps else confirmedPartial?.downloadMbps
                val finalRate = (if (upload) result?.uploadMbps else result?.downloadMbps) ?: confirmedRate
                val active = running && live.phase == phase
                val done = finalRate != null || (running && live.transferOrder.size == 2 &&
                    live.transferOrder.first() == phase)
                val lastRate = live.lastPhaseRate(phase, seconds.coerceAtLeast(1) * 1000L)
                SpeedGauge(
                    stringResource(if (upload) R.string.peer_speed_upload else R.string.peer_speed_download),
                    settledGaugeRate(finalRate, lastRate, !running &&
                        (failure == R.string.peer_speed_timeout || failure == R.string.peer_speed_upload_timeout)),
                    gaugeScale,
                    when {
                        done -> 1f
                        active -> (live.elapsedMs / (seconds.coerceAtLeast(1) * 1000f)).coerceIn(0f, 1f)
                        else -> 0f
                    },
                    if (upload) colors.onSurfaceVariant else colors.primary,
                    Modifier.weight(1f),
                    if (result != null) lastRate?.takeIf { it > 0 } else null, done && finalRate == null,
                    if (active && finalRate == null && lastRate != null) {
                        if (upload) R.string.peer_speed_local_sent else R.string.peer_speed_local_received
                    } else null,
                )
            }
        }
        Text(stringResource(label), Modifier.fillMaxWidth(), minLines = 2, maxLines = 2,
            textAlign = TextAlign.Center, overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.bodySmall, color = if (failure != null) colors.error else colors.onSurfaceVariant)
        SpeedHistory(live, seconds, gaugeScale)
    }
}

@Composable
private fun SpeedMetric(label: String, ms: Double?, modifier: Modifier) {
    val colors = MaterialTheme.colorScheme
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, style = MaterialTheme.typography.bodyLarge)
        val spoken = ms?.let { stringResource(R.string.peer_speed_ms_value, it) } ?: "—"
        // Keep the complete localized value available to TalkBack while styling the unit separately.
        Column(Modifier.clearAndSetSemantics { contentDescription = spoken },
            horizontalAlignment = Alignment.CenterHorizontally) {
            Text(if (ms == null) "—" else spoken.substringBeforeLast(' '),
                color = lerp(colors.error, colors.onSurface, 0.22f),
                fontSize = 32.sp, lineHeight = 40.sp, fontWeight = FontWeight.Normal,
                style = MaterialTheme.typography.bodyLarge.copy(fontFeatureSettings = "tnum"), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(spoken.substringAfterLast(' ', "ms"),
                style = MaterialTheme.typography.bodySmall,
                color = if (ms == null) colors.onSurface.copy(alpha = 0f) else colors.onSurface)
        }
    }
}

@Composable
private fun SpeedHistory(live: SpeedLive, seconds: Int, scaleMbps: Double) {
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(speedPanelDetailGap)) {
        Text(stringResource(R.string.peer_speed_live_history), style = MaterialTheme.typography.labelLarge)
        val graphDescription = stringResource(R.string.peer_speed_graph_description, live.samples.size)
        Canvas(Modifier.fillMaxWidth().height(speedChartHeight).semantics { contentDescription = graphDescription }) {
            val length = seconds * 1000L
            // Each transfer owns one chart half, including when a final sample exceeds its duration.
            val halfScale = maxOf(1L, length, live.samples.maxOfOrNull { it.elapsedMs } ?: 0L)
            val gap = speedPanelRowGap.toPx()
            val edge = speedGaugeEdgeInset.toPx()
            val columnWidth = (size.width - gap).coerceAtLeast(0f) / 2
            val plotWidth = (columnWidth - 2 * edge).coerceAtLeast(0f)
            val plotHeight = (size.height - 2 * edge).coerceAtLeast(0f)
            // Keep the legend and waveform in the same column as the gauge, including
            // when a legacy peer measures upload first.
            for ((index, phase) in speedDirections.withIndex()) {
                val left = index * (columnWidth + gap) + edge
                val color = if (phase == SpeedPhase.Upload) colors.onSurfaceVariant else colors.primary
                drawLine(colors.outlineVariant, Offset(left, edge + plotHeight),
                    Offset(left + plotWidth, edge + plotHeight), 1.dp.toPx())
                var last: Offset? = null
                for (sample in live.samples.filter { it.phase == phase }) {
                    val point = Offset(
                        left + (sample.elapsedMs.toFloat() / halfScale).coerceIn(0f, 1f) * plotWidth,
                        edge + (1 - sample.mbps / scaleMbps).toFloat().coerceIn(0f, 1f) * plotHeight,
                    )
                    last?.let { drawLine(color, it, point, 2.dp.toPx(), StrokeCap.Round) }
                        ?: drawCircle(color, radius = 2.dp.toPx(), center = point)
                    last = point
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(speedPanelRowGap)) {
            for (phase in speedDirections) {
                val upload = phase == SpeedPhase.Upload
                Text(stringResource(if (upload) R.string.peer_speed_upload else R.string.peer_speed_download),
                    Modifier.weight(1f), textAlign = TextAlign.Center,
                    color = if (upload) colors.onSurfaceVariant else colors.primary,
                    style = MaterialTheme.typography.labelSmall)
            }
        }
    }
}

internal fun speedGaugeScale(peakMbps: Double): Double {
    if (!peakMbps.isFinite() || peakMbps < 10.0) return 10.0
    val scale = Math.scalb(10.0, (kotlin.math.log2(peakMbps / 10.0).toInt() + 1))
    return if (scale.isFinite()) scale else Double.MAX_VALUE
}

@Composable
private fun SpeedGauge(
    label: String, mbps: Double?, scaleMbps: Double, progress: Float,
    tint: androidx.compose.ui.graphics.Color, modifier: Modifier, liveRate: Double?, finishedPhase: Boolean,
    localSampleLabel: Int?,
) {
    val colors = MaterialTheme.colorScheme
    val progressDescription = stringResource(R.string.peer_speed_phase_progress, label)
    val fill = ((mbps ?: 0.0) / scaleMbps).coerceIn(0.0, 1.0).toFloat()
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, style = MaterialTheme.typography.bodyLarge)
        BoxWithConstraints(Modifier.fillMaxWidth().padding(horizontal = speedGaugeEdgeInset),
            contentAlignment = Alignment.Center) {
            val diameter = maxWidth.coerceAtMost(112.dp)
            Box(Modifier.size(diameter, diameter * 0.78f), contentAlignment = Alignment.Center) {
                Canvas(Modifier.matchParentSize()) {
                    val stroke = Stroke(8.dp.toPx(), cap = StrokeCap.Butt)
                    val inset = stroke.width / 2
                    val area = Size(size.width - stroke.width, size.width - stroke.width)
                    drawArc(colors.outlineVariant, 162f, 216f, false,
                        Offset(inset, inset), area, style = stroke)
                    if (fill > 0f) drawArc(tint, 162f, 216f * fill, false,
                        Offset(inset, inset), area, style = stroke)
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(mbps?.let { speedRateText(it) } ?: "—",
                        maxLines = 1, overflow = TextOverflow.Ellipsis,
                        style = MaterialTheme.typography.headlineMedium.copy(
                            fontWeight = FontWeight.Normal, fontFeatureSettings = "tnum"))
                    Text(stringResource(R.string.peer_speed_unit_mbps), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        val detail = when {
            localSampleLabel != null -> stringResource(localSampleLabel)
            liveRate != null -> stringResource(R.string.peer_speed_recent_sample, speedRateText(liveRate))
            finishedPhase && mbps != null && mbps > 0 -> stringResource(R.string.peer_speed_finished_phase)
            else -> " "
        }
        Canvas(Modifier.size(width = 72.dp, height = 6.dp).semantics {
            contentDescription = progressDescription
            progressBarRangeInfo = ProgressBarRangeInfo(progress, 0f..1f)
        }) {
            val width = 2.dp.toPx()
            val start = Offset(0f, size.height / 2)
            drawLine(colors.outlineVariant, start, Offset(size.width, start.y), width)
            if (progress > 0f) {
                drawLine(colors.outline, start, Offset(size.width * progress, start.y), width)
            }
        }
        Text(detail,
            maxLines = 1, overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.labelSmall, color = colors.onSurfaceVariant)
    }
}
