// Measure the authenticated current peer path through one of its shared networks.
package org.rusttier.android

import android.text.format.DateUtils
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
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
    val latencyMs: Double, val testedAt: Long, val address: String?,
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

internal data class PeerSpeedState(
    val target: String, val token: String, val running: Boolean = true,
    val measurement: SpeedMeasurement? = null, val error: String? = null,
    val live: SpeedLive = SpeedLive(),
)

internal object PeerSpeedTests {
    private val state = MutableStateFlow<PeerSpeedState?>(null)
    val view = state.asStateFlow()

    fun start(target: String, peer: String, network: String, seconds: Int, moon: MoonSpeedPath?) {
        if (state.value?.running == true) return
        if (!PeerSpeedCapabilities.canAttempt(SpeedSupportTarget(peer, network), moon != null)) return
        val next = PeerSpeedState(target, UUID.randomUUID().toString())
        state.value = next
        val request = JSONObject().put("peer", peer).put("network", network)
            .put("token", next.token).put("seconds", seconds)
        moon?.let {
            request.put("moon", JSONObject().put("world", it.world).put("endpoint", it.endpoint.url)
                .put("observedAddress", it.observedAddress))
        }
        if (!RustTierVpnService.testPeerSpeed(request.toString())) {
            state.value = next.copy(running = false, error = "service")
        }
    }

    fun clear(target: String? = null) {
        val current = state.value ?: return
        if (target != null && current.target != target) return
        state.value = null
        if (current.running) RustTierVpnService.testPeerSpeed("")
    }

    fun receive(encoded: String) {
        val value = JSONObject(encoded)
        if (value.optString("kind") == "support") {
            PeerSpeedCapabilities.receive(value)
            return
        }
        val current = state.value?.takeIf { it.running && it.token == value.optString("token") } ?: return
        if (value.optString("kind") == "progress") {
            state.value = current.copy(live = current.live.update(value))
            return
        }
        val error = value.optString("error").ifBlank { null }
        val measurement = if (error == null) SpeedMeasurement(
            uploadMbps = value.getDouble("uploadMbps"),
            downloadMbps = value.getDouble("downloadMbps"),
            uploadDurationMs = value.getDouble("uploadDurationMs"),
            downloadDurationMs = value.getDouble("downloadDurationMs"),
            latencyMs = value.getDouble("latencyMs"),
            testedAt = System.currentTimeMillis(),
            address = value.optString("address").takeIf { !value.isNull("address") },
        ) else null
        state.value = current.copy(running = false, measurement = measurement, error = error)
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
    val running = state?.running == true
    val colors = MaterialTheme.colorScheme
    val defaultNetwork = networks.firstOrNull { entry ->
        entry.profileId?.let { PeerSpeedCapabilities.supports(SpeedSupportTarget(peerId, it), moon != null) } == true
    } ?: networks.firstOrNull()
    var network by rememberSaveable(target) { mutableStateOf(defaultNetwork?.profileId) }
    var seconds by rememberSaveable(target) { mutableStateOf(2) }
    val selected = networks.firstOrNull { it.profileId == network } ?: defaultNetwork
    val supportTarget = selected?.profileId?.let { SpeedSupportTarget(peerId, it) }
    val support = observeSpeedSupport(supportTarget.takeUnless { running })
    DisposableEffect(target) {
        onDispose { PeerSpeedTests.clear(target) }
    }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.peer_speed_test)) },
        text = {
            Column(Modifier.heightIn(max = 450.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(moon?.endpoint?.url ?: peerName ?: peerId, style = MaterialTheme.typography.titleSmall)
                if (peerName != null || moon != null) Text(peerId, fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelMedium)
                Text(stringResource(if (moon == null) R.string.peer_speed_current_path else R.string.moon_speed_exact_path),
                    color = colors.onSurfaceVariant)
                LiveSpeedPanel(state?.live ?: SpeedLive(), seconds, running, state?.measurement)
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
                state?.error?.let { error ->
                    val message = when (error) {
                        "unavailable" -> R.string.peer_speed_unavailable
                        "unauthorized" -> R.string.peer_speed_no_authorization
                        "busy" -> R.string.peer_speed_busy
                        "timeout" -> R.string.peer_speed_timeout
                        "network-changed" -> R.string.moon_speed_network_changed
                        "measurement-unconfirmed" -> R.string.peer_speed_measurement_unconfirmed
                        else -> R.string.peer_speed_failed
                    }
                    Text(stringResource(message), color = colors.error)
                }
                state?.measurement?.let { measurement ->
                    measurement.address?.let { Text(it, fontFamily = FontFamily.Monospace) }
                    val time = DateUtils.formatDateTime(LocalContext.current, measurement.testedAt,
                        DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR)
                    Text(stringResource(R.string.moon_tested_at, time), color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall)
                    TextButton(onClick = { PeerSpeedTests.clear(target) }) {
                        Text(stringResource(R.string.peer_speed_edit_options))
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = { selected?.profileId?.let { PeerSpeedTests.start(target, peerId, it, seconds, moon) } },
                enabled = support?.canAttempt(moon != null) == true && results?.running != true) {
                Text(stringResource(R.string.moon_speed_start))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}

@Composable
internal fun LiveSpeedPanel(
    live: SpeedLive,
    seconds: Int,
    running: Boolean = true,
    result: SpeedMeasurement? = null,
) {
    val colors = MaterialTheme.colorScheme
    val label = when {
        result != null -> R.string.peer_speed_complete
        !running -> R.string.peer_speed_ready
        live.phase == SpeedPhase.Upload -> R.string.peer_speed_upload
        live.phase == SpeedPhase.Download -> R.string.peer_speed_download
        else -> R.string.peer_speed_phase_latency
    }
    val peak = maxOf(live.peakMbps, result?.uploadMbps ?: 0.0, result?.downloadMbps ?: 0.0)
    // Scale the drawings, not the traffic. Shared bands keep the two gauges comparable.
    val gaugeScale = speedGaugeScale(peak)
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
            SpeedMetric(stringResource(R.string.peer_speed_metric_latency), result?.latencyMs ?: live.latencyMs,
                Modifier.weight(1f))
            SpeedMetric(stringResource(R.string.peer_speed_metric_jitter), live.jitterMs, Modifier.weight(1f))
        }
        Spacer(Modifier.height(6.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
            for (phase in listOf(SpeedPhase.Download, SpeedPhase.Upload)) {
                val upload = phase == SpeedPhase.Upload
                val finalRate = if (upload) result?.uploadMbps else result?.downloadMbps
                val active = running && live.phase == phase
                val done = result != null || (running && live.transferOrder.size == 2 &&
                    live.transferOrder.first() == phase)
                val lastRate = live.samples.lastOrNull { it.phase == phase }?.mbps
                SpeedGauge(
                    stringResource(if (upload) R.string.peer_speed_upload else R.string.peer_speed_download),
                    finalRate ?: (if (active) live.mbps else lastRate),
                    gaugeScale,
                    when {
                        done -> 1f
                        active -> (live.elapsedMs / (seconds.coerceAtLeast(1) * 1000f)).coerceIn(0f, 1f)
                        else -> 0f
                    },
                    if (upload) colors.onSurfaceVariant else colors.primary,
                    Modifier.weight(1f),
                )
            }
        }
        Text(stringResource(label), maxLines = 1, overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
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
        Row(Modifier.clearAndSetSemantics { contentDescription = spoken },
            verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(if (ms == null) "—" else spoken.substringBeforeLast(' '),
                Modifier.alignByBaseline(), color = lerp(colors.error, colors.onSurface, 0.22f),
                fontSize = 32.sp, lineHeight = 40.sp, fontWeight = FontWeight.Normal,
                style = MaterialTheme.typography.bodyLarge.copy(fontFeatureSettings = "tnum"), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(spoken.substringAfterLast(' ', "ms"), Modifier.alignByBaseline(),
                style = MaterialTheme.typography.bodySmall,
                color = if (ms == null) colors.onSurface.copy(alpha = 0f) else colors.onSurface)
        }
    }
}

@Composable
private fun SpeedHistory(live: SpeedLive, seconds: Int, scaleMbps: Double) {
    val colors = MaterialTheme.colorScheme
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(stringResource(R.string.peer_speed_live_history), style = MaterialTheme.typography.labelLarge)
        val graphDescription = stringResource(R.string.peer_speed_graph_description, live.samples.size)
        Canvas(Modifier.fillMaxWidth().height(64.dp).semantics { contentDescription = graphDescription }) {
            val length = seconds * 1000L
            val scaleMs = maxOf(length * 2, live.samples.maxOfOrNull {
                it.elapsedMs + if (it.phase == live.transferOrder.getOrNull(1)) length else 0L
            } ?: 0L)
            for (phase in listOf(SpeedPhase.Upload, SpeedPhase.Download)) {
                val color = if (phase == SpeedPhase.Upload) colors.onSurfaceVariant else colors.primary
                val start = if (phase == live.transferOrder.getOrNull(1)) length else 0L
                var last: Offset? = null
                for (sample in live.samples.filter { it.phase == phase }) {
                    val point = Offset(
                        ((start + sample.elapsedMs).toDouble() / scaleMs).toFloat() * size.width,
                        (1 - sample.mbps / scaleMbps).toFloat() * (size.height - 4.dp.toPx()) + 2.dp.toPx(),
                    )
                    last?.let { drawLine(color, it, point, 2.dp.toPx(), StrokeCap.Round) }
                        ?: drawCircle(color, radius = 2.dp.toPx(), center = point)
                    last = point
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(stringResource(R.string.peer_speed_download), color = colors.primary,
                style = MaterialTheme.typography.labelSmall)
            Text(stringResource(R.string.peer_speed_upload), color = colors.onSurfaceVariant,
                style = MaterialTheme.typography.labelSmall)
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
    tint: androidx.compose.ui.graphics.Color, modifier: Modifier,
) {
    val colors = MaterialTheme.colorScheme
    val progressDescription = stringResource(R.string.peer_speed_phase_progress, label)
    val fill = ((mbps ?: 0.0) / scaleMbps).coerceIn(0.0, 1.0).toFloat()
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, style = MaterialTheme.typography.bodyLarge)
        BoxWithConstraints(Modifier.fillMaxWidth().padding(horizontal = 3.dp),
            contentAlignment = Alignment.Center) {
            val diameter = maxWidth.coerceAtMost(176.dp)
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
                    Text(mbps?.let { stringResource(R.string.peer_speed_mbps_value, it) } ?: "—",
                        maxLines = 1, overflow = TextOverflow.Ellipsis,
                        style = MaterialTheme.typography.headlineMedium.copy(
                            fontWeight = FontWeight.Normal, fontFeatureSettings = "tnum"))
                    Text(stringResource(R.string.peer_speed_unit_mbps), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        Canvas(Modifier.size(width = 72.dp, height = 6.dp).semantics {
            contentDescription = progressDescription
            progressBarRangeInfo = ProgressBarRangeInfo(progress, 0f..1f)
        }) {
            if (progress > 0f) {
                val width = 2.dp.toPx()
                val start = Offset(0f, size.height / 2)
                drawLine(colors.outline, start, Offset(size.width * progress, start.y), width)
            }
        }
    }
}
