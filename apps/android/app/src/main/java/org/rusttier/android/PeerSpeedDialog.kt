// Measure the authenticated current peer path through one of its shared networks.
package org.rusttier.android

import android.text.format.DateUtils
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject

internal fun speedNetworks(peer: Peer, connection: ConnectionState): List<ConnectionState> =
    peer.networkIps.map(PeerIp::networkId).distinct()
        .mapNotNull { connection.profiles[it] }
        .filter { it.status == "OK" }

internal data class SpeedMeasurement(
    val uploadMbps: Double, val downloadMbps: Double, val limitMbps: Double,
    val uploadDurationMs: Double, val downloadDurationMs: Double,
    val latencyMs: Double, val testedAt: Long, val address: String?,
)

internal data class MoonSpeedPath(val world: String, val endpoint: MoonEndpointRow, val observedAddress: String?)

internal data class PeerSpeedState(
    val target: String, val token: String, val running: Boolean = true,
    val measurement: SpeedMeasurement? = null, val error: String? = null,
)

internal object PeerSpeedTests {
    private val state = MutableStateFlow<PeerSpeedState?>(null)
    val view = state.asStateFlow()

    fun start(target: String, peer: String, network: String, seconds: Int, moon: MoonSpeedPath?) {
        if (state.value?.running == true) return
        if (!PeerSpeedCapabilities.supports(SpeedSupportTarget(peer, network), moon != null)) return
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
        val current = state.value?.takeIf { it.token == value.getString("token") } ?: return
        val error = value.optString("error").ifBlank { null }
        val measurement = if (error == null) SpeedMeasurement(
            uploadMbps = value.getDouble("uploadMbps"),
            downloadMbps = value.getDouble("downloadMbps"),
            limitMbps = value.getDouble("limitMbps"),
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
                    listOf(1, 2, 4).forEach { duration ->
                        FilterChip(selected = seconds == duration, onClick = { seconds = duration },
                            enabled = !running, label = { Text(stringResource(R.string.peer_speed_seconds, duration)) })
                    }
                }
                if (!running) SpeedSupportStatus(supportTarget, support, moon != null)
                if (running) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp)
                        Text(stringResource(R.string.peer_speed_running))
                    }
                }
                state?.error?.let { error ->
                    val message = when (error) {
                        "unavailable" -> R.string.peer_speed_unavailable
                        "unauthorized" -> R.string.peer_speed_no_authorization
                        "busy" -> R.string.peer_speed_busy
                        "timeout" -> R.string.peer_speed_timeout
                        "network-changed" -> R.string.moon_speed_network_changed
                        else -> R.string.peer_speed_failed
                    }
                    Text(stringResource(message), color = colors.error)
                }
                state?.measurement?.let { measurement ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                        SpeedGauge(stringResource(R.string.peer_speed_download), measurement.downloadMbps,
                            measurement.limitMbps, measurement.downloadDurationMs)
                        SpeedGauge(stringResource(R.string.peer_speed_upload), measurement.uploadMbps,
                            measurement.limitMbps, measurement.uploadDurationMs)
                    }
                    Text(stringResource(R.string.peer_speed_latency, measurement.latencyMs))
                    measurement.address?.let { Text(it, fontFamily = FontFamily.Monospace) }
                    val time = DateUtils.formatDateTime(LocalContext.current, measurement.testedAt,
                        DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR)
                    Text(stringResource(R.string.moon_tested_at, time), color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(onClick = { selected?.profileId?.let { PeerSpeedTests.start(target, peerId, it, seconds, moon) } },
                enabled = support?.supports(moon != null) == true && results?.running != true) {
                Text(stringResource(R.string.moon_speed_start))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}

@Composable
private fun SpeedGauge(label: String, mbps: Double, limitMbps: Double, durationMs: Double) {
    val colors = MaterialTheme.colorScheme
    val fill = (mbps / limitMbps).coerceIn(0.0, 1.0).toFloat()
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Box(Modifier.size(94.dp), contentAlignment = Alignment.Center) {
            Canvas(Modifier.size(92.dp).padding(6.dp)) {
                val stroke = Stroke(6.dp.toPx(), cap = StrokeCap.Round)
                val inset = stroke.width / 2
                val area = Size(size.width - stroke.width, size.height - stroke.width)
                drawArc(colors.surfaceVariant, 130f, 280f, false,
                    Offset(inset, inset), area, style = stroke)
                drawArc(colors.primary, 130f, 280f * fill, false,
                    Offset(inset, inset), area, style = stroke)
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(stringResource(R.string.peer_speed_mbps_value, mbps), style = MaterialTheme.typography.titleMedium)
                Text("Mbps", style = MaterialTheme.typography.labelSmall)
            }
        }
        Text(label, style = MaterialTheme.typography.labelMedium)
        Text(stringResource(R.string.peer_speed_measured_duration, durationMs / 1000.0),
            style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
    }
}
