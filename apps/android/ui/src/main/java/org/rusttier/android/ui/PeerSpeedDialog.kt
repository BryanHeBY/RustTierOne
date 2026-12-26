// Measure the authenticated current peer path through one of its shared networks.
package org.rusttier.android.ui

import android.content.ActivityNotFoundException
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun observeSpeedSupport(
    target: SpeedSupportTarget?,
    supportMap: Map<SpeedSupportTarget, SpeedSupport>,
    onCheck: (SpeedSupportTarget, Boolean) -> Unit,
    onCancel: (SpeedSupportTarget) -> Unit,
): SpeedSupport? {
    DisposableEffect(target) {
        target?.let { onCheck(it, false) }
        onDispose { target?.let(onCancel) }
    }
    return target?.let(supportMap::get)
}

@Composable
internal fun SpeedSupportStatus(
    target: SpeedSupportTarget?,
    support: SpeedSupport?,
    moon: Boolean,
    onRetry: (SpeedSupportTarget, Boolean) -> Unit,
    missingNetwork: Int = R.string.rusttier_peer_speed_no_authorization,
) {
    val resource = when {
        target == null -> missingNetwork
        support == SpeedSupport.Busy -> R.string.rusttier_peer_speed_busy
        support == SpeedSupport.Failed -> R.string.rusttier_peer_speed_check_failed
        support == SpeedSupport.Unsupported -> if (moon) R.string.rusttier_moon_speed_unsupported else R.string.rusttier_peer_speed_unsupported
        support == SpeedSupport.Unauthorized -> R.string.rusttier_peer_speed_no_authorization
        support == SpeedSupport.Checking -> R.string.rusttier_peer_speed_support_checking
        support?.supports(moon) == true -> R.string.rusttier_peer_speed_support_confirmed
        support == SpeedSupport.Peer -> R.string.rusttier_moon_speed_support_missing
        moon && support == SpeedSupport.Unconfirmed -> R.string.rusttier_moon_speed_check_exact
        support == SpeedSupport.Unconfirmed -> R.string.rusttier_peer_speed_support_unconfirmed
        else -> R.string.rusttier_peer_speed_support_unknown
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(
            stringResource(resource),
            Modifier.weight(1f),
            style = MaterialTheme.typography.bodySmall,
            color = RustTierTheme.colorScheme.onSurfaceVariant,
        )
        if (target != null && support != SpeedSupport.Checking) {
            TextButton(onClick = { onRetry(target, true) }) {
                Text(stringResource(R.string.rusttier_peer_speed_support_retry))
            }
        }
    }
}

@Composable
fun SpeedTestDialog(
    peerId: String,
    peerName: String?,
    networks: List<ConnectionState>,
    moon: MoonSpeedPath? = null,
    activeState: PeerSpeedState?,
    supportMap: Map<SpeedSupportTarget, SpeedSupport>,
    onCheckSupport: (SpeedSupportTarget, Boolean) -> Unit,
    onCancelSupport: (SpeedSupportTarget) -> Unit,
    onStartTest: (target: String, peer: String, network: String, seconds: Int, moon: MoonSpeedPath?) -> Unit,
    onCancelTest: (String) -> Unit,
    onClearTest: (String?) -> Unit,
    captureSpeedSequence: Boolean = false,
    sequenceFile: (String) -> File? = { null },
    dismiss: () -> Unit,
) {
    val target = moon?.let { "${it.world}/${it.revision}/$peerId/${it.endpoint.url}" } ?: peerId
    val state = activeState?.takeIf { it.target == target }
    SpeedTestDialogContent(
        peerId = peerId,
        peerName = peerName,
        networks = networks,
        moon = moon,
        target = target,
        anyRunning = activeState?.running == true,
        state = state,
        supportMap = supportMap,
        onCheckSupport = onCheckSupport,
        onCancelSupport = onCancelSupport,
        onStartTest = onStartTest,
        onCancelTest = onCancelTest,
        onClearTest = onClearTest,
        captureSpeedSequence = captureSpeedSequence,
        sequenceFile = sequenceFile,
        dismiss = dismiss,
    )
}

@Composable
fun SpeedTestDialogContent(
    peerId: String,
    peerName: String?,
    networks: List<ConnectionState>,
    moon: MoonSpeedPath?,
    target: String,
    anyRunning: Boolean,
    state: PeerSpeedState?,
    dismiss: () -> Unit,
    supportMap: Map<SpeedSupportTarget, SpeedSupport> = emptyMap(),
    onCheckSupport: (SpeedSupportTarget, Boolean) -> Unit = { _, _ -> },
    onCancelSupport: (SpeedSupportTarget) -> Unit = {},
    onStartTest: (target: String, peer: String, network: String, seconds: Int, moon: MoonSpeedPath?) -> Unit = { _, _, _, _, _ -> },
    onCancelTest: (String) -> Unit = {},
    onClearTest: (String?) -> Unit = {},
    captureSpeedSequence: Boolean = false,
    sequenceFile: (String) -> File? = { null },
) {
    val running = state?.running == true
    val context = LocalContext.current
    val diagnosticsLabel = stringResource(R.string.rusttier_peer_speed_export_diagnostics)
    val scope = rememberCoroutineScope()
    var pendingReport by rememberSaveable(target) { mutableStateOf<String?>(null) }
    var pendingSequence by rememberSaveable(target) { mutableStateOf<String?>(null) }
    val exportSequence = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/tab-separated-values")) { uri ->
        val token = pendingSequence
        pendingSequence = null
        if (uri != null && token != null) scope.launch {
            val saved = withContext(Dispatchers.IO) {
                runCatching {
                    val source = checkNotNull(sequenceFile(token))
                    source.inputStream().use { input ->
                        checkNotNull(context.contentResolver.openOutputStream(uri, "wt"))
                            .use { output -> input.copyTo(output) }
                    }
                }.isSuccess
            }
            if (!saved) Toast.makeText(context, R.string.rusttier_peer_speed_export_failed, Toast.LENGTH_SHORT).show()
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
            if (!saved) Toast.makeText(context, R.string.rusttier_peer_speed_export_failed, Toast.LENGTH_SHORT).show()
        }
    }
    val colors = RustTierTheme.colorScheme
    val defaultNetwork = networks.firstOrNull { entry ->
        entry.profileId?.let { supportMap[SpeedSupportTarget(peerId, it)]?.supports(moon != null) } == true
    } ?: networks.firstOrNull()
    var network by rememberSaveable(target) { mutableStateOf(defaultNetwork?.profileId) }
    var seconds by rememberSaveable(target) { mutableStateOf(2) }
    val selected = networks.firstOrNull { it.profileId == network } ?: defaultNetwork
    val supportTarget = selected?.profileId?.let { SpeedSupportTarget(peerId, it) }
    val support = observeSpeedSupport(
        target = supportTarget.takeUnless { running },
        supportMap = supportMap,
        onCheck = onCheckSupport,
        onCancel = onCancelSupport,
    )
    AlertDialog(
        onDismissRequest = dismiss,
        title = {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.rusttier_peer_speed_test), Modifier.weight(1f))
                val exportableDiagnostics = state?.diagnosticsJson()
                TextButton(
                    enabled = exportableDiagnostics != null && pendingReport == null,
                    onClick = {
                        exportableDiagnostics?.let { report ->
                            pendingReport = report
                            try {
                                export.launch("rusttier-speed-diagnostics.json")
                            } catch (_: ActivityNotFoundException) {
                                pendingReport = null
                                Toast.makeText(context, R.string.rusttier_peer_speed_export_failed, Toast.LENGTH_SHORT).show()
                            }
                        }
                    },
                ) { Text(diagnosticsLabel) }
            }
        },
        text = {
            Column(Modifier.fillMaxWidth().height(496.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Column(
                    Modifier.fillMaxWidth().weight(1f).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(moon?.endpoint?.url ?: peerName ?: peerId, style = MaterialTheme.typography.titleSmall)
                    if (captureSpeedSequence && state?.sequenceReady == true) {
                        TextButton(
                            enabled = pendingSequence == null,
                            onClick = {
                                pendingSequence = state.token
                                try {
                                    exportSequence.launch("rusttier-speed-sequence-${state.token.take(8)}.tsv")
                                } catch (_: ActivityNotFoundException) {
                                    pendingSequence = null
                                    Toast.makeText(context, R.string.rusttier_peer_speed_export_failed, Toast.LENGTH_SHORT).show()
                                }
                            },
                        ) { Text(stringResource(R.string.rusttier_peer_speed_export_sequence)) }
                    }
                    if (peerName != null || moon != null) {
                        Text(peerId, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelMedium)
                    }
                    Text(
                        stringResource(
                            if (moon == null) R.string.rusttier_peer_speed_current_path
                            else R.string.rusttier_moon_speed_exact_path,
                        ),
                        color = colors.onSurfaceVariant,
                    )
                    val failure = if (anyRunning && !running) R.string.rusttier_peer_speed_busy else state?.error?.let { error ->
                        when (error) {
                            "unavailable" -> R.string.rusttier_peer_speed_unavailable
                            "unauthorized" -> R.string.rusttier_peer_speed_no_authorization
                            "busy" -> R.string.rusttier_peer_speed_busy
                            "timeout" -> R.string.rusttier_peer_speed_timeout
                            "cancelled" -> R.string.rusttier_peer_speed_cancelled
                            "network-changed" -> R.string.rusttier_moon_speed_network_changed
                            "measurement-unconfirmed" -> R.string.rusttier_peer_speed_measurement_unconfirmed
                            else -> R.string.rusttier_peer_speed_failed
                        }
                    }
                    LiveSpeedPanel(state?.live ?: SpeedLive(), seconds, running, state?.measurement, failure, state?.confirmedPartial)
                    if (state?.measurement != null) {
                        TextButton(onClick = { onClearTest(target) }) {
                            Text(stringResource(R.string.rusttier_peer_speed_edit_options))
                        }
                    }
                    if (!running && state?.measurement == null) {
                        Text(stringResource(R.string.rusttier_peer_speed_network), style = MaterialTheme.typography.labelLarge)
                        networks.forEach { entry ->
                            Row(
                                Modifier.fillMaxWidth().clickable(enabled = !running) { network = entry.profileId },
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                RadioButton(selected = entry.profileId == selected?.profileId, onClick = null, enabled = !running)
                                Column(Modifier.weight(1f)) {
                                    entry.networkName?.takeIf(String::isNotBlank)?.let { Text(it) }
                                    Text(
                                        entry.profileId.orEmpty(),
                                        fontFamily = FontFamily.Monospace,
                                        color = colors.onSurfaceVariant,
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                }
                            }
                        }
                        Text(stringResource(R.string.rusttier_peer_speed_duration), style = MaterialTheme.typography.labelLarge)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf(2, 5, 10).forEach { duration ->
                                FilterChip(
                                    selected = seconds == duration,
                                    onClick = { seconds = duration },
                                    enabled = !running,
                                    label = { Text(stringResource(R.string.rusttier_peer_speed_seconds, duration)) },
                                )
                            }
                        }
                        if (moon == null || support?.canAttempt(true) != true) {
                            SpeedSupportStatus(supportTarget, support, moon != null, onRetry = onCheckSupport)
                        }
                    }
                }
                val measurement = state?.measurement
                val testedAt = measurement?.let {
                    DateUtils.formatDateTime(
                        LocalContext.current,
                        it.testedAt,
                        DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR,
                    )
                }
                Column(Modifier.fillMaxWidth()) {
                    Text(
                        measurement?.address ?: " ",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        testedAt?.let { stringResource(R.string.rusttier_moon_tested_at, it) } ?: " ",
                        color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { selected?.profileId?.let { onStartTest(target, peerId, it, seconds, moon) } },
                enabled = support?.canAttempt(moon != null) == true && !anyRunning,
            ) {
                Text(stringResource(R.string.rusttier_moon_speed_start))
            }
        },
        dismissButton = {
            TextButton(onClick = { if (running) onCancelTest(target) else dismiss() }) {
                Text(stringResource(if (running) R.string.rusttier_peer_speed_stop else android.R.string.cancel))
            }
        },
    )
}

@Composable
private fun speedRateText(mbps: Double): String =
    if (mbps > 0.0 && mbps < 0.01) "<" + stringResource(R.string.rusttier_peer_speed_mbps_value, 0.01)
    else stringResource(R.string.rusttier_peer_speed_mbps_value, mbps)

private val speedPanelRowGap = 8.dp
private val speedPanelDetailGap = 4.dp
private val speedGaugeEdgeInset = 4.dp
private val speedChartHeight = 48.dp
private val speedDirections = listOf(SpeedPhase.Download, SpeedPhase.Upload)

@Composable
fun LiveSpeedPanel(
    live: SpeedLive,
    seconds: Int,
    running: Boolean = true,
    result: SpeedMeasurement? = null,
    failure: Int? = null,
    confirmedPartial: ConfirmedSpeedDirections? = null,
) {
    val colors = RustTierTheme.colorScheme
    val label = when {
        failure != null -> failure
        result != null -> R.string.rusttier_peer_speed_complete_confirmed
        !running -> R.string.rusttier_peer_speed_ready
        live.phase == SpeedPhase.Upload -> R.string.rusttier_peer_speed_upload
        live.phase == SpeedPhase.Download -> R.string.rusttier_peer_speed_download
        else -> R.string.rusttier_peer_speed_phase_latency
    }
    val peak = maxOf(
        live.peakMbps,
        result?.uploadMbps ?: confirmedPartial?.uploadMbps ?: 0.0,
        result?.downloadMbps ?: confirmedPartial?.downloadMbps ?: 0.0,
    )
    val gaugeScale = speedGaugeScale(peak)
    Column(
        Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(speedPanelRowGap),
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(speedPanelRowGap)) {
            val latencyMs = speedMetricValue(
                result?.latencyMs ?: confirmedPartial?.latencyMs,
                live.latencyMs,
                terminalUnconfirmed = !running,
            )
            SpeedMetric(
                stringResource(R.string.rusttier_peer_speed_metric_latency),
                latencyMs,
                Modifier.weight(1f),
            )
            val jitterMs = speedMetricValue(
                result?.jitterMs ?: confirmedPartial?.jitterMs,
                live.jitterMs,
                terminalUnconfirmed = !running,
            )
            SpeedMetric(
                stringResource(R.string.rusttier_peer_speed_metric_jitter),
                jitterMs,
                Modifier.weight(1f),
            )
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(speedPanelRowGap)) {
            for (phase in speedDirections) {
                val upload = phase == SpeedPhase.Upload
                val confirmedRate = if (upload) confirmedPartial?.uploadMbps else confirmedPartial?.downloadMbps
                val finalRate = (if (upload) result?.uploadMbps else result?.downloadMbps) ?: confirmedRate
                val active = running && live.phase == phase
                val done = finalRate != null || (running && live.transferOrder.size == 2 && live.transferOrder.first() == phase)
                val lastRate = live.lastPhaseRate(phase, seconds.coerceAtLeast(1) * 1000L)
                SpeedGauge(
                    label = stringResource(if (upload) R.string.rusttier_peer_speed_upload else R.string.rusttier_peer_speed_download),
                    mbps = speedGaugeValue(finalRate, lastRate, terminalUnconfirmed = !running),
                    scaleMbps = gaugeScale,
                    progress = when {
                        done -> 1f
                        active -> (live.elapsedMs / (seconds.coerceAtLeast(1) * 1000f)).coerceIn(0f, 1f)
                        else -> 0f
                    },
                    tint = if (upload) colors.onSurfaceVariant else colors.primary,
                    modifier = Modifier.weight(1f),
                    liveRate = if (finalRate != null) live.lastPhaseRate(phase, seconds.coerceAtLeast(1) * 1000L, nonzeroOnly = true) else null,
                    finishedPhase = done && finalRate == null,
                    localSampleLabel = if (active && lastRate != null) {
                        if (upload) R.string.rusttier_peer_speed_local_sent else R.string.rusttier_peer_speed_local_received
                    } else null,
                )
            }
        }
        Text(
            stringResource(label),
            Modifier.fillMaxWidth(),
            minLines = 2,
            maxLines = 2,
            textAlign = TextAlign.Center,
            overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.bodySmall,
            color = if (failure != null) colors.error else colors.onSurfaceVariant,
        )
        SpeedHistory(live, seconds, gaugeScale)
    }
}

@Composable
private fun SpeedMetric(label: String, ms: Double?, modifier: Modifier) {
    val colors = RustTierTheme.colorScheme
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, style = MaterialTheme.typography.bodyLarge)
        val spoken = ms?.let { stringResource(R.string.rusttier_peer_speed_ms_value, it) } ?: "—"
        Column(
            Modifier.clearAndSetSemantics { contentDescription = spoken },
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                if (ms == null) "—" else spoken.substringBeforeLast(' '),
                color = lerp(colors.error, colors.onSurface, 0.22f),
                fontSize = 32.sp,
                lineHeight = 40.sp,
                fontWeight = FontWeight.Normal,
                style = MaterialTheme.typography.bodyLarge.copy(fontFeatureSettings = "tnum"),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                spoken.substringAfterLast(' ', "ms"),
                style = MaterialTheme.typography.bodySmall,
                color = if (ms == null) colors.onSurface.copy(alpha = 0f) else colors.onSurface,
            )
        }
    }
}

@Composable
private fun SpeedHistory(live: SpeedLive, seconds: Int, scaleMbps: Double) {
    val colors = RustTierTheme.colorScheme
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(speedPanelDetailGap)) {
        Text(stringResource(R.string.rusttier_peer_speed_live_history), style = MaterialTheme.typography.labelLarge)
        val graphDescription = stringResource(R.string.rusttier_peer_speed_graph_description, live.samples.size)
        Canvas(Modifier.fillMaxWidth().height(speedChartHeight).semantics { contentDescription = graphDescription }) {
            val length = seconds * 1000L
            val halfScale = maxOf(1L, length, live.samples.maxOfOrNull { it.elapsedMs } ?: 0L)
            val gap = speedPanelRowGap.toPx()
            val edge = speedGaugeEdgeInset.toPx()
            val columnWidth = (size.width - gap).coerceAtLeast(0f) / 2
            val plotWidth = (columnWidth - 2 * edge).coerceAtLeast(0f)
            val plotHeight = (size.height - 2 * edge).coerceAtLeast(0f)
            for ((index, phase) in speedDirections.withIndex()) {
                val left = index * (columnWidth + gap) + edge
                val color = if (phase == SpeedPhase.Upload) colors.onSurfaceVariant else colors.primary
                drawLine(
                    colors.outlineVariant,
                    Offset(left, edge + plotHeight),
                    Offset(left + plotWidth, edge + plotHeight),
                    1.dp.toPx(),
                )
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
                Text(
                    stringResource(if (upload) R.string.rusttier_peer_speed_upload else R.string.rusttier_peer_speed_download),
                    Modifier.weight(1f),
                    textAlign = TextAlign.Center,
                    color = if (upload) colors.onSurfaceVariant else colors.primary,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
        }
    }
}

@Composable
private fun SpeedGauge(
    label: String,
    mbps: Double?,
    scaleMbps: Double,
    progress: Float,
    tint: Color,
    modifier: Modifier,
    liveRate: Double?,
    finishedPhase: Boolean,
    localSampleLabel: Int?,
) {
    val colors = RustTierTheme.colorScheme
    val progressDescription = stringResource(R.string.rusttier_peer_speed_phase_progress, label)
    val fill = ((mbps ?: 0.0) / scaleMbps).coerceIn(0.0, 1.0).toFloat()
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(label, style = MaterialTheme.typography.bodyLarge)
        BoxWithConstraints(
            Modifier.fillMaxWidth().padding(horizontal = speedGaugeEdgeInset),
            contentAlignment = Alignment.Center,
        ) {
            val diameter = maxWidth.coerceAtMost(112.dp)
            Box(Modifier.size(diameter, diameter * 0.78f), contentAlignment = Alignment.Center) {
                Canvas(Modifier.matchParentSize()) {
                    val stroke = Stroke(8.dp.toPx(), cap = StrokeCap.Butt)
                    val inset = stroke.width / 2
                    val area = Size(size.width - stroke.width, size.width - stroke.width)
                    drawArc(colors.outlineVariant, 162f, 216f, false, Offset(inset, inset), area, style = stroke)
                    if (fill > 0f) drawArc(tint, 162f, 216f * fill, false, Offset(inset, inset), area, style = stroke)
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        mbps?.let { speedRateText(it) } ?: "—",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = MaterialTheme.typography.headlineMedium.copy(
                            fontWeight = FontWeight.Normal,
                            fontFeatureSettings = "tnum",
                        ),
                    )
                    Text(stringResource(R.string.rusttier_peer_speed_unit_mbps), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        val detail = when {
            localSampleLabel != null -> stringResource(localSampleLabel)
            liveRate != null -> stringResource(R.string.rusttier_peer_speed_recent_sample, speedRateText(liveRate))
            finishedPhase && mbps != null && mbps > 0 -> stringResource(R.string.rusttier_peer_speed_finished_phase)
            else -> " "
        }
        Canvas(
            Modifier.size(width = 72.dp, height = 6.dp).semantics {
                contentDescription = progressDescription
                progressBarRangeInfo = ProgressBarRangeInfo(progress, 0f..1f)
            },
        ) {
            val width = 2.dp.toPx()
            val start = Offset(0f, size.height / 2)
            drawLine(colors.outlineVariant, start, Offset(size.width, start.y), width)
            if (progress > 0f) {
                drawLine(colors.outline, start, Offset(size.width * progress, start.y), width)
            }
        }
        Text(
            detail,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = MaterialTheme.typography.labelSmall,
            color = colors.onSurfaceVariant,
        )
    }
}
