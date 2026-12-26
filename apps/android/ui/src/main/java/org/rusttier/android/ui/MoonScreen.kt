// Show Moon orbits and their signed endpoints in the Peers navigation stack.
package org.rusttier.android.ui

import android.text.format.DateUtils
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import java.io.File
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun MoonPeerList(
    host: RustTierHost,
    connection: ConnectionState,
    modifier: Modifier,
    navigation: MoonNavigation,
    navigate: (MoonNavigation) -> Unit,
    peers: LazyListScope.() -> Unit,
) {
    val sessionActive = connection.selectedProfiles.isNotEmpty()
    val entries by host.moons.collectAsState()
    val probes by host.moonProbes.collectAsState()
    val refreshing by host.moonsRefreshing.collectAsState()
    val speedSupport by host.speedSupport.collectAsState()
    val speedTestState by host.speedTestState.collectAsState()
    val busy = refreshing || probes.values.any(MoonProbeState::running)
    var rejected by remember(navigation, connection.selectionGeneration) { mutableStateOf(false) }
    var showAdd by rememberSaveable { mutableStateOf(false) }
    var removing by rememberSaveable { mutableStateOf<String?>(null) }
    val scrollState = rememberLazyListState()
    val viewedMoon = entries.find { it.id == navigation.world }
    val endpoint = viewedMoon?.endpoints()?.find { it.root == navigation.root && it.url == navigation.url }
    val scheme = RustTierTheme.colorScheme
    val copyStyle = host.capabilities.copyStyle

    LaunchedEffect(navigation, viewedMoon, endpoint) {
        if (navigation.world != null && viewedMoon == null) navigate(MoonNavigation())
        else if (navigation.url != null && endpoint == null) navigate(navigation.parent())
    }
    if (viewedMoon != null) {
        val probe = probes[viewedMoon.id].takeIf { sessionActive }
        MoonDetail(
            moon = viewedMoon,
            endpoint = endpoint,
            probe = probe,
            connection = connection,
            busy = busy,
            modifier = modifier,
            openEndpoint = { navigate(MoonNavigation(viewedMoon.id, it.root, it.url)) },
            test = { rejected = !host.probeMoon(viewedMoon.id, endpoint) },
            rejected = rejected,
            retry = {
                val latest = host.moons.value.find { it.id == viewedMoon.id }
                rejected = latest?.editToken != viewedMoon.editToken || latest?.editFailure == null ||
                    !host.retryMoonEdit(viewedMoon.id)
            },
            supportsProbe = host.capabilities.supportsMoonProbe,
            supportsManagement = host.capabilities.supportsMoonManagement,
            remove = { removing = viewedMoon.id },
            prefer = { host.preferMoonEndpoint(viewedMoon.id, it) },
            speedSupport = speedSupport,
            onCheckSpeedSupport = host::checkPeerSpeedSupport,
            onCancelSpeedSupport = host::cancelPeerSpeedSupport,
            speedTestState = speedTestState,
            onStartSpeedTest = host::startPeerSpeedTest,
            onCancelSpeedTest = host::cancelPeerSpeedTest,
            onClearSpeedTest = host::clearPeerSpeedTest,
            supportsPeerSpeedTest = host.capabilities.supportsMoonSpeedTest && !viewedMoon.removing,
            captureSpeedSequence = host.capabilities.captureSpeedSequence,
            sequenceFile = host::speedSequenceFile,
            copyStyle = copyStyle,
        )
    } else {
        LazyColumn(
            modifier.fillMaxSize().padding(horizontal = 16.dp),
            state = scrollState,
            verticalArrangement = Arrangement.spacedBy(8.dp),
            contentPadding = PaddingValues(vertical = 12.dp),
        ) {
            item {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(stringResource(R.string.rusttier_moon_orbits), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                    val accent = RustTierTheme.colors.moonAccent
                    val refreshEnabled = sessionActive && !busy
                    OutlinedButton(
                        onClick = { rejected = !host.refreshPeers() },
                        enabled = refreshEnabled,
                        border = BorderStroke(1.dp, if (refreshEnabled) accent else scheme.outlineVariant),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = accent),
                    ) {
                        Text(stringResource(if (busy && sessionActive) R.string.rusttier_peers_refreshing else R.string.rusttier_peers_refresh))
                    }
                    if (host.capabilities.supportsMoonManagement) {
                        Button(onClick = { showAdd = true }) { Text(stringResource(R.string.rusttier_moon_add)) }
                    }
                }
                if (rejected) Text(stringResource(R.string.rusttier_moon_submission_failed), color = scheme.error)
                Text(
                    stringResource(
                        if (copyStyle == RustTierCopyStyle.Daemon) R.string.rusttier_moon_shared_daemon
                        else R.string.rusttier_moon_shared_vpn,
                    ),
                    color = scheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (entries.isEmpty()) item { Text(stringResource(R.string.rusttier_moon_empty)) }
            items(entries, key = MoonEntry::id) { moon ->
                Card(
                    onClick = { navigate(MoonNavigation(moon.id)) },
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = RustTierTheme.colors.moonDetailContainer),
                ) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                if (moon.name.isNotEmpty()) Text(moon.name, style = MaterialTheme.typography.titleSmall)
                                Text(moon.id, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                MoonStatus(moon, sessionActive, copyStyle)
                            }
                            val endpoints = moon.endpoints()
                            val probe = probes[moon.id].takeIf { sessionActive }
                            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                endpoints.take(2).forEach { ep ->
                                    val results = probe.rowsFor(ep)
                                    val label = ep.protocol.uppercase() + " " + ep.port
                                    Box(
                                        Modifier.clickable {
                                            navigate(MoonNavigation(moon.id, ep.root, ep.url))
                                        },
                                    ) { StatusBadge(label, probeTone(results, probe)) }
                                }
                                if (endpoints.size > 2) Text("+${endpoints.size - 2}", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
            }
            item {
                HorizontalDivider(Modifier.padding(vertical = 6.dp))
                Text(stringResource(R.string.rusttier_discovered_peers), style = MaterialTheme.typography.titleMedium)
            }
            peers()
        }
    }
    if (showAdd && host.capabilities.supportsMoonManagement) {
        AddMoon(
            existing = entries.mapTo(HashSet(), MoonEntry::id),
            inspectMoon = if (host.capabilities.supportsMoonFileImport) host::inspectMoon else null,
            dismiss = { showAdd = false },
        ) { id, seed, name, file ->
            if (!host.capabilities.supportsMoonManagement ||
                (file != null && !host.capabilities.supportsMoonFileImport)
            ) return@AddMoon
            host.addMoon(id, seed, name, file)
            navigate(MoonNavigation(id))
            showAdd = false
        }
    }
    removing?.let { id ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.rusttier_moon_remove)) },
            text = { Text(stringResource(R.string.rusttier_moon_remove_confirm, id)) },
            confirmButton = {
                TextButton(onClick = {
                    host.removeMoon(id)
                    removing = null
                    navigate(MoonNavigation())
                }) { Text(stringResource(R.string.rusttier_moon_remove)) }
            },
            dismissButton = { TextButton(onClick = { removing = null }) { Text(stringResource(android.R.string.cancel)) } },
        )
    }
}

data class MoonNavigation(val world: String? = null, val root: String? = null, val url: String? = null) {
    fun parent(): MoonNavigation = if (url != null) MoonNavigation(world) else MoonNavigation()

    companion object {
        val Saver = listSaver<MoonNavigation, String>(
            save = { listOf(it.world.orEmpty(), it.root.orEmpty(), it.url.orEmpty()) },
            restore = { MoonNavigation(it[0].ifEmpty { null }, it[1].ifEmpty { null }, it[2].ifEmpty { null }) },
        )
    }
}

@Composable
private fun MoonStatus(moon: MoonEntry, sessionActive: Boolean, copyStyle: RustTierCopyStyle) {
    val (label, tone) = when {
        moon.removing && moon.error != null -> R.string.rusttier_moon_removal_failed to StatusTone.Negative
        moon.removing -> R.string.rusttier_moon_removing to StatusTone.Warning
        moon.error != null -> R.string.rusttier_moon_failed to StatusTone.Negative
        moon.queued && !sessionActive -> (
            if (copyStyle == RustTierCopyStyle.Daemon) R.string.rusttier_moon_wait_daemon
            else R.string.rusttier_moon_wait_vpn
            ) to StatusTone.Warning
        moon.queued -> R.string.rusttier_moon_applying to StatusTone.Warning
        moon.waiting -> R.string.rusttier_moon_wait_definition to StatusTone.Warning
        !sessionActive -> R.string.rusttier_moon_last_loaded to StatusTone.Neutral
        else -> R.string.rusttier_moon_loaded to StatusTone.Positive
    }
    StatusBadge(stringResource(label), tone)
}

private fun MoonProbeState?.rowsFor(endpoint: MoonEndpointRow) =
    this?.rows.orEmpty().filter { it.root == endpoint.root && it.endpoint == endpoint.url }

private fun probeTone(rows: List<MoonProbeRow>, probe: MoonProbeState?) = when {
    rows.any { it.outcome == "verified" } -> StatusTone.Positive
    rows.any { it.outcome == "unverified" } || probe?.running == true -> StatusTone.Warning
    rows.isNotEmpty() -> StatusTone.Negative
    else -> StatusTone.Neutral
}

private fun outcomeLabel(outcome: String) = when (outcome) {
    "verified" -> R.string.rusttier_moon_probe_verified
    "unverified" -> R.string.rusttier_moon_probe_unverified
    "refused" -> R.string.rusttier_moon_probe_refused
    "timed-out" -> R.string.rusttier_moon_probe_timeout
    "dns-failed" -> R.string.rusttier_moon_probe_dns_failed
    else -> R.string.rusttier_moon_probe_unavailable
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun MoonDetail(
    moon: MoonEntry,
    endpoint: MoonEndpointRow?,
    probe: MoonProbeState?,
    connection: ConnectionState,
    busy: Boolean,
    modifier: Modifier,
    openEndpoint: (MoonEndpointRow) -> Unit,
    test: () -> Unit,
    remove: () -> Unit,
    prefer: (MoonEndpointRow?) -> Unit,
    speedSupport: Map<SpeedSupportTarget, SpeedSupport> = emptyMap(),
    onCheckSpeedSupport: (SpeedSupportTarget, Boolean) -> Unit = { _, _ -> },
    onCancelSpeedSupport: (SpeedSupportTarget) -> Unit = {},
    speedTestState: PeerSpeedState? = null,
    onStartSpeedTest: (String, String, String, Int, MoonSpeedPath?) -> Unit = { _, _, _, _, _ -> },
    onCancelSpeedTest: (String) -> Unit = {},
    onClearSpeedTest: (String?) -> Unit = {},
    supportsPeerSpeedTest: Boolean = true,
    captureSpeedSequence: Boolean = false,
    sequenceFile: (String) -> File? = { null },
    copyStyle: RustTierCopyStyle = RustTierCopyStyle.Vpn,
    supportsProbe: Boolean = true,
    supportsManagement: Boolean = true,
    retry: (() -> Unit)? = null,
    rejected: Boolean = false,
) {
    val colors = RustTierTheme.colorScheme
    val monospace = FontFamily.Monospace
    val sessionActive = connection.selectedProfiles.isNotEmpty()
    val hasEndpoints = moon.revision != null && moon.roots.any { it.endpoints.isNotEmpty() }
    val canTest = supportsProbe && sessionActive && !busy && hasEndpoints && !moon.removing
    var choosingSpeedEndpoint by rememberSaveable(moon.id) { mutableStateOf(false) }
    var speedEndpoint by rememberSaveable(moon.id) { mutableStateOf<String?>(null) }
    val endpoints = moon.endpoints()
    val selectedSpeedEndpoint = endpoints.firstOrNull { it.selectionKey == speedEndpoint }
    fun networksFor(row: MoonEndpointRow): List<ConnectionState> =
        connection.peers.firstOrNull { it.id == row.root }?.let { speedNetworks(it, connection) }.orEmpty()
    val rootTargets = endpoint?.let { row ->
        networksFor(row).mapNotNull { network -> network.profileId?.let { SpeedSupportTarget(row.root, it) } }
    }.orEmpty()
    val verifiedRoot = rootTargets.firstOrNull { speedSupport[it]?.supports(moon = true) == true }
    val checkingRoot = (verifiedRoot ?: rootTargets.firstOrNull()).takeUnless {
        !supportsPeerSpeedTest || selectedSpeedEndpoint != null
    }
    val rootSupport = observeSpeedSupport(
        target = checkingRoot,
        supportMap = speedSupport,
        onCheck = onCheckSpeedSupport,
        onCancel = onCancelSpeedSupport,
    )
    if (supportsPeerSpeedTest && choosingSpeedEndpoint && endpoint == null) {
        MoonSpeedPicker(
            endpoints = endpoints,
            networksFor = ::networksFor,
            speedSupport = speedSupport,
            onCheckSupport = onCheckSpeedSupport,
            onCancelSupport = onCancelSpeedSupport,
            dismiss = { choosingSpeedEndpoint = false },
        ) {
            choosingSpeedEndpoint = false
            speedEndpoint = it.selectionKey
        }
    }
    if (supportsPeerSpeedTest) {
        selectedSpeedEndpoint?.let { selected ->
            val verifiedAddress = probe.rowsFor(selected).filter { it.outcome == "verified" && it.address != null }
                .minByOrNull { it.elapsedMs ?: Long.MAX_VALUE }?.address
            SpeedTestDialog(
                peerId = selected.root,
                peerName = null,
                networks = networksFor(selected),
                moon = MoonSpeedPath(moon.id, selected, verifiedAddress, moon.revision),
                activeState = speedTestState,
                supportMap = speedSupport,
                onCheckSupport = onCheckSpeedSupport,
                onCancelSupport = onCancelSpeedSupport,
                onStartTest = onStartSpeedTest,
                onCancelTest = onCancelSpeedTest,
                onClearTest = onClearSpeedTest,
                captureSpeedSequence = captureSpeedSequence,
                sequenceFile = sequenceFile,
                dismiss = { speedEndpoint = null },
            )
        }
    }
    LazyColumn(
        modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item(key = "title") {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    if (endpoint == null) moon.name.ifBlank { moon.id }
                    else stringResource(R.string.rusttier_moon_endpoint_connectivity),
                    style = MaterialTheme.typography.titleLarge,
                )
                Text(
                    endpoint?.url ?: moon.id,
                    fontFamily = monospace,
                    color = colors.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                )
                MoonStatus(moon, sessionActive, copyStyle)
                if (endpoint != null) Text(stringResource(R.string.rusttier_moon_root, endpoint.root))
                else {
                    moon.seed?.let { Text(stringResource(R.string.rusttier_moon_seed_value, it)) }
                    if (!moon.waiting && sessionActive) {
                        Text(
                            stringResource(if (moon.direct) R.string.rusttier_moon_direct else R.string.rusttier_moon_no_direct),
                            color = colors.onSurfaceVariant,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                moon.editFailure?.let { failure ->
                    val message = when (failure) {
                        MoonEditFailure.Busy -> R.string.rusttier_moon_edit_busy
                        MoonEditFailure.Timeout -> R.string.rusttier_moon_edit_timeout
                        MoonEditFailure.Rejected -> R.string.rusttier_moon_edit_rejected
                        MoonEditFailure.Cancelled -> R.string.rusttier_moon_edit_cancelled
                        MoonEditFailure.Revoked -> R.string.rusttier_moon_edit_revoked
                        MoonEditFailure.Unconfirmed -> R.string.rusttier_moon_unconfirmed
                    }
                    Text(stringResource(message), color = colors.error, style = MaterialTheme.typography.bodySmall)
                    if (supportsManagement && retry != null) {
                        OutlinedButton(onClick = retry) { Text(stringResource(R.string.rusttier_route_review_retry)) }
                    }
                }
                if (rejected) Text(stringResource(R.string.rusttier_moon_submission_failed), color = colors.error)
            }
        }
        if (supportsManagement && !moon.removing) item(key = "path-preference") {
            OutlinedCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    val selected = moon.preferred
                    if (endpoint == null || selected == endpoint) {
                        StatusBadge(
                            stringResource(
                                if (selected == null) R.string.rusttier_moon_selection_automatic
                                else R.string.rusttier_moon_selection_preferred,
                            ),
                            if (selected == null) StatusTone.Neutral else StatusTone.Moon,
                        )
                        selected?.let { Text(it.url, fontFamily = monospace, style = MaterialTheme.typography.bodySmall) }
                    }
                    Text(
                        stringResource(R.string.rusttier_moon_selection_fallback),
                        color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (endpoint != null && selected != endpoint) {
                        OutlinedButton(onClick = { prefer(endpoint) }) { Text(stringResource(R.string.rusttier_moon_prefer_endpoint)) }
                    }
                    if (selected != null && (endpoint == null || selected == endpoint)) {
                        OutlinedButton(onClick = { prefer(null) }) { Text(stringResource(R.string.rusttier_moon_restore_automatic)) }
                    }
                }
            }
        }
        item(key = "probe-actions") {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (endpoint == null) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = test, enabled = canTest) {
                            Text(stringResource(R.string.rusttier_moon_probe_test))
                        }
                        if (supportsPeerSpeedTest) {
                            MoonSpeedButton(onClick = { choosingSpeedEndpoint = true }, enabled = hasEndpoints)
                        }
                    }
                } else {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = test, enabled = canTest) {
                            Text(stringResource(R.string.rusttier_moon_test_endpoint))
                        }
                        if (supportsPeerSpeedTest) {
                            MoonSpeedButton(onClick = { speedEndpoint = endpoint.selectionKey }, enabled = sessionActive)
                            if (verifiedRoot == null && rootTargets.isNotEmpty()) {
                                OutlinedButton(onClick = { speedEndpoint = endpoint.selectionKey }) {
                                    Text(stringResource(R.string.rusttier_peer_speed_support_check))
                                }
                            }
                        }
                    }
                    if (supportsPeerSpeedTest && sessionActive && selectedSpeedEndpoint == null) {
                        SpeedSupportStatus(
                            target = checkingRoot,
                            support = rootSupport,
                            moon = true,
                            onRetry = onCheckSpeedSupport,
                            missingNetwork = R.string.rusttier_moon_speed_network_missing,
                        )
                    }
                }
                if (!supportsPeerSpeedTest && !moon.removing) {
                    Text(stringResource(R.string.rusttier_moon_speed_unsupported), color = colors.onSurfaceVariant)
                }
                if (!supportsProbe) {
                    Text(stringResource(R.string.rusttier_moon_probe_unsupported), color = colors.onSurfaceVariant)
                } else if (!sessionActive) {
                    Text(
                        stringResource(
                            if (copyStyle == RustTierCopyStyle.Daemon) R.string.rusttier_moon_probe_requires_daemon
                            else R.string.rusttier_moon_probe_requires_vpn,
                        ),
                        color = colors.onSurfaceVariant,
                    )
                } else if (probe?.running == true) {
                    Text(stringResource(R.string.rusttier_moon_probe_running), color = colors.onSurfaceVariant)
                } else if (probe?.unavailable == true) {
                    val message = when (probe.errorStage) {
                        "timeout" -> R.string.rusttier_moon_probe_timeout
                        "target", "definition" -> R.string.rusttier_moon_changed
                        "binding" -> R.string.rusttier_moon_underlay_changed
                        "submission" -> R.string.rusttier_moon_submission_failed
                        else -> R.string.rusttier_moon_probe_unavailable
                    }
                    Text(stringResource(message), color = colors.error)
                }
            }
        }
        if (endpoint == null) {
            moon.roots.forEach { root ->
                item(key = root.id) {
                    Text(stringResource(R.string.rusttier_moon_root, root.id), style = MaterialTheme.typography.titleSmall)
                    if (root.endpoints.isEmpty()) {
                        Text(stringResource(R.string.rusttier_moon_no_endpoints), color = colors.onSurfaceVariant)
                    }
                }
                items(root.endpoints, key = { "${root.id}/$it" }) { url ->
                    val row = MoonEndpointRow(root.id, url)
                    MoonEndpointCard(
                        endpoint = row,
                        results = probe.rowsFor(row),
                        probe = probe,
                        preferred = moon.preferred == row,
                        speedEnabled = sessionActive && supportsPeerSpeedTest,
                        showSpeed = supportsPeerSpeedTest,
                        changePreference = { prefer(if (moon.preferred == row) null else row) },
                        openDetails = { openEndpoint(row) },
                        openSpeed = { speedEndpoint = row.selectionKey },
                    )
                }
            }
            if (supportsManagement && !moon.removing) item(key = "remove") {
                OutlinedButton(onClick = remove, colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.error)) {
                    Text(stringResource(R.string.rusttier_moon_remove))
                }
            }
        } else {
            val testedAt = probe?.testedAt?.get(endpoint)
            if (testedAt != null) {
                item(key = "tested-at") {
                    val time = DateUtils.formatDateTime(
                        LocalContext.current,
                        testedAt,
                        DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR,
                    )
                    Text(
                        stringResource(R.string.rusttier_moon_tested_at, time),
                        color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
            val rows = probe.rowsFor(endpoint)
            if (rows.isEmpty() && probe?.running != true) {
                item(key = "not-tested") { Text(stringResource(R.string.rusttier_moon_not_tested), color = colors.onSurfaceVariant) }
            }
            items(rows) { row ->
                OutlinedCard(
                    Modifier.fillMaxWidth(),
                    colors = CardDefaults.outlinedCardColors(containerColor = RustTierTheme.colors.moonDetailContainer),
                ) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        row.address?.let { Text(it, fontFamily = monospace) }
                        StatusBadge(stringResource(outcomeLabel(row.outcome)), probeTone(listOf(row), null))
                        row.elapsedMs?.let { Text(stringResource(R.string.rusttier_latency, it)) }
                    }
                }
            }
        }
    }
}

private val MoonEndpointRow.selectionKey get() = "$root/$url"

@Composable
private fun MoonSpeedPicker(
    endpoints: List<MoonEndpointRow>,
    networksFor: (MoonEndpointRow) -> List<ConnectionState>,
    speedSupport: Map<SpeedSupportTarget, SpeedSupport>,
    onCheckSupport: (SpeedSupportTarget, Boolean) -> Unit,
    onCancelSupport: (SpeedSupportTarget) -> Unit,
    dismiss: () -> Unit,
    open: (MoonEndpointRow) -> Unit,
) {
    val colors = RustTierTheme.colorScheme
    val selectedLabel = stringResource(R.string.rusttier_moon_speed_endpoint_selected)
    var selected by rememberSaveable { mutableStateOf<String?>(null) }
    val selectedEndpoint = endpoints.firstOrNull { it.selectionKey == selected }
    val targets = selectedEndpoint?.let { endpoint ->
        networksFor(endpoint).mapNotNull { network -> network.profileId?.let { SpeedSupportTarget(endpoint.root, it) } }
    }.orEmpty()
    val target = targets.firstOrNull { speedSupport[it]?.supports(moon = true) == true } ?: targets.firstOrNull()
    val support = observeSpeedSupport(target, speedSupport, onCheckSupport, onCancelSupport)
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.rusttier_peer_speed_test)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.rusttier_moon_speed_choose_endpoint))
                Column(
                    Modifier.heightIn(max = 260.dp).verticalScroll(rememberScrollState()).selectableGroup(),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    endpoints.forEach { endpoint ->
                        val key = endpoint.selectionKey
                        val checked = selected == key
                        Row(
                            Modifier.fillMaxWidth()
                                .selectable(selected = checked, role = Role.RadioButton, onClick = { selected = key })
                                .semantics { if (checked) stateDescription = selectedLabel }
                                .padding(vertical = 8.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = checked, onClick = null)
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(endpoint.url, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                Text(
                                    stringResource(R.string.rusttier_moon_root, endpoint.root),
                                    color = colors.onSurfaceVariant,
                                    style = MaterialTheme.typography.labelSmall,
                                )
                            }
                        }
                    }
                }
                if (selectedEndpoint != null) {
                    SpeedSupportStatus(
                        target = target,
                        support = support,
                        moon = true,
                        onRetry = onCheckSupport,
                        missingNetwork = R.string.rusttier_moon_speed_network_missing,
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = { selectedEndpoint?.let(open) }, enabled = targets.isNotEmpty()) {
                Text(stringResource(R.string.rusttier_moon_speed_configure))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}

@Composable
private fun MoonSpeedButton(onClick: () -> Unit, enabled: Boolean) {
    val colors = RustTierTheme.colorScheme
    FilledTonalButton(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.heightIn(min = 48.dp),
        colors = ButtonDefaults.filledTonalButtonColors(
            containerColor = colors.primaryContainer,
            contentColor = colors.onPrimaryContainer,
        ),
    ) {
        Text(
            stringResource(R.string.rusttier_peer_speed_test),
            style = MaterialTheme.typography.labelLarge,
            textAlign = TextAlign.Center,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MoonEndpointCard(
    endpoint: MoonEndpointRow,
    results: List<MoonProbeRow>,
    probe: MoonProbeState?,
    preferred: Boolean,
    speedEnabled: Boolean,
    showSpeed: Boolean,
    changePreference: () -> Unit,
    openDetails: () -> Unit,
    openSpeed: () -> Unit,
) {
    val colors = RustTierTheme.colorScheme
    val tone = probeTone(results, probe)
    val status = stringResource(
        when (tone) {
            StatusTone.Positive -> R.string.rusttier_moon_verified_short
            StatusTone.Warning -> if (probe?.running == true) R.string.rusttier_peers_refreshing else R.string.rusttier_moon_unverified_short
            StatusTone.Negative -> R.string.rusttier_moon_probe_unavailable
            else -> R.string.rusttier_moon_not_tested
        },
    )
    val verified = results.filter { it.outcome == "verified" }
    val fastest = verified.mapNotNull { row -> row.elapsedMs?.let { it to row } }.minByOrNull { it.first }?.second
    val latency = fastest?.elapsedMs?.let { stringResource(R.string.rusttier_latency, it) }
    val resolved = (fastest ?: verified.firstOrNull())?.address?.takeUnless { endpoint.url.endsWith(it) }
    val summary = listOfNotNull(status, latency).joinToString(", ")
    val detailsDescription = stringResource(R.string.rusttier_moon_endpoint_row_description, endpoint.url, endpoint.root, summary)
    val speedDescription = stringResource(R.string.rusttier_moon_endpoint_speed_description, endpoint.url, endpoint.root)
    val preferenceDescription = stringResource(
        if (preferred) R.string.rusttier_moon_endpoint_restore_description else R.string.rusttier_moon_endpoint_prefer_description,
        endpoint.url,
        endpoint.root,
    )
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
    ) {
        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    endpoint.url,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.align(Alignment.CenterVertically),
                )
                StatusBadge("${endpoint.protocol.uppercase()} ${endpoint.port}", StatusTone.Neutral)
            }
            resolved?.let {
                Text(
                    it,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                StatusBadge(status, tone)
                latency?.let {
                    Text(
                        it,
                        color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.align(Alignment.CenterVertically),
                    )
                }
                if (preferred) StatusBadge(stringResource(R.string.rusttier_moon_selection_preferred), StatusTone.Moon)
            }
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FlowRow(Modifier.weight(1f)) {
                    TextButton(
                        onClick = openDetails,
                        modifier = Modifier.semantics { contentDescription = detailsDescription },
                    ) { Text(stringResource(R.string.rusttier_moon_endpoint_details)) }
                    TextButton(
                        onClick = changePreference,
                        modifier = Modifier.semantics { contentDescription = preferenceDescription },
                    ) {
                        Text(stringResource(if (preferred) R.string.rusttier_moon_restore_short else R.string.rusttier_moon_prefer_short))
                    }
                }
                if (showSpeed) {
                    TextButton(
                        onClick = openSpeed,
                        modifier = Modifier.semantics { contentDescription = speedDescription },
                        enabled = speedEnabled,
                    ) { Text(stringResource(R.string.rusttier_peer_speed_test)) }
                }
            }
        }
    }
}

@Composable
internal fun AddMoon(
    existing: Set<String>,
    inspectMoon: ((ByteArray) -> String?)?,
    dismiss: () -> Unit,
    save: (String, String?, String, String?) -> Unit,
) {
    val scheme = RustTierTheme.colorScheme
    var seed by rememberSaveable { mutableStateOf("") }
    var world by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf("") }
    var fileTab by rememberSaveable { mutableStateOf(false) }
    val importing = fileTab && inspectMoon != null
    var preview by remember(importing, inspectMoon) { mutableStateOf<MoonFilePreview?>(null) }
    val expected = defaultMoonId(seed)
    val selectedWorld = if (importing) preview?.id else if (world.isBlank()) expected else moonId(world)
    val duplicate = !importing && selectedWorld != null && selectedWorld in existing
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.rusttier_moon_add)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (inspectMoon != null) Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(
                        selected = !importing,
                        onClick = { fileTab = false },
                        label = { Text(stringResource(R.string.rusttier_moon_enter_ids)) },
                    )
                    FilterChip(
                        selected = importing,
                        onClick = { fileTab = true },
                        label = { Text(stringResource(R.string.rusttier_moon_import_file)) },
                    )
                }
                if (importing) {
                    // Leaving this tab or losing the capability cancels in-flight inspection.
                    key(inspectMoon) {
                        MoonFilePicker(inspectMoon, preview) { preview = it }
                    }
                } else {
                    OutlinedTextField(
                        seed,
                        { seed = it },
                        label = { Text(stringResource(R.string.rusttier_moon_seed_id)) },
                        placeholder = { Text("0123456789") },
                        singleLine = true,
                        isError = seed.isNotBlank() && expected == null,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    val worldLabel = stringResource(R.string.rusttier_moon_id_optional)
                    Column {
                        Text(worldLabel, style = MaterialTheme.typography.bodySmall)
                        OutlinedTextField(
                            world,
                            { world = it },
                            placeholder = { Text(expected ?: stringResource(R.string.rusttier_moon_seed_default)) },
                            singleLine = true,
                            isError = world.isNotBlank() && moonId(world) == null,
                            modifier = Modifier.fillMaxWidth().semantics { contentDescription = worldLabel },
                        )
                    }
                }
                OutlinedTextField(
                    name,
                    { name = it.take(64) },
                    label = { Text(stringResource(R.string.rusttier_moon_name)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (duplicate) Text(stringResource(R.string.rusttier_moon_duplicate), color = scheme.error)
            }
        },
        confirmButton = {
            val enabled = selectedWorld != null && !duplicate &&
                (importing || expected != null) && name.none(Char::isISOControl)
            Button(
                enabled = enabled,
                onClick = {
                    if (importing) preview?.let { save(it.id, null, name.trim(), it.definitionHex) }
                    else selectedWorld?.let { save(it, nodeId(seed), name.trim(), null) }
                },
            ) { Text(stringResource(R.string.rusttier_moon_add_action)) }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}

@Composable
private fun MoonFilePicker(
    inspectMoon: (ByteArray) -> String?,
    preview: MoonFilePreview?,
    onPreview: (MoonFilePreview?) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var reading by remember { mutableStateOf(false) }
    var fileError by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            reading = true
            onPreview(null)
            fileError = false
            val validated = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { readMoonFile(it, inspectMoon) }
                }.getOrNull()
            }
            onPreview(validated)
            fileError = validated == null
            reading = false
        }
    }
    TextButton(enabled = !reading, onClick = { picker.launch(arrayOf("*/*")) }) {
        Text(stringResource(R.string.rusttier_moon_choose_file))
    }
    preview?.let {
        Text(it.id, fontFamily = FontFamily.Monospace)
        Text(stringResource(R.string.rusttier_moon_file_trust), style = MaterialTheme.typography.bodySmall)
    }
    if (fileError) Text(stringResource(R.string.rusttier_moon_invalid_file), color = RustTierTheme.colorScheme.error)
}

internal data class MoonFilePreview(val id: String, val definitionHex: String)

/** Bound document-provider input and retain the inspected bytes for explicit confirmation. */
internal fun readMoonFile(stream: InputStream, inspectMoon: (ByteArray) -> String?): MoonFilePreview? {
    val buffer = ByteArray(16_384)
    var used = 0
    while (used < buffer.size) {
        val count = stream.read(buffer, used, buffer.size - used)
        if (count < 0) break
        if (count == 0) return null
        used += count
    }
    if (used == 0 || used == buffer.size) return null
    val payload = buffer.copyOf(used)
    val id = inspectMoon(payload)?.takeIf { it.length == 16 && moonId(it) == it } ?: return null
    return MoonFilePreview(id, buffer.toHexString(0, used))
}
