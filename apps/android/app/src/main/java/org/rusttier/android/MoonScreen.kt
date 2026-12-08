// Show Moon orbits and their signed endpoints in the Peers navigation stack.
package org.rusttier.android

import android.os.SystemClock
import android.text.format.DateUtils
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

@Composable
internal fun MoonPeerList(
    connection: ConnectionState,
    modifier: Modifier,
    visible: Boolean,
    navigation: MoonNavigation,
    navigate: (MoonNavigation) -> Unit,
    peers: LazyListScope.() -> Unit,
) {
    val sessionActive = connection.selectedProfiles.isNotEmpty()
    val context = LocalContext.current
    val settings = remember { MoonSettings.get(context) }
    val entries by settings.view.collectAsState()
    val probeSnapshots by settings.probes.collectAsState()
    val now = SystemClock.elapsedRealtime()
    val probes = probeSnapshots.mapValues { (_, probe) -> probe.freshAt(now) }
    val refreshing by settings.refreshing.collectAsState()
    val speedDialogOpen by PeerSpeedTests.dialogOpen.collectAsState()
    val speedRun by PeerSpeedTests.view.collectAsState()
    val underlay by RustTierVpnService.moonUnderlayGeneration.collectAsState()
    val activePath = connection.nodeId?.takeIf { sessionActive }?.let {
        MoonRefreshPath(connection.selectionGeneration, underlay, it)
    }
    val auto = visible && activePath != null && speedDialogOpen == 0 && speedRun?.running != true
    DisposableEffect(settings, auto, activePath) {
        settings.updateRefreshPath(activePath)
        settings.setAutoProbes(auto)
        onDispose { settings.setAutoProbes(false) }
    }
    val topology = entries.map { Triple(it.id, it.revision, it.endpoints()) }
    LaunchedEffect(settings, auto, activePath, navigation.world, topology) {
        if (!auto) return@LaunchedEffect
        while (true) {
            settings.autoProbe(navigation.world)
            // Expire display shortly after TTL; the queue separately limits active probes.
            delay(5_000)
        }
    }
    val busy = refreshing || probes.values.any(MoonProbeState::running)
    var showAdd by rememberSaveable { mutableStateOf(false) }
    var removing by rememberSaveable { mutableStateOf<String?>(null) }
    val scrollState = rememberLazyListState()
    val viewedMoon = entries.find { it.id == navigation.world }
    val endpoint = viewedMoon?.endpoints()?.find { it.root == navigation.root && it.url == navigation.url }
    LaunchedEffect(navigation, viewedMoon, endpoint) {
        if (navigation.world != null && viewedMoon == null) navigate(MoonNavigation())
        else if (navigation.url != null && endpoint == null) navigate(navigation.parent())
    }
    if (viewedMoon != null) {
        val probe = probes[viewedMoon.id].takeIf { sessionActive }
        MoonDetail(
            viewedMoon, endpoint, probe, connection, busy, modifier,
            openEndpoint = { navigate(MoonNavigation(viewedMoon.id, it.root, it.url)) },
            test = { settings.probe(viewedMoon.id, endpoint) },
            remove = { removing = viewedMoon.id },
            prefer = { settings.prefer(viewedMoon.id, it) },
        )
    } else {
        LazyColumn(
            modifier.fillMaxSize().padding(horizontal = 16.dp),
            state = scrollState,
            verticalArrangement = Arrangement.spacedBy(8.dp),
            contentPadding = androidx.compose.foundation.layout.PaddingValues(vertical = 12.dp),
        ) {
            item {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(stringResource(R.string.moon_orbits), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                    val accent = if (MaterialTheme.colorScheme.surface.luminance() < 0.5f) {
                        Color(0xFF8AC8FF)
                    } else {
                        Color(0xFF1B5D9B)
                    }
                    val refreshEnabled = sessionActive && !busy
                    OutlinedButton(
                        onClick = settings::refresh,
                        enabled = refreshEnabled,
                        border = BorderStroke(1.dp, if (refreshEnabled) accent else MaterialTheme.colorScheme.outlineVariant),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = accent),
                    ) {
                        Text(stringResource(if (busy && sessionActive) R.string.peers_refreshing else R.string.peers_refresh))
                    }
                    Button(onClick = { showAdd = true }) { Text(stringResource(R.string.moon_add)) }
                }
                Text(stringResource(R.string.moon_shared), color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall)
            }
            if (entries.isEmpty()) item { Text(stringResource(R.string.moon_empty)) }
            items(entries, key = MoonEntry::id) { moon ->
                MoonWorldOverview(
                    moon, moon.rootCards(connection.peers), probes[moon.id].takeIf { sessionActive }, sessionActive,
                    openWorld = { navigate(MoonNavigation(moon.id)) },
                    openEndpoint = { row -> navigate(MoonNavigation(moon.id, row.root, row.url)) },
                )
            }
            item {
                HorizontalDivider(Modifier.padding(vertical = 6.dp))
                Text(stringResource(R.string.discovered_peers), style = MaterialTheme.typography.titleMedium)
            }
            peers()
        }
    }
    if (showAdd) AddMoon(entries.mapTo(HashSet(), MoonEntry::id), dismiss = { showAdd = false }) { id, seed, name, file ->
        settings.add(id, seed, name, file)
        navigate(MoonNavigation(id))
        showAdd = false
    }
    removing?.let { id ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.moon_remove)) },
            text = { Text(stringResource(R.string.moon_remove_confirm, id)) },
            confirmButton = { TextButton(onClick = {
                settings.remove(id)
                removing = null
                navigate(MoonNavigation())
            }) { Text(stringResource(R.string.moon_remove)) } },
            dismissButton = { TextButton(onClick = { removing = null }) { Text(stringResource(android.R.string.cancel)) } },
        )
    }
}

internal data class MoonRootCard(
    val node: String,
    val name: String?,
    val endpoints: List<MoonEndpointRow>,
)

internal fun MoonEntry.rootCards(peers: List<Peer>): List<MoonRootCard> {
    val names = peers.associate { it.id to it.name }
    return roots.groupBy(MoonRoot::id).map { (node, entries) ->
        MoonRootCard(node, names[node]?.takeIf(String::isNotBlank),
            entries.flatMap(MoonRoot::endpoints).distinct().map { MoonEndpointRow(node, it) })
    }
}

internal data class MoonEndpointPreview(val authority: String, val verified: Boolean)

internal fun MoonRootCard.endpointPreview(probe: MoonProbeState?): MoonEndpointPreview? {
    for (endpoint in endpoints) {
        val address = probe.rowsFor(endpoint).firstNotNullOfOrNull { row ->
            row.address?.takeIf { it.isNotBlank() && row.outcome == "verified" }
        }
        if (address != null) return MoonEndpointPreview("${endpoint.protocol}://$address", verified = true)
    }
    return endpoints.firstOrNull()?.let { MoonEndpointPreview(it.url, verified = false) }
}

@Composable
internal fun MoonWorldOverview(
    moon: MoonEntry, roots: List<MoonRootCard>, probe: MoonProbeState?, sessionActive: Boolean,
    openWorld: () -> Unit, openEndpoint: (MoonEndpointRow) -> Unit,
) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                val namedWorld = moon.name.isNotEmpty()
                if (namedWorld) SelectableValue(moon.name, style = MaterialTheme.typography.titleSmall)
                if (namedWorld || roots.size != 1) {
                    SelectableValue(moon.id, fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall)
                }
                MoonStatus(moon, sessionActive)
            }
            TextButton(onClick = openWorld) { Text(stringResource(R.string.moon_world_details)) }
        }
        for (root in roots) key(root.node) {
            MoonRootOverview(moon.id, root, probe, openEndpoint)
        }
    }
}

@Composable
internal fun MoonRootOverview(
    world: String, root: MoonRootCard, probe: MoonProbeState?, openEndpoint: (MoonEndpointRow) -> Unit,
) {
    var expanded by rememberSaveable(world, root.node) { mutableStateOf(false) }
    val subtle = MaterialTheme.colorScheme.onSurfaceVariant
    PeerIdentityCard(root.name, root.node, "MOON", StatusTone.Moon) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                // A verified probe establishes that a candidate responded, not that it was selected.
                val preview = root.endpointPreview(probe)
                if (preview != null) {
                    Text(stringResource(if (preview.verified) R.string.moon_verified_endpoint
                        else R.string.moon_configured_endpoint), color = subtle,
                        style = MaterialTheme.typography.labelSmall)
                    SelectableValue(preview.authority, fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall)
                } else {
                    Text(stringResource(R.string.moon_no_endpoints), color = subtle,
                        style = MaterialTheme.typography.bodySmall)
                }
            }
            if (root.endpoints.isNotEmpty()) {
                val count = androidx.compose.ui.res.pluralStringResource(
                    R.plurals.moon_endpoint_count, root.endpoints.size, root.endpoints.size)
                val expansion = stringResource(if (expanded) R.string.moon_endpoints_expanded else R.string.moon_endpoints_collapsed)
                TextButton(
                    onClick = { expanded = !expanded },
                    modifier = Modifier.semantics { stateDescription = expansion },
                ) {
                    Text(stringResource(if (expanded) R.string.moon_hide_endpoints else R.string.moon_show_endpoints, count))
                }
            }
        }
        if (expanded) for (endpoint in root.endpoints) {
            val label = endpoint.protocol.uppercase() + " " + endpoint.port
            Row(Modifier.fillMaxWidth().clickable { openEndpoint(endpoint) }.padding(vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                SelectableValue(endpoint.url, Modifier.weight(1f), fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall)
                StatusBadge(label, probeTone(probe.rowsFor(endpoint), probe))
            }
        }
    }
}

internal data class MoonNavigation(val world: String? = null, val root: String? = null, val url: String? = null) {
    fun parent() = if (url != null) MoonNavigation(world) else MoonNavigation()

    companion object {
        val Saver = listSaver<MoonNavigation, String>(
            save = { listOf(it.world.orEmpty(), it.root.orEmpty(), it.url.orEmpty()) },
            restore = { MoonNavigation(it[0].ifEmpty { null }, it[1].ifEmpty { null }, it[2].ifEmpty { null }) },
        )
    }
}

@Composable
private fun MoonStatus(moon: MoonEntry, sessionActive: Boolean) {
    val (label, tone) = when {
        moon.error != null -> R.string.moon_failed to StatusTone.Negative
        moon.queued && !sessionActive -> R.string.moon_wait_vpn to StatusTone.Warning
        moon.queued -> R.string.moon_applying to StatusTone.Warning
        moon.waiting -> R.string.moon_wait_definition to StatusTone.Warning
        !sessionActive -> R.string.moon_last_loaded to StatusTone.Neutral
        else -> R.string.moon_loaded to StatusTone.Positive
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
    "verified" -> R.string.moon_probe_verified
    "unverified" -> R.string.moon_probe_unverified
    "refused" -> R.string.moon_probe_refused
    "timed-out" -> R.string.moon_probe_timeout
    "dns-failed" -> R.string.moon_probe_dns_failed
    else -> R.string.moon_probe_unavailable
}

@Composable
private fun moonDetailColor(): Color = if (MaterialTheme.colorScheme.surface.luminance() < 0.5f) {
    Color(0xFF332641)
} else {
    Color(0xFFF0E7F7)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun MoonDetail(
    moon: MoonEntry, endpoint: MoonEndpointRow?, probe: MoonProbeState?, connection: ConnectionState,
    busy: Boolean, modifier: Modifier, openEndpoint: (MoonEndpointRow) -> Unit, test: () -> Unit,
    remove: () -> Unit, prefer: (MoonEndpointRow?) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val monospace = FontFamily.Monospace
    val sessionActive = connection.selectedProfiles.isNotEmpty()
    val hasEndpoints = moon.revision != null && moon.roots.any { it.endpoints.isNotEmpty() }
    val canTest = sessionActive && !busy && hasEndpoints
    var choosingSpeedEndpoint by rememberSaveable(moon.id) { mutableStateOf(false) }
    var speedEndpoint by rememberSaveable(moon.id) { mutableStateOf<String?>(null) }
    val endpoints = moon.endpoints()
    val selectedSpeedEndpoint = endpoints.firstOrNull { it.selectionKey == speedEndpoint }
    fun networksFor(row: MoonEndpointRow): List<ConnectionState> =
        connection.peers.firstOrNull { it.id == row.root }?.let { speedNetworks(it, connection) }.orEmpty()
    val capabilities by PeerSpeedCapabilities.view.collectAsState()
    val rootTargets = endpoint?.let { row ->
        networksFor(row).mapNotNull { network -> network.profileId?.let { SpeedSupportTarget(row.root, it) } }
    }.orEmpty()
    val verifiedRoot = rootTargets.firstOrNull { capabilities[it]?.supports(moon = true) == true }
    val checkingRoot = (verifiedRoot ?: rootTargets.firstOrNull()).takeUnless { selectedSpeedEndpoint != null }
    val rootSupport = observeSpeedSupport(checkingRoot)
    if (choosingSpeedEndpoint && endpoint == null) {
        MoonSpeedPicker(endpoints, networksFor = ::networksFor,
            dismiss = { choosingSpeedEndpoint = false }) {
            choosingSpeedEndpoint = false
            speedEndpoint = it.selectionKey
        }
    }
    selectedSpeedEndpoint?.let { selected ->
        val verifiedAddress = probe.rowsFor(selected).filter { it.outcome == "verified" && it.address != null }
            .minByOrNull { it.elapsedMs ?: Long.MAX_VALUE }?.address
        SpeedTestDialog(selected.root, null, networksFor(selected), MoonSpeedPath(moon.id, selected, verifiedAddress)) {
            speedEndpoint = null
        }
    }
    LazyColumn(modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item(key = "title") {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(if (endpoint == null) moon.name.ifBlank { moon.id } else stringResource(R.string.moon_endpoint_connectivity),
                    style = MaterialTheme.typography.titleLarge)
                SelectableValue(endpoint?.url ?: moon.id, fontFamily = monospace,
                    color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
                MoonStatus(moon, sessionActive)
                if (endpoint != null) Text(stringResource(R.string.moon_root, endpoint.root))
                else {
                    moon.seed?.let { Text(stringResource(R.string.moon_seed_value, it)) }
                    if (!moon.waiting && sessionActive) Text(stringResource(if (moon.direct) R.string.moon_direct else R.string.moon_no_direct),
                        color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
                }
                moon.error?.let { Text(it, color = colors.error, style = MaterialTheme.typography.bodySmall) }
            }
        }
        item(key = "path-preference") {
            OutlinedCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    val selected = moon.preferred
                    if (endpoint == null || selected == endpoint) {
                        StatusBadge(
                            stringResource(if (selected == null) R.string.moon_selection_automatic else R.string.moon_selection_preferred),
                            if (selected == null) StatusTone.Neutral else StatusTone.Moon,
                        )
                        selected?.let { SelectableValue(it.url, fontFamily = monospace, style = MaterialTheme.typography.bodySmall) }
                    }
                    Text(stringResource(R.string.moon_selection_fallback), color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall)
                    if (endpoint != null && selected != endpoint) {
                        OutlinedButton(onClick = { prefer(endpoint) }) { Text(stringResource(R.string.moon_prefer_endpoint)) }
                    }
                    if (selected != null && (endpoint == null || selected == endpoint)) {
                        OutlinedButton(onClick = { prefer(null) }) { Text(stringResource(R.string.moon_restore_automatic)) }
                    }
                }
            }
        }
        item(key = "probe-actions") {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (endpoint == null) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = test, enabled = canTest) {
                            Text(stringResource(R.string.moon_probe_test))
                        }
                        MoonSpeedButton(onClick = { choosingSpeedEndpoint = true }, enabled = hasEndpoints)
                    }
                } else {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = test, enabled = canTest) {
                            Text(stringResource(R.string.moon_test_endpoint))
                        }
                        MoonSpeedButton(onClick = { speedEndpoint = endpoint.selectionKey }, enabled = sessionActive)
                        if (verifiedRoot == null && rootTargets.isNotEmpty()) {
                            OutlinedButton(onClick = { speedEndpoint = endpoint.selectionKey }) {
                                Text(stringResource(R.string.peer_speed_support_check))
                            }
                        }
                    }
                    if (sessionActive && selectedSpeedEndpoint == null) {
                        SpeedSupportStatus(checkingRoot, rootSupport, moon = true,
                            missingNetwork = R.string.moon_speed_network_missing)
                    }
                }
                if (!sessionActive) Text(stringResource(R.string.moon_probe_requires_vpn), color = colors.onSurfaceVariant)
                else if (probe?.running == true) Text(stringResource(R.string.moon_probe_running), color = colors.onSurfaceVariant)
                else if (probe?.unavailable == true) Text(stringResource(R.string.moon_probe_unavailable), color = colors.error)
            }
        }
        if (endpoint == null) {
            moon.roots.forEach { root ->
                item(key = root.id) {
                    Text(stringResource(R.string.moon_root, root.id), style = MaterialTheme.typography.titleSmall)
                    if (root.endpoints.isEmpty()) {
                        Text(stringResource(R.string.moon_no_endpoints), color = colors.onSurfaceVariant)
                    }
                }
                items(root.endpoints, key = { "${root.id}/$it" }) { url ->
                    val row = MoonEndpointRow(root.id, url)
                    MoonEndpointCard(
                        row, probe.rowsFor(row), probe, moon.preferred == row, sessionActive,
                        changePreference = { prefer(if (moon.preferred == row) null else row) },
                        openDetails = { openEndpoint(row) },
                        openSpeed = { speedEndpoint = row.selectionKey },
                    )
                }
            }
            item(key = "remove") {
                OutlinedButton(onClick = remove, colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.error)) {
                    Text(stringResource(R.string.moon_remove))
                }
            }
        } else {
            val testedAt = probe?.testedAt?.get(endpoint)
            if (testedAt != null) {
                item(key = "tested-at") {
                    val time = DateUtils.formatDateTime(LocalContext.current, testedAt,
                        DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR)
                    Text(stringResource(R.string.moon_tested_at, time), color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall)
                }
            }
            val rows = probe.rowsFor(endpoint)
            if (rows.isEmpty() && probe?.running != true) {
                item(key = "not-tested") { Text(stringResource(R.string.moon_not_tested), color = colors.onSurfaceVariant) }
            }
            items(rows) { row ->
                OutlinedCard(Modifier.fillMaxWidth(),
                    colors = CardDefaults.outlinedCardColors(containerColor = moonDetailColor())) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        row.address?.let { SelectableValue(it, fontFamily = monospace) }
                        StatusBadge(stringResource(outcomeLabel(row.outcome)), probeTone(listOf(row), null))
                        row.elapsedMs?.let { Text(stringResource(R.string.latency, it)) }
                    }
                }
            }
        }
    }
}

private val MoonEndpointRow.selectionKey get() = "$root/$url"

@Composable
private fun MoonSpeedPicker(
    endpoints: List<MoonEndpointRow>, networksFor: (MoonEndpointRow) -> List<ConnectionState>,
    dismiss: () -> Unit, open: (MoonEndpointRow) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val selectedLabel = stringResource(R.string.moon_speed_endpoint_selected)
    var selected by rememberSaveable { mutableStateOf<String?>(null) }
    val selectedEndpoint = endpoints.firstOrNull { it.selectionKey == selected }
    val targets = selectedEndpoint?.let { endpoint ->
        networksFor(endpoint).mapNotNull { network -> network.profileId?.let { SpeedSupportTarget(endpoint.root, it) } }
    }.orEmpty()
    val capabilities by PeerSpeedCapabilities.view.collectAsState()
    val target = targets.firstOrNull { capabilities[it]?.supports(moon = true) == true } ?: targets.firstOrNull()
    val support = observeSpeedSupport(target)
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.peer_speed_test)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.moon_speed_choose_endpoint))
                Column(Modifier.heightIn(max = 260.dp).verticalScroll(rememberScrollState()).selectableGroup(),
                    verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    endpoints.forEach { endpoint ->
                        val key = endpoint.selectionKey
                        val checked = selected == key
                        Row(Modifier.fillMaxWidth().selectable(
                            selected = checked, role = Role.RadioButton, onClick = { selected = key },
                        ).semantics { if (checked) stateDescription = selectedLabel }
                            .padding(vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = checked, onClick = null)
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                SelectableValue(endpoint.url, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                Text(stringResource(R.string.moon_root, endpoint.root), color = colors.onSurfaceVariant,
                                    style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
                if (selectedEndpoint != null) SpeedSupportStatus(target, support, moon = true,
                    missingNetwork = R.string.moon_speed_network_missing)
            }
        },
        confirmButton = {
            Button(onClick = { selectedEndpoint?.let(open) }, enabled = targets.isNotEmpty()) {
                Text(stringResource(R.string.moon_speed_configure))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}

@Composable
private fun MoonSpeedButton(
    onClick: () -> Unit, enabled: Boolean,
) {
    val colors = MaterialTheme.colorScheme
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
            stringResource(R.string.peer_speed_test),
            style = MaterialTheme.typography.labelLarge,
            textAlign = TextAlign.Center,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MoonEndpointCard(
    endpoint: MoonEndpointRow, results: List<MoonProbeRow>, probe: MoonProbeState?,
    preferred: Boolean, speedEnabled: Boolean, changePreference: () -> Unit,
    openDetails: () -> Unit, openSpeed: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val tone = probeTone(results, probe)
    val status = stringResource(when (tone) {
        StatusTone.Positive -> R.string.moon_verified_short
        StatusTone.Warning -> if (probe?.running == true) R.string.peers_refreshing else R.string.moon_unverified_short
        StatusTone.Negative -> R.string.moon_probe_unavailable
        else -> R.string.moon_not_tested
    })
    val verified = results.filter { it.outcome == "verified" }
    val fastest = verified.mapNotNull { row -> row.elapsedMs?.let { it to row } }.minByOrNull { it.first }?.second
    val latency = fastest?.elapsedMs?.let { stringResource(R.string.latency, it) }
    val resolved = (fastest ?: verified.firstOrNull())?.address?.takeUnless { endpoint.url.endsWith(it) }
    val summary = listOfNotNull(status, latency).joinToString(", ")
    val detailsDescription = stringResource(R.string.moon_endpoint_row_description, endpoint.url, endpoint.root, summary)
    val speedDescription = stringResource(R.string.moon_endpoint_speed_description, endpoint.url, endpoint.root)
    val preferenceDescription = stringResource(
        if (preferred) R.string.moon_endpoint_restore_description else R.string.moon_endpoint_prefer_description,
        endpoint.url, endpoint.root,
    )
    Card(Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow)) {
        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                SelectableValue(endpoint.url, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.align(Alignment.CenterVertically))
                StatusBadge("${endpoint.protocol.uppercase()} ${endpoint.port}", StatusTone.Neutral)
            }
            resolved?.let {
                SelectableValue(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant)
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                StatusBadge(status, tone)
                latency?.let {
                    Text(it, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.align(Alignment.CenterVertically))
                }
                if (preferred) StatusBadge(stringResource(R.string.moon_selection_preferred), StatusTone.Moon)
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically) {
                // Keep Speed at the right edge; allow the other actions to wrap at a large font size.
                FlowRow(Modifier.weight(1f)) {
                    TextButton(onClick = openDetails, modifier = Modifier.semantics { contentDescription = detailsDescription }) {
                        Text(stringResource(R.string.moon_endpoint_details))
                    }
                    TextButton(onClick = changePreference, modifier = Modifier.semantics {
                        contentDescription = preferenceDescription
                    }) {
                        Text(stringResource(if (preferred) R.string.moon_restore_short else R.string.moon_prefer_short))
                    }
                }
                TextButton(onClick = openSpeed, modifier = Modifier.semantics { contentDescription = speedDescription },
                    enabled = speedEnabled) {
                    Text(stringResource(R.string.peer_speed_test))
                }
            }
        }
    }
}
