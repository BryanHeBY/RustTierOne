// Present local settings and the shortcut to node-wide Moon orbits.
package org.rusttier.android

import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class Appearance(val label: Int) {
    System(R.string.theme_system),
    Light(R.string.theme_light),
    Dark(R.string.theme_dark);

    fun save(context: Context) {
        context.getSharedPreferences("appearance", Context.MODE_PRIVATE).edit().putString("theme", name).apply()
    }

    companion object {
        fun load(context: Context): Appearance {
            val saved = context.getSharedPreferences("appearance", Context.MODE_PRIVATE).getString("theme", null)
            return entries.firstOrNull { it.name == saved } ?: System
        }
    }
}

@Composable
internal fun SettingsScreen(
    appearance: Appearance,
    changeAppearance: (Appearance) -> Unit,
    openMoons: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val names = remember { PeerNames.get(context) }
    val nameSettings by names.view.collectAsState()
    var editName by rememberSaveable { mutableStateOf(false) }
    LazyColumn(
        modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(vertical = 12.dp),
    ) {
        item { Text(stringResource(R.string.settings_title), style = MaterialTheme.typography.headlineSmall) }
        item {
            Text(stringResource(R.string.appearance), style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Appearance.entries.forEach { mode ->
                    FilterChip(selected = appearance == mode, onClick = { changeAppearance(mode) },
                        label = { Text(stringResource(mode.label)) })
                }
            }
        }
        item {
            OutlinedButton(onClick = openMoons) { Text(stringResource(R.string.open_moons_in_peers)) }
        }
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.node_display_name), style = MaterialTheme.typography.titleMedium)
                    Text(nameSettings.displayName ?: stringResource(R.string.node_name_not_shared),
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                OutlinedButton(onClick = { editName = true }) { Text(stringResource(R.string.edit_node_name)) }
            }
        }
    }
    if (editName) PeerNameDialog(null, nameSettings.displayName, dismiss = { editName = false }) { name ->
        names.save(null, name)
        editName = false
    }
}

@Composable
internal fun MoonPeerList(
    sessionActive: Boolean,
    modifier: Modifier,
    peers: LazyListScope.() -> Unit,
) {
    val context = LocalContext.current
    val settings = remember { MoonSettings.get(context) }
    val entries by settings.view.collectAsState()
    val probes by settings.probes.collectAsState()
    val refreshing by settings.refreshing.collectAsState()
    val busy = refreshing || probes.values.any(MoonProbeState::running)
    var showAdd by rememberSaveable { mutableStateOf(false) }
    var selected by rememberSaveable { mutableStateOf<String?>(null) }
    var removing by rememberSaveable { mutableStateOf<String?>(null) }
    var endpointMoon by rememberSaveable { mutableStateOf<String?>(null) }
    LazyColumn(
        modifier.fillMaxSize().padding(horizontal = 16.dp),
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
            Card(
                onClick = { selected = if (selected == moon.id) null else moon.id },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        val status = when {
                            moon.error != null -> R.string.moon_failed
                            moon.queued && !sessionActive -> R.string.moon_wait_vpn
                            moon.queued -> R.string.moon_applying
                            moon.waiting -> R.string.moon_wait_definition
                            !sessionActive -> R.string.moon_last_loaded
                            else -> R.string.moon_loaded
                        }
                        val tone = when {
                            moon.error != null -> StatusTone.Negative
                            moon.queued || moon.waiting -> StatusTone.Warning
                            !sessionActive -> StatusTone.Neutral
                            else -> StatusTone.Positive
                        }
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            if (moon.name.isNotEmpty()) Text(moon.name, style = MaterialTheme.typography.titleSmall)
                            Text(moon.id, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                            StatusBadge(stringResource(status), tone)
                        }
                        val endpoints = moon.roots.flatMap { it.endpoints }.distinct()
                        if (endpoints.isNotEmpty()) {
                            val probe = probes[moon.id].takeIf { sessionActive }
                            Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(4.dp),
                                modifier = Modifier.clickable {
                                    endpointMoon = moon.id
                                    if (sessionActive && probe == null) settings.probe(moon.id)
                                }) {
                                endpoints.take(2).forEach { endpoint ->
                                    val results = probe?.rows.orEmpty().filter { it.endpoint == endpoint }
                                    val endpointTone = when {
                                        results.any { it.outcome == "verified" } -> StatusTone.Positive
                                        probe?.running == true || results.any { it.outcome == "unverified" } -> StatusTone.Warning
                                        results.isNotEmpty() -> StatusTone.Negative
                                        else -> StatusTone.Neutral
                                    }
                                    val label = endpoint.substringBefore("://").uppercase() + " " + endpoint.substringAfterLast(':')
                                    StatusBadge("● $label", endpointTone)
                                }
                                if (endpoints.size > 2) Text("+${endpoints.size - 2}", style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                    if (selected == moon.id) {
                        moon.seed?.let { Text(stringResource(R.string.moon_seed_value, it)) }
                        if (!moon.waiting && sessionActive) {
                            Text(stringResource(if (moon.direct) R.string.moon_direct else R.string.moon_no_direct))
                        }
                        moon.roots.forEach { root ->
                            Text(stringResource(R.string.moon_root, root.id))
                            root.endpoints.forEach { Text(it, fontFamily = FontFamily.Monospace) }
                        }
                        moon.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                        TextButton(onClick = { removing = moon.id }) { Text(stringResource(R.string.moon_remove)) }
                    }
                }
            }
        }
        item {
            HorizontalDivider(Modifier.padding(vertical = 6.dp))
            Text(stringResource(R.string.discovered_peers), style = MaterialTheme.typography.titleMedium)
        }
        peers()
    }
    if (showAdd) AddMoon(entries.mapTo(HashSet(), MoonEntry::id), dismiss = { showAdd = false }) { id, seed, name, file ->
        settings.add(id, seed, name, file)
        selected = id
        showAdd = false
    }
    val endpointEntry = entries.firstOrNull { it.id == endpointMoon }
    if (endpointEntry != null) {
        MoonEndpointsDialog(endpointEntry, probes[endpointEntry.id], sessionActive, busy,
            dismiss = { endpointMoon = null }, refresh = { settings.probe(endpointEntry.id) })
    }
    removing?.let { id ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.moon_remove)) },
            text = { Text(stringResource(R.string.moon_remove_confirm, id)) },
            confirmButton = { TextButton(onClick = {
                settings.remove(id)
                removing = null
                selected = null
            }) { Text(stringResource(R.string.moon_remove)) } },
            dismissButton = { TextButton(onClick = { removing = null }) { Text(stringResource(android.R.string.cancel)) } },
        )
    }
}

@Composable
private fun MoonEndpointsDialog(
    moon: MoonEntry, probe: MoonProbeState?, sessionActive: Boolean, busy: Boolean,
    dismiss: () -> Unit, refresh: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.moon_endpoint_connectivity)) },
        text = {
            Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!sessionActive || probe?.unavailable == true) Text(stringResource(R.string.moon_probe_requires_vpn))
                else if (probe?.running == true) Text(stringResource(R.string.moon_probe_running))
                moon.roots.forEach { root ->
                    Text(stringResource(R.string.moon_root, root.id), style = MaterialTheme.typography.labelMedium)
                    root.endpoints.forEach { endpoint ->
                        Text(endpoint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        if (sessionActive) probe?.rows.orEmpty().filter { it.root == root.id && it.endpoint == endpoint }.forEach { row ->
                            val label = when (row.outcome) {
                                "verified" -> R.string.moon_probe_verified
                                "unverified" -> R.string.moon_probe_unverified
                                "refused" -> R.string.moon_probe_refused
                                "timed-out" -> R.string.moon_probe_timeout
                                "dns-failed" -> R.string.moon_probe_dns_failed
                                else -> R.string.moon_probe_unavailable
                            }
                            val address = row.address?.let { "$it · " }.orEmpty()
                            val latency = row.elapsedMs?.let { " · $it ms" }.orEmpty()
                            Text(address + stringResource(label) + latency, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = refresh, enabled = sessionActive && !busy) {
                Text(stringResource(R.string.moon_probe_test))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}

@Composable
private fun AddMoon(
    existing: Set<String>,
    dismiss: () -> Unit,
    save: (String, String?, String, String?) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var seed by rememberSaveable { mutableStateOf("") }
    var world by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf("") }
    var importing by rememberSaveable { mutableStateOf(false) }
    var fileId by remember { mutableStateOf<String?>(null) }
    var definition by remember { mutableStateOf<String?>(null) }
    var fileError by remember { mutableStateOf(false) }
    var reading by remember { mutableStateOf(false) }
    val expected = defaultMoonId(seed)
    val selectedWorld = if (importing) fileId else if (world.isBlank()) expected else moonId(world)
    val duplicate = !importing && selectedWorld != null && selectedWorld in existing
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            reading = true
            fileId = null
            definition = null
            fileError = false
            val validated = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { stream ->
                        val bytes = ByteArray(16_384)
                        var used = 0
                        while (used < bytes.size) {
                            val count = stream.read(bytes, used, bytes.size - used)
                            if (count <= 0) break
                            used += count
                        }
                        if (used == 0 || used == bytes.size) return@use null
                        val payload = bytes.copyOf(used)
                        NativeVpn.inspectMoon(payload)?.let { it to payload.toHex() }
                    }
                }.getOrNull()
            }
            fileId = validated?.first
            definition = validated?.second
            fileError = validated == null
            reading = false
        }
    }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.moon_add)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = !importing, onClick = { importing = false },
                        label = { Text(stringResource(R.string.moon_enter_ids)) })
                    FilterChip(selected = importing, onClick = { importing = true },
                        label = { Text(stringResource(R.string.moon_import_file)) })
                }
                if (importing) {
                    TextButton(enabled = !reading, onClick = { picker.launch(arrayOf("*/*")) }) {
                        Text(stringResource(R.string.moon_choose_file))
                    }
                    fileId?.let { Text(it, fontFamily = FontFamily.Monospace) }
                    if (fileError) Text(stringResource(R.string.moon_invalid_file), color = MaterialTheme.colorScheme.error)
                } else {
                    OutlinedTextField(seed, { seed = it }, label = { Text(stringResource(R.string.moon_seed_id)) },
                        placeholder = { Text("0123456789") }, singleLine = true,
                        isError = seed.isNotBlank() && expected == null, modifier = Modifier.fillMaxWidth())
                    val worldLabel = stringResource(R.string.moon_id_optional)
                    Column {
                        Text(worldLabel, style = MaterialTheme.typography.bodySmall)
                        OutlinedTextField(world, { world = it },
                            placeholder = { Text(expected ?: stringResource(R.string.moon_seed_default)) }, singleLine = true,
                            isError = world.isNotBlank() && moonId(world) == null,
                            modifier = Modifier.fillMaxWidth().semantics { contentDescription = worldLabel })
                    }
                }
                OutlinedTextField(name, { name = it.take(64) }, label = { Text(stringResource(R.string.moon_name)) },
                    singleLine = true, modifier = Modifier.fillMaxWidth())
                if (duplicate) Text(stringResource(R.string.moon_duplicate), color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            val enabled = selectedWorld != null && !duplicate && !reading &&
                (if (importing) definition != null else expected != null) && name.none(Char::isISOControl)
            Button(enabled = enabled, onClick = {
                selectedWorld?.let { save(it, if (importing) null else nodeId(seed), name.trim(), if (importing) definition else null) }
            }) { Text(stringResource(R.string.moon_add_action)) }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(android.R.string.cancel)) } },
    )
}

private fun ByteArray.toHex(): String = buildString(size * 2) {
    val hex = "0123456789abcdef"
    for (byte in this@toHex) {
        val value = byte.toInt() and 0xff
        append(hex[value ushr 4])
        append(hex[value and 0xf])
    }
}

internal val darkRustTierColors
    get() = androidx.compose.material3.darkColorScheme(
        primary = Color(0xFFFFA08B), onPrimary = Color(0xFF321810),
        background = Color(0xFF19191B), surface = Color(0xFF242427),
        surfaceVariant = Color(0xFF302D2E), onSurfaceVariant = Color(0xFFBEB5AF),
    )
