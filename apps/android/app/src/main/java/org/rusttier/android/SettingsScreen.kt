// Present local settings and the shortcut to node-wide Moon orbits.
package org.rusttier.android

import android.content.Context
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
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
import androidx.compose.material3.Switch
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.rusttier.android.ui.portForwardingSummary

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
    openPerAppProxy: () -> Unit,
    openPortForwarding: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val names = remember { PeerNames.get(context) }
    val nameSettings by names.view.collectAsState()
    val speedResponder by AppBackend.responderFlow(context).collectAsState()
    val perAppSummary by AppBackend.perAppSummaryFlow(context).collectAsState()
    val portForwardSummary by AppBackend.portForwardingSummaryFlow(context).collectAsState()
    var editName by rememberSaveable { mutableStateOf(false) }
    LazyColumn(
        modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(vertical = 12.dp),
    ) {
        item { Text(stringResource(R.string.settings_title), style = MaterialTheme.typography.headlineSmall) }
        if (BuildConfig.RUSTTIER_KSU_DAEMON) {
            item { AppBackend.SettingsHeader(context) }
        }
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
            Card(onClick = openPerAppProxy, modifier = Modifier.fillMaxWidth()) {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(stringResource(org.rusttier.android.ui.R.string.rusttier_perapp_title), style = MaterialTheme.typography.titleMedium)
                        Text(
                            perAppSummarySubtitle(perAppSummary),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Text(
                        stringResource(org.rusttier.android.ui.R.string.rusttier_perapp_open),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }
        if (BuildConfig.RUSTTIER_KSU_DAEMON) {
            item {
                Card(onClick = openPortForwarding, modifier = Modifier.fillMaxWidth()) {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                stringResource(org.rusttier.android.ui.R.string.rusttier_pf_title),
                                style = MaterialTheme.typography.titleMedium,
                            )
                            Text(
                                portForwardingSummary(portForwardSummary),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            stringResource(org.rusttier.android.ui.R.string.rusttier_perapp_open),
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
        }
        item {
            OutlinedButton(onClick = openMoons) { Text(stringResource(R.string.open_moons_in_peers)) }
        }
        item {
            val label = stringResource(R.string.peer_speed_responder)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(label, style = MaterialTheme.typography.titleMedium)
                    Text(stringResource(R.string.peer_speed_responder_description),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = speedResponder, onCheckedChange = { enabled ->
                    AppBackend.setPeerSpeedResponder(context, enabled)
                }, modifier = Modifier.semantics { contentDescription = label })
            }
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
internal fun AddMoon(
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
                        AppBackend.inspectMoonBytes(payload)?.let { it to payload.toHex() }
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
