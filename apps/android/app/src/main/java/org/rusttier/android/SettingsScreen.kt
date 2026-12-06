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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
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
    var showAdd by rememberSaveable { mutableStateOf(false) }
    var selected by rememberSaveable { mutableStateOf<String?>(null) }
    var removing by rememberSaveable { mutableStateOf<String?>(null) }
    LazyColumn(
        modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(vertical = 12.dp),
    ) {
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.moon_orbits), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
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
                        Column(Modifier.weight(1f)) {
                            if (moon.name.isNotEmpty()) Text(moon.name, style = MaterialTheme.typography.titleSmall)
                            Text(moon.id, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        }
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
                        StatusBadge(stringResource(status), tone)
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
    val duplicate = selectedWorld != null && selectedWorld in existing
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
