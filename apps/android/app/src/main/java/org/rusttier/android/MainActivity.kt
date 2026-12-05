// Render network profiles, live state and peer diagnostics using Compose.
package org.rusttier.android

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    private var visible = false
    private var peerPage = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val colors = if (isSystemInDarkTheme()) darkColorScheme(primary = Color(0xFFFF947F))
            else lightColorScheme(primary = Color(0xFFA52D1D))
            MaterialTheme(colorScheme = colors) {
                RustTierApp { showPeers ->
                    peerPage = showPeers
                    RustTierVpnService.observePeers(visible && peerPage)
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        visible = true
        RustTierVpnService.observePeers(peerPage)
    }

    override fun onStop() {
        visible = false
        RustTierVpnService.observePeers(false)
        super.onStop()
    }
}

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
private fun RustTierApp(onPeerPage: (Boolean) -> Unit) {
    val context = LocalContext.current
    val profiles = remember { Profiles(context) }
    val list by profiles.entries.collectAsState()
    val connection by RustTierVpnService.connection.collectAsState()
    var tab by rememberSaveable { mutableIntStateOf(0) }
    LaunchedEffect(tab) { onPeerPage(tab == 1 || tab == 2) }
    var selected by rememberSaveable { mutableStateOf<String?>(null) }
    var showAdd by rememberSaveable { mutableStateOf(false) }
    var pendingConsent by rememberSaveable { mutableStateOf<String?>(null) }
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    val startVpn: (String) -> Unit = { id ->
        RustTierVpnService.start(context, id)
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            val prompts = context.getSharedPreferences("permissions", Context.MODE_PRIVATE)
            if (!prompts.getBoolean("notification", false)) {
                prompts.edit().putBoolean("notification", true).apply()
                notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val id = pendingConsent
        pendingConsent = null
        if (result.resultCode == Activity.RESULT_OK && id != null) {
            startVpn(id)
        }
    }
    val connect: (String) -> Unit = { id ->
        val request = VpnService.prepare(context)
        if (request == null) startVpn(id)
        else {
            pendingConsent = id
            consent.launch(request)
        }
    }
    val active = connection.profileId?.takeUnless { connection.status in setOf("ERROR", "DISCONNECTED") }
    Scaffold(
        topBar = {
            Column(Modifier.statusBarsPadding()) {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Image(painterResource(R.drawable.ic_rusttier), null, Modifier.size(40.dp))
                    Column {
                        Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge)
                        Text(stringResource(statusLabel(connection)), style = MaterialTheme.typography.bodyMedium)
                    }
                }
                PrimaryTabRow(selectedTabIndex = tab) {
                    listOf(R.string.networks, R.string.peers, R.string.diagnostics).forEachIndexed { index, label ->
                        Tab(selected = tab == index, onClick = { tab = index }, text = { Text(stringResource(label)) })
                    }
                }
            }
        },
    ) { inset ->
        when (tab) {
            0 -> {
                val profile = list.firstOrNull { it.id == selected }
                if (profile != null) {
                    NetworkDetails(
                        profile = profile,
                        live = connection.takeIf { it.profileId == profile.id },
                        otherActive = active != null && active != profile.id,
                        close = { selected = null },
                        disconnect = { RustTierVpnService.disconnect(context) },
                        connect = { connect(profile.id) },
                        update = {
                            profiles.save(it)
                            if (active == it.id && it.flags != profile.flags) connect(it.id)
                        },
                        remove = {
                            if (active == profile.id) RustTierVpnService.disconnect(context)
                            profiles.remove(profile.id)
                            selected = null
                        },
                        modifier = Modifier.padding(inset),
                    )
                } else {
                    LazyColumn(
                        Modifier.padding(inset).fillMaxSize().padding(horizontal = 20.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        item {
                            Button(onClick = { showAdd = true }, modifier = Modifier.padding(top = 16.dp)) {
                                Text(stringResource(R.string.add_network))
                            }
                        }
                        if (list.isEmpty()) item { Text(stringResource(R.string.empty_networks)) }
                        items(list, key = Profile::id) { profile ->
                            Card(onClick = { selected = profile.id }, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    val live = connection.takeIf { it.profileId == profile.id }
                                    Text(profile.title.ifBlank { live?.networkName ?: profile.id }, style = MaterialTheme.typography.titleMedium)
                                    Text(profile.id, style = MaterialTheme.typography.bodySmall)
                                    Text(stringResource(statusLabel(live ?: ConnectionState())))
                                }
                            }
                        }
                    }
                }
            }
            1 -> Peers(connection, Modifier.padding(inset))
            2 -> Diagnostics(connection, active, Modifier.padding(inset))
        }
    }
    if (showAdd) {
        AddNetwork(
            existing = list.mapTo(HashSet(), Profile::id),
            dismiss = { showAdd = false },
            save = {
                profiles.save(it)
                selected = it.id
                showAdd = false
            },
        )
    }
}

@Composable
private fun AddNetwork(existing: Set<String>, dismiss: () -> Unit, save: (Profile) -> Unit) {
    var id by rememberSaveable { mutableStateOf("") }
    var title by rememberSaveable { mutableStateOf("") }
    val normalized = id.trim().lowercase()
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.add_network)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = id,
                    onValueChange = { id = it.take(40) },
                    singleLine = true,
                    label = { Text(stringResource(R.string.network_id)) },
                    supportingText = {
                        Text(stringResource(if (normalized in existing) R.string.duplicate_network else R.string.network_id_hint))
                    },
                )
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it.take(80) },
                    singleLine = true,
                    label = { Text(stringResource(R.string.local_label)) },
                )
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.cancel)) } },
        confirmButton = {
            Button(
                enabled = Profile.validId(normalized) && normalized !in existing,
                onClick = { save(Profile(normalized, title.trim())) },
            ) { Text(stringResource(R.string.save)) }
        },
    )
}

@Composable
private fun Peers(connection: ConnectionState, modifier: Modifier) {
    LazyColumn(modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (connection.peers.isEmpty()) item { Text(stringResource(R.string.no_peers)) }
        items(connection.peers, key = Peer::id) { peer ->
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(peer.name ?: peer.id, style = MaterialTheme.typography.titleMedium)
                Text(if (peer.name != null) "${peer.id} · ${peer.role}" else peer.role)
                val path = stringResource(if (peer.direct) R.string.path_direct else R.string.path_unknown)
                Text(peer.latency?.let { "$path · ${stringResource(R.string.latency, it)}" } ?: path)
                HorizontalDivider()
            }
        }
    }
}

@Composable
private fun Diagnostics(connection: ConnectionState, active: String?, modifier: Modifier) {
    val context = LocalContext.current
    LazyColumn(modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Text(stringResource(R.string.diagnostics), style = MaterialTheme.typography.headlineSmall) }
        item { Text(stringResource(statusLabel(connection))) }
        connection.nodeId?.let { id -> item { Text(stringResource(R.string.node_id_value, id)) } }
        active?.let { id -> item { Text(stringResource(R.string.network_id_value, id)) } }
        items(connection.addresses) { Text(it) }
        connection.error?.let { error -> item { Text(error) } }
        item {
            TextButton(onClick = {
                val report = JSONObject()
                    .put("nodeId", connection.nodeId)
                    .put("networkId", active)
                    .put("status", connection.status)
                    .put("online", connection.online)
                    .put("addresses", JSONArray(connection.addresses))
                    .put("peerCount", connection.peers.size.takeIf { connection.peersObserved })
                    .toString(2)
                context.getSystemService(ClipboardManager::class.java)
                    .setPrimaryClip(ClipData.newPlainText(context.getString(R.string.diagnostics), report))
            }) { Text(stringResource(R.string.copy_diagnostics)) }
        }
    }
}
