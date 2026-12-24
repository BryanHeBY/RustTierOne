// Render network profiles, live state and peer diagnostics using Compose.
package org.rusttier.android

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Surface
import androidx.compose.material3.TabRowDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    private var visible = false
    private var peerPage = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AppBackend.init(this)
        enableEdgeToEdge()
        setContent {
            var appearance by remember { mutableStateOf(Appearance.load(this)) }
            val dark = appearance == Appearance.Dark || (appearance == Appearance.System && isSystemInDarkTheme())
            LaunchedEffect(dark) {
                val bars = if (dark) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                else SystemBarStyle.light(android.graphics.Color.TRANSPARENT, 0x8019191B.toInt())
                enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
            }
            val colors = if (dark) darkRustTierColors
            else lightColorScheme(primary = Color(0xFFA52D1D), onPrimary = Color(0xFFFFF9F6), background = Color(0xFFFBFAF8))
            MaterialTheme(colorScheme = colors) {
                RustTierApp(appearance, { choice ->
                    choice.save(this)
                    appearance = choice
                }) { showPeers ->
                    peerPage = showPeers
                    AppBackend.onForegroundChanged(this, visible, peerPage)
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        visible = true
        AppBackend.onForegroundChanged(this, true, peerPage)
    }

    override fun onStop() {
        visible = false
        AppBackend.onForegroundChanged(this, false, false)
        super.onStop()
    }
}

@Composable
private fun RustTierApp(appearance: Appearance, changeAppearance: (Appearance) -> Unit, onPeerPage: (Boolean) -> Unit) {
    val context = LocalContext.current
    val list by AppBackend.profilesFlow(context).collectAsState()
    val connection by AppBackend.connection.collectAsState()
    var tab by rememberSaveable { mutableIntStateOf(0) }
    LaunchedEffect(tab) { onPeerPage(tab == 1 || tab == 2) }
    var selected by rememberSaveable { mutableStateOf<String?>(null) }
    var showAdd by rememberSaveable { mutableStateOf(false) }
    var showPerAppProxy by rememberSaveable { mutableStateOf(false) }
    var pendingConsent by rememberSaveable { mutableStateOf<ArrayList<String>?>(null) }
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    val startVpn: (Set<String>) -> Unit = { ids ->
        AppBackend.configureNetworks(context, ids)
        if (AppBackend.requiresVpnConsent && ids.isNotEmpty() && Build.VERSION.SDK_INT >= 33 &&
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
        val ids = pendingConsent
        pendingConsent = null
        if (result.resultCode == Activity.RESULT_OK && ids != null) {
            startVpn(ids.toSet())
        }
    }
    val configure: (Set<String>) -> Unit = { ids ->
        val request = AppBackend.prepareConsent(context, ids)
        if (request == null) startVpn(ids)
        else {
            pendingConsent = ArrayList(ids)
            consent.launch(request)
        }
    }
    val active = connection.selectedProfiles
    val canChangeVpn = pendingConsent == null && connection.status != "DISCONNECTING"
    val changeVpn: (String, Boolean) -> Unit = { id, checked ->
        val current = AppBackend.connection.value.selectedProfiles
        if (canChangeVpn && checked != (id in current)) {
            configure(if (checked) current + id else current - id)
        }
    }
    val selectedProfile = list.firstOrNull { it.id == selected }
    val inNetworkDetails = tab == 0 && selectedProfile != null
    var moonNavigation by rememberSaveable(stateSaver = MoonNavigation.Saver) { mutableStateOf(MoonNavigation()) }
    val currentMoonNavigation = moonNavigation
    val inMoonDetails = tab == 1 && currentMoonNavigation.world != null
    val backLabel = when {
        inMoonDetails && currentMoonNavigation.url != null -> R.string.back_moon_endpoint
        inMoonDetails -> R.string.back_moon
        inNetworkDetails -> R.string.back_networks
        else -> null
    }
    val returnToNetworks: () -> Unit = {
        selected = null
        tab = 0
    }
    val canReturnToNetworks = tab != 0 || inNetworkDetails
    val goBack: () -> Unit = {
        if (inMoonDetails) moonNavigation = moonNavigation.parent() else returnToNetworks()
    }
    BackHandler(enabled = canReturnToNetworks && !(tab == 3 && showPerAppProxy), onBack = goBack)

    if (tab == 3 && showPerAppProxy) {
        PerAppProxyScreen(onBack = { showPerAppProxy = false })
        return
    }

    Scaffold(
        topBar = {
            Column(Modifier.statusBarsPadding()) {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Image(painterResource(R.drawable.ic_rusttier), null, Modifier.size(40.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge)
                        ConnectionBadge(connection)
                    }
                }
                AppTabs(tab, { next ->
                    if (next != 1) moonNavigation = MoonNavigation()
                    if (next != 3) showPerAppProxy = false
                    tab = next
                }, backLabel, goBack.takeIf { canReturnToNetworks })
            }
        },
    ) { inset ->
        when (tab) {
            0 -> {
                val profile = selectedProfile
                if (profile != null) {
                    NetworkDetails(
                        profile = profile,
                        live = connection.profiles[profile.id],
                        vpnActive = profile.id in active,
                        canChangeVpn = canChangeVpn,
                        changeVpn = { changeVpn(profile.id, it) },
                        update = { AppBackend.saveProfile(context, it, it.id in active) },
                        remove = {
                            AppBackend.removeProfile(context, profile.id, profile.id in active)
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
                        if (list.size > 1) item {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilledTonalButton(
                                    onClick = { configure(list.mapTo(HashSet(), Profile::id)) },
                                    enabled = canChangeVpn && list.any { it.id !in active },
                                ) { Text(stringResource(R.string.enable_all_networks)) }
                                OutlinedButton(
                                    onClick = { configure(emptySet()) },
                                    enabled = canChangeVpn && active.isNotEmpty(),
                                ) { Text(stringResource(R.string.disable_all_networks)) }
                            }
                        }
                        if (list.isEmpty()) item { Text(stringResource(R.string.empty_networks)) }
                        items(list, key = Profile::id) { profile ->
                            Card(onClick = { selected = profile.id }, modifier = Modifier.fillMaxWidth()) {
                                val live = connection.profiles[profile.id]
                                val title = profile.title.ifBlank { live?.networkName ?: profile.id }
                                Row(
                                    Modifier.fillMaxWidth().padding(16.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text(title, style = MaterialTheme.typography.titleMedium)
                                        if (title != profile.id) {
                                            Text(profile.id, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                                        }
                                        ConnectionBadge(live ?: ConnectionState())
                                    }
                                    val label = stringResource(R.string.profile_vpn_connection, title)
                                    Switch(
                                        checked = profile.id in active,
                                        enabled = canChangeVpn,
                                        onCheckedChange = { changeVpn(profile.id, it) },
                                        modifier = Modifier.semantics { contentDescription = label },
                                    )
                                }
                            }
                        }
                    }
                }
            }
            1 -> Peers(connection, Modifier.padding(inset), moonNavigation) { moonNavigation = it }
            2 -> Diagnostics(connection, Modifier.padding(inset))
            3 -> SettingsScreen(
                appearance,
                changeAppearance,
                openMoons = { tab = 1 },
                openPerAppProxy = { showPerAppProxy = true },
                modifier = Modifier.padding(inset),
            )
        }
    }
    if (showAdd) {
        AddNetwork(
            existing = list.mapTo(HashSet(), Profile::id),
            dismiss = { showAdd = false },
            save = {
                AppBackend.saveProfile(context, it, isActive = false)
                selected = it.id
                showAdd = false
            },
        )
    }
}

private val navigationTabs = listOf(
    R.string.networks to R.drawable.ic_tab_network,
    R.string.peers to R.drawable.ic_tab_peers,
    R.string.diagnostics to R.drawable.ic_tab_diagnostics,
    R.string.settings_title to R.drawable.ic_tab_settings,
)

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
private fun AppTabs(selected: Int, selectTab: (Int) -> Unit, backLabel: Int?, backToNetworks: (() -> Unit)?) {
    val leadingIcon = painterResource(if (backLabel != null) R.drawable.ic_back_networks else R.drawable.ic_network_home)
    val leadingSlot = Modifier.size(48.dp)
    val leadingTint = MaterialTheme.colorScheme.primary
    Row(
        Modifier.fillMaxWidth().background(TabRowDefaults.primaryContainerColor),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (backToNetworks != null) {
            val destinationLabel = backLabel ?: R.string.network_home
            val description = stringResource(destinationLabel)
            // A different destination is a different action, even in the same slot.
            key(destinationLabel) {
                IconButton(
                    onClick = backToNetworks,
                    modifier = leadingSlot.semantics { contentDescription = description },
                ) {
                    Icon(leadingIcon, contentDescription = null, tint = leadingTint)
                }
            }
        } else {
            Box(leadingSlot, contentAlignment = Alignment.Center) {
                Icon(leadingIcon, contentDescription = null, tint = leadingTint)
            }
        }
        BoxWithConstraints(Modifier.weight(1f)) {
            val configuration = LocalConfiguration.current
            val requiredWidth = if (configuration.locales[0].language == "zh") 320 else 380
            val compact = maxWidth.value / configuration.fontScale < requiredWidth
            val tabWidth = maxWidth / navigationTabs.size
            val indicatorInset = minOf(16.dp, tabWidth / 4)
            val indicatorWidth = tabWidth - indicatorInset * 2
            PrimaryTabRow(
                selectedTabIndex = selected,
                divider = {},
                indicator = {
                    Box(
                        Modifier.tabIndicatorOffset(selected, matchContentSize = false),
                        contentAlignment = Alignment.Center,
                    ) {
                        TabRowDefaults.PrimaryIndicator(width = indicatorWidth)
                    }
                },
            ) {
                navigationTabs.forEachIndexed { index, (label, icon) ->
                    Tab(selected = selected == index, onClick = { selectTab(index) }) {
                        val content: @Composable () -> Unit = {
                            Icon(painterResource(icon), contentDescription = null, modifier = Modifier.size(16.dp))
                            Text(stringResource(label), maxLines = 1, overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.labelMedium)
                        }
                        val padding = Modifier.padding(vertical = 10.dp, horizontal = 2.dp)
                        if (compact) {
                            Column(padding, horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(3.dp), content = { content() })
                        } else {
                            Row(padding, verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp), content = { content() })
                        }
                    }
                }
            }
        }
    }
    HorizontalDivider()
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
private fun Peers(
    connection: ConnectionState, modifier: Modifier,
    moonNavigation: MoonNavigation, navigate: (MoonNavigation) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val context = LocalContext.current
    val names = remember { PeerNames.get(context) }
    val nameSettings by names.view.collectAsState()
    val speedCapabilities by PeerSpeedCapabilities.view.collectAsState()
    var aliasPeer by rememberSaveable { mutableStateOf<String?>(null) }
    var addressPeer by rememberSaveable { mutableStateOf<String?>(null) }
    var speedPeer by rememberSaveable { mutableStateOf<String?>(null) }
    MoonPeerList(connection, modifier, moonNavigation, navigate) {
        if (connection.peers.isEmpty()) item {
            Text(stringResource(R.string.no_peers), Modifier.padding(vertical = 10.dp), color = colors.onSurfaceVariant)
        }
        items(connection.peers, key = Peer::id) { peer ->
            val sharedNetworks = speedNetworks(peer, connection)
            val speedSupported = sharedNetworks.any { entry ->
                entry.profileId?.let { speedCapabilities[SpeedSupportTarget(peer.id, it)]?.supports(moon = false) } == true
            }
            val roleTone = when (peer.role.lowercase()) {
                "planet" -> StatusTone.Planet
                "moon" -> StatusTone.Moon
                else -> StatusTone.Neutral
            }
            Card(
                Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = colors.surfaceContainerLow),
            ) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Row(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            peer.name?.let { name ->
                                Text(name, Modifier.weight(1f, fill = false),
                                    style = MaterialTheme.typography.titleSmall,
                                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            Text(peer.id, fontFamily = FontFamily.Monospace,
                                style = if (peer.name == null) MaterialTheme.typography.titleSmall
                                    else MaterialTheme.typography.labelSmall,
                                color = if (peer.name == null) colors.onSurface else colors.onSurfaceVariant)
                        }
                        StatusBadge(peer.role, roleTone)
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        StatusBadge(
                            stringResource(if (peer.direct) R.string.path_direct else R.string.path_unknown),
                            if (peer.direct) StatusTone.Positive else StatusTone.Warning,
                        )
                        peer.latency?.let {
                            Text(stringResource(R.string.latency, it), style = MaterialTheme.typography.bodySmall,
                                color = colors.onSurfaceVariant)
                        }
                        androidx.compose.foundation.layout.Spacer(Modifier.weight(1f))
                        TextButton(onClick = { aliasPeer = peer.id }) { Text(stringResource(R.string.edit_peer_alias)) }
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.weight(1f)) {
                            val readable = stringResource(R.string.peer_ips)
                            val entry = peer.networkIps.firstOrNull()
                            if (entry == null) {
                                if (!peer.role.equals("planet", ignoreCase = true) &&
                                    connection.profiles.values.any { it.status == "OK" }
                                ) {
                                    TextButton(onClick = { addressPeer = peer.id }) {
                                        Text(stringResource(R.string.peer_ips_lookup))
                                    }
                                }
                            } else {
                                val chipColor = if (colors.surface.luminance() < 0.5f) {
                                    Color(0xFF233A50)
                                } else {
                                    Color(0xFFC9DDF1)
                                }
                                Surface(onClick = { addressPeer = peer.id },
                                    modifier = Modifier.semantics { contentDescription = "$readable · ${entry.address}" },
                                    shape = MaterialTheme.shapes.small, color = chipColor) {
                                    Row(Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text(entry.address, Modifier.weight(1f, fill = false),
                                            style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace,
                                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        if (peer.networkIps.size > 1) Text("⋯", style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                            }
                        }
                        if (!speedSupported && sharedNetworks.isNotEmpty()) {
                            TextButton(onClick = { speedPeer = peer.id }) {
                                Text(stringResource(R.string.peer_speed_support_check))
                            }
                        }
                        TextButton(onClick = { speedPeer = peer.id }, enabled = speedSupported) {
                            Text(stringResource(R.string.peer_speed_test))
                        }
                    }
                }
            }
        }
    }
    connection.peers.firstOrNull { it.id == speedPeer }?.let { peer ->
        SpeedTestDialog(peer.id, peer.name, speedNetworks(peer, connection)) { speedPeer = null }
    }
    aliasPeer?.let { id ->
        PeerNameDialog(id, nameSettings.peerAliases[id], dismiss = { aliasPeer = null }) { name ->
            names.save(id, name)
            aliasPeer = null
        }
    }
    connection.peers.firstOrNull { it.id == addressPeer }?.let { peer ->
        val active = connection.profiles.values.filter { it.status == "OK" }
        val single = active.singleOrNull()?.profileId
        LaunchedEffect(peer.id, single) {
            if (peer.networkIps.isEmpty() && single != null) AppBackend.requestPeerIps(context, peer.id, single)
        }
        AlertDialog(
            onDismissRequest = { addressPeer = null },
            title = { Text(stringResource(R.string.peer_ips)) },
            text = {
                Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(peer.id, fontFamily = FontFamily.Monospace)
                    if (peer.networkIps.isEmpty()) {
                        Text(stringResource(R.string.peer_ips_unknown), color = colors.onSurfaceVariant)
                    }
                    peer.networkIps.groupBy(PeerIp::networkId).forEach { (network, addresses) ->
                        HorizontalDivider()
                        Text(network, fontFamily = FontFamily.Monospace, color = colors.onSurfaceVariant)
                        addresses.forEach { Text(it.address, fontFamily = FontFamily.Monospace) }
                    }
                    active.forEach { network ->
                        network.profileId?.let { id ->
                            val name = network.networkName?.takeIf(String::isNotBlank) ?: id
                            TextButton(onClick = { AppBackend.requestPeerIps(context, peer.id, id) }) {
                                Text(stringResource(R.string.peer_ips_lookup_on, name))
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { addressPeer = null }) { Text(stringResource(android.R.string.ok)) } },
        )
    }
}

@Composable
private fun Diagnostics(connection: ConnectionState, modifier: Modifier) {
    val context = LocalContext.current
    val clipboardLabel = stringResource(R.string.diagnostics)
    val colors = MaterialTheme.colorScheme
    LazyColumn(
        modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.diagnostics), Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                ConnectionBadge(connection)
            }
        }
        if (connection.nodeId != null || connection.selectedProfiles.isNotEmpty() || connection.addresses.isNotEmpty()) {
            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        connection.nodeId?.let { DiagnosticValue(R.string.node_id, it) }
                        connection.selectedProfiles.sorted().forEach { DiagnosticValue(R.string.network_id, it) }
                        if (connection.addresses.isNotEmpty()) {
                            HorizontalDivider(color = colors.outlineVariant)
                            DiagnosticValue(R.string.vpn_addresses, connection.addresses.joinToString("\n"))
                        }
                    }
                }
            }
        }
        connection.error?.let { error -> item { Text(error, color = colors.error) } }
        item {
            FilledTonalButton(onClick = {
                val report = JSONObject()
                    .put("nodeId", connection.nodeId)
                    .put("networkId", connection.selectedProfiles.singleOrNull())
                    .put("networkIds", JSONArray(connection.selectedProfiles.sorted()))
                    .put("status", connection.status)
                    .put("online", connection.online)
                    .put("addresses", JSONArray(connection.addresses))
                    .put("peerCount", connection.peers.size.takeIf { connection.peersObserved })
                    .toString(2)
                context.getSystemService(ClipboardManager::class.java)
                    .setPrimaryClip(ClipData.newPlainText(clipboardLabel, report))
            }) { Text(stringResource(R.string.copy_diagnostics)) }
        }
    }
}

@Composable
private fun DiagnosticValue(label: Int, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            stringResource(label), Modifier.weight(0.9f),
            color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
        )
        Text(
            value, Modifier.weight(1.6f), fontFamily = FontFamily.Monospace,
            textAlign = TextAlign.End, style = MaterialTheme.typography.bodySmall,
        )
    }
}
