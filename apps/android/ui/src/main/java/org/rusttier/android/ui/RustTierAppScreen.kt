// Unified top-level Compose UI for standalone RustTier apps and embedding hosts.
package org.rusttier.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRowDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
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
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

private val navigationTabs = listOf(
    R.string.rusttier_networks to R.drawable.ic_rusttier_tab_network,
    R.string.rusttier_peers to R.drawable.ic_rusttier_tab_peers,
    R.string.rusttier_diagnostics to R.drawable.ic_rusttier_tab_diagnostics,
    R.string.rusttier_settings_title to R.drawable.ic_rusttier_tab_settings,
)

@Composable
fun RustTierAppScreen(
    host: RustTierHost,
    modifier: Modifier = Modifier,
    title: String? = null,
    showBrandHeader: Boolean = true,
    applyStatusBarsPadding: Boolean = true,
    handleTopLevelTabBack: Boolean = true,
    appearance: RustTierAppearance = RustTierAppearance.System,
    onAppearanceChange: (RustTierAppearance) -> Unit = {},
    onPeerPageChanged: (Boolean) -> Unit = {},
    settingsHeader: (@Composable () -> Unit)? = null,
    preferencesPrefix: String = "",
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val capabilities = host.capabilities
    val list by host.profiles.collectAsState()
    val connection by host.connection.collectAsState()
    val routeReviewHost = host.routeReview
    val pendingReview = routeReviewHost?.review?.collectAsState()?.value

    var tab by rememberSaveable { mutableIntStateOf(0) }
    LaunchedEffect(tab) { onPeerPageChanged(tab == 1 || tab == 2) }
    var selected by rememberSaveable { mutableStateOf<String?>(null) }
    var removeFailedRevision by rememberSaveable(host, selected) { mutableStateOf<String?>(null) }
    var removing by remember(host) { mutableStateOf<Profile?>(null) }
    var showAdd by rememberSaveable { mutableStateOf(false) }
    var showPerAppProxy by rememberSaveable { mutableStateOf(false) }
    var showPortForwarding by rememberSaveable { mutableStateOf(false) }
    val selection = rememberNetworkSelection(host, connection, list, preferencesPrefix)
    val configure = selection.configure
    val active = connection.selectedProfiles
    val canChangeVpn = !selection.pending && connection.status != "DISCONNECTING"
    val changeVpn: (String, Boolean) -> Unit = { id, checked ->
        val current = host.connection.value.selectedProfiles
        if (canChangeVpn && checked != (id in current)) {
            val next = when {
                !checked -> current - id
                capabilities.supportsMultiNetwork -> current + id
                else -> setOf(id)
            }
            configure(next)
        }
    }
    val selectedProfile = list.firstOrNull { it.id == selected }
    val inNetworkDetails = tab == 0 && selectedProfile != null
    var moonNavigation by rememberSaveable(stateSaver = MoonNavigation.Saver) { mutableStateOf(MoonNavigation()) }
    val currentMoonNavigation = moonNavigation
    val inMoonDetails = tab == 1 && currentMoonNavigation.world != null
    val backLabel = when {
        inMoonDetails && currentMoonNavigation.url != null -> R.string.rusttier_back_moon_endpoint
        inMoonDetails -> R.string.rusttier_back_moon
        inNetworkDetails -> R.string.rusttier_back_networks
        else -> null
    }
    val returnToNetworks: () -> Unit = {
        selected = null
        tab = 0
    }
    val inSubPage = tab == 3 && (showPerAppProxy || showPortForwarding)
    val canNavigateBackInside = inNetworkDetails || inMoonDetails
    val canReturnToNetworks = (handleTopLevelTabBack && tab != 0) || inNetworkDetails
    val goBack: () -> Unit = {
        if (inMoonDetails) moonNavigation = moonNavigation.parent() else returnToNetworks()
    }
    BackHandler(enabled = !inSubPage && (canNavigateBackInside || canReturnToNetworks), onBack = goBack)

    val perAppHost = host.perApp
    if (tab == 3 && showPerAppProxy && perAppHost != null) {
        RustTierPerAppRoute(host = perAppHost, onBack = { showPerAppProxy = false }, modifier = modifier)
        return
    }
    val portForwardHost = host.portForwarding
    if (tab == 3 && showPortForwarding && portForwardHost != null) {
        RustTierPortForwardingRoute(host = portForwardHost, onBack = { showPortForwarding = false }, modifier = modifier)
        return
    }

    val resolvedTitle = title ?: stringResource(R.string.rusttier_default_title)
    Scaffold(
        modifier = modifier,
        containerColor = RustTierTheme.colorScheme.background,
        topBar = {
            Column(if (applyStatusBarsPadding) Modifier.statusBarsPadding() else Modifier) {
                if (showBrandHeader) {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Image(painterResource(R.drawable.ic_rusttier_brand), null, Modifier.size(40.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(resolvedTitle, style = MaterialTheme.typography.titleLarge)
                            ConnectionBadge(connection, copyStyle = capabilities.copyStyle)
                        }
                    }
                }
                val issue = selection.issue ?: connection.error?.takeIf {
                    capabilities.requiresVpnConsent && connection.status == "ERROR"
                }
                if (issue != null) Text(
                    issue,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = RustTierTheme.colorScheme.error,
                )
                AppTabs(
                    selected = tab,
                    selectTab = { next ->
                        if (next != 1) moonNavigation = MoonNavigation()
                        if (next != 3) {
                            showPerAppProxy = false
                            showPortForwarding = false
                        }
                        tab = next
                    },
                    backLabel = backLabel,
                    backToNetworks = goBack.takeIf { canNavigateBackInside || canReturnToNetworks },
                )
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
                        capabilities = capabilities,
                        changeVpn = { changeVpn(profile.id, it) },
                        update = { host.saveProfile(it, it.id in active) },
                        removePending = removing != null,
                        remove = { confirmed ->
                            scope.launch {
                                if (removing != null) return@launch
                                removing = confirmed
                                removeFailedRevision = null
                                try {
                                    val ok = confirmed in host.profiles.value &&
                                        host.removeProfile(confirmed, confirmed.id in host.connection.value.selectedProfiles)
                                    // A late completion must not dismiss another network's details.
                                    if (selected == confirmed.id) {
                                        if (!ok) {
                                            // Display the conflict on the current entry, never a later re-add.
                                            removeFailedRevision = host.profiles.value.firstOrNull { it.id == confirmed.id }?.revision
                                        } else if (host.profiles.value.none { it.id == confirmed.id && it != confirmed }) {
                                            selected = null
                                        }
                                    }
                                } finally {
                                    removing = null
                                }
                            }
                        },
                        openAuthUrl = { url -> host.openAuthUrl(context, url) },
                        removeFailed = removeFailedRevision != null && removeFailedRevision == profile.revision,
                        modifier = Modifier.padding(inset),
                    )
                } else {
                    LazyColumn(
                        Modifier.padding(inset).fillMaxSize().padding(horizontal = 20.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        item {
                            Button(onClick = { showAdd = true }, modifier = Modifier.padding(top = 16.dp)) {
                                Text(stringResource(R.string.rusttier_add_network))
                            }
                        }
                        if (capabilities.supportsMultiNetwork && list.size > 1) item {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilledTonalButton(
                                    onClick = { configure(list.mapTo(HashSet(), Profile::id)) },
                                    enabled = canChangeVpn && list.any { it.id !in active },
                                ) { Text(stringResource(R.string.rusttier_enable_all_networks)) }
                                OutlinedButton(
                                    onClick = { configure(emptySet()) },
                                    enabled = canChangeVpn && active.isNotEmpty(),
                                ) { Text(stringResource(R.string.rusttier_disable_all_networks)) }
                            }
                        }
                        if (list.isEmpty()) item { Text(stringResource(R.string.rusttier_empty_networks)) }
                        items(list, key = Profile::id) { profile ->
                            Card(
                                onClick = {
                                    selected = profile.id
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                val live = connection.profiles[profile.id]
                                val cardTitle = profile.title.ifBlank { live?.networkName ?: profile.id }
                                Row(
                                    Modifier.fillMaxWidth().padding(16.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text(cardTitle, style = MaterialTheme.typography.titleMedium)
                                        if (cardTitle != profile.id) {
                                            Text(profile.id, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                                        }
                                        ConnectionBadge(live ?: ConnectionState(), copyStyle = capabilities.copyStyle)
                                    }
                                    val labelRes = when (capabilities.copyStyle) {
                                        RustTierCopyStyle.Daemon -> R.string.rusttier_profile_connection_daemon
                                        RustTierCopyStyle.Hosted -> R.string.rusttier_profile_connection_hosted
                                        RustTierCopyStyle.Vpn -> R.string.rusttier_profile_connection_vpn
                                    }
                                    val label = stringResource(labelRes, cardTitle)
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
            1 -> Peers(host, connection, Modifier.padding(inset), moonNavigation) { moonNavigation = it }
            2 -> Diagnostics(connection, capabilities, Modifier.padding(inset))
            3 -> SettingsScreen(
                host = host,
                appearance = appearance,
                changeAppearance = onAppearanceChange,
                openMoons = { tab = 1 },
                openPerAppProxy = { showPerAppProxy = true },
                openPortForwarding = { showPortForwarding = true },
                modifier = Modifier.padding(inset),
                settingsHeader = settingsHeader,
            )
        }
    }

    if (showAdd) {
        AddNetwork(
            existing = list.mapTo(HashSet(), Profile::id),
            dismiss = { showAdd = false },
            save = {
                host.saveProfile(it, isActive = false)
                selected = it.id
                showAdd = false
            },
        )
    }

    if (routeReviewHost != null && pendingReview != null) {
        RouteReviewDialog(
            state = pendingReview,
            onConfirm = { scope.launch { routeReviewHost.confirm() } },
            onRetry = { scope.launch { routeReviewHost.retry() } },
            onCancel = routeReviewHost::cancel,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppTabs(
    selected: Int,
    selectTab: (Int) -> Unit,
    backLabel: Int?,
    backToNetworks: (() -> Unit)?,
) {
    val leadingIcon = painterResource(
        if (backLabel != null) R.drawable.ic_rusttier_back_networks else R.drawable.ic_rusttier_network_home,
    )
    val leadingSlot = Modifier.size(48.dp)
    val leadingTint = RustTierTheme.colorScheme.primary
    Row(
        Modifier.fillMaxWidth().background(TabRowDefaults.primaryContainerColor),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (backToNetworks != null) {
            val destinationLabel = backLabel ?: R.string.rusttier_network_home
            val description = stringResource(destinationLabel)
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
                            Text(
                                stringResource(label),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.labelMedium,
                            )
                        }
                        val padding = Modifier.padding(vertical = 10.dp, horizontal = 2.dp)
                        if (compact) {
                            Column(
                                padding,
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(3.dp),
                                content = { content() },
                            )
                        } else {
                            Row(
                                padding,
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                                content = { content() },
                            )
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
        title = { Text(stringResource(R.string.rusttier_add_network)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = id,
                    onValueChange = { id = it.take(40) },
                    singleLine = true,
                    label = { Text(stringResource(R.string.rusttier_network_id)) },
                    supportingText = {
                        Text(
                            stringResource(
                                if (normalized in existing) R.string.rusttier_duplicate_network
                                else R.string.rusttier_network_id_hint,
                            ),
                        )
                    },
                )
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it.take(80) },
                    singleLine = true,
                    label = { Text(stringResource(R.string.rusttier_local_label)) },
                )
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.rusttier_cancel)) } },
        confirmButton = {
            Button(
                enabled = Profile.validId(normalized) && normalized !in existing,
                onClick = { save(Profile(normalized, title.trim())) },
            ) { Text(stringResource(R.string.rusttier_save)) }
        },
    )
}

@Composable
private fun Peers(
    host: RustTierHost,
    connection: ConnectionState,
    modifier: Modifier,
    moonNavigation: MoonNavigation,
    navigate: (MoonNavigation) -> Unit,
) {
    val colors = RustTierTheme.colorScheme
    val nameSettings by host.peerNames.collectAsState()
    val speedCapabilities by host.speedSupport.collectAsState()
    val speedTestState by host.speedTestState.collectAsState()
    val observation = connection.observePeerAge(host.capabilities.supportsPeerObservation)
    val supportsSpeedTest = host.capabilities.supportsPeerSpeedTest && observation.supportsSpeedTest
    val supportsIpRequest = host.capabilities.supportsPeerIpRequest && observation.supportsIpRequest
    val activeNetworks = connection.profiles.values.filter { it.status == "OK" && it.profileId != null }
    var aliasPeer by rememberSaveable { mutableStateOf<String?>(null) }
    var addressPeer by rememberSaveable { mutableStateOf<String?>(null) }
    var speedPeer by rememberSaveable { mutableStateOf<String?>(null) }

    MoonPeerList(host, connection, modifier, moonNavigation, navigate) {
        item { PeerObservationLabel(observation) }
        if (!host.capabilities.supportsPeerObservation) return@MoonPeerList
        if (connection.peers.isNotEmpty() && (!supportsSpeedTest || !supportsIpRequest)) item {
            Column {
                if (!supportsSpeedTest) Text(stringResource(R.string.rusttier_peer_speed_unsupported), style = MaterialTheme.typography.bodySmall)
                if (!supportsIpRequest) Text(stringResource(R.string.rusttier_peer_ips_disabled), style = MaterialTheme.typography.bodySmall)
            }
        }
        items(connection.peers, key = Peer::id) { peer ->
            val sharedNetworks = speedNetworks(peer, connection)
            val availability = peer.speedAvailability(host.capabilities, observation, sharedNetworks)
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
                Column(
                    Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            Modifier.weight(1f),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            peer.name?.let { name ->
                                PeerNameBadge(
                                    name = name,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                            }
                            Text(
                                text = peer.id,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.titleSmall,
                                color = colors.onSurface,
                                maxLines = 1,
                                softWrap = false,
                            )
                        }
                        StatusBadge(peer.role, roleTone)
                    }
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        StatusBadge(
                            stringResource(if (peer.direct) R.string.rusttier_path_direct else R.string.rusttier_path_unknown),
                            if (peer.direct) StatusTone.Positive else StatusTone.Warning,
                        )
                        peer.latency?.let {
                            Text(
                                stringResource(R.string.rusttier_latency, it),
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.weight(1f))
                        TextButton(onClick = { aliasPeer = peer.id }) { Text(stringResource(R.string.rusttier_edit_peer_alias)) }
                    }
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(Modifier.weight(1f)) {
                            val readable = stringResource(R.string.rusttier_peer_ips)
                            val entry = peer.networkIps.firstOrNull()
                            if (entry == null) {
                                if (supportsIpRequest && observation.current &&
                                    !peer.role.equals("planet", ignoreCase = true) && activeNetworks.isNotEmpty()
                                ) {
                                    TextButton(onClick = { addressPeer = peer.id }) {
                                        Text(stringResource(R.string.rusttier_peer_ips_lookup))
                                    }
                                }
                            } else {
                                val chipColor = RustTierTheme.colors.peerIpChipContainer
                                Surface(
                                    onClick = { addressPeer = peer.id },
                                    modifier = Modifier.semantics { contentDescription = "$readable · ${entry.address}" },
                                    shape = MaterialTheme.shapes.small,
                                    color = chipColor,
                                ) {
                                    Row(
                                        Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Text(
                                            entry.address,
                                            Modifier.weight(1f, fill = false),
                                            style = MaterialTheme.typography.bodySmall,
                                            fontFamily = FontFamily.Monospace,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        if (peer.networkIps.size > 1) Text("⋯", style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                            }
                        }
                        if (availability == PeerSpeedAvailability.Available) {
                            if (!speedSupported) {
                                TextButton(onClick = { speedPeer = peer.id }) {
                                    Text(stringResource(R.string.rusttier_peer_speed_support_check))
                                }
                            }
                            TextButton(onClick = { speedPeer = peer.id }, enabled = speedSupported) {
                                Text(stringResource(R.string.rusttier_peer_speed_test))
                            }
                        } else if (supportsSpeedTest && observation.current) {
                            Text(
                                stringResource(if (availability == PeerSpeedAvailability.Planet)
                                    R.string.rusttier_peer_speed_planet else R.string.rusttier_peer_speed_no_network),
                                color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        }
    }
    if (supportsSpeedTest && observation.current) {
        connection.peers.firstOrNull { it.id == speedPeer }?.let { peer ->
            SpeedTestDialog(
                peerId = peer.id,
                peerName = peer.name,
                networks = speedNetworks(peer, connection),
                activeState = speedTestState,
                supportMap = speedCapabilities,
                onCheckSupport = host::checkPeerSpeedSupport,
                onCancelSupport = host::cancelPeerSpeedSupport,
                onStartTest = host::startPeerSpeedTest,
                onCancelTest = host::cancelPeerSpeedTest,
                onClearTest = host::clearPeerSpeedTest,
                captureSpeedSequence = host.capabilities.captureSpeedSequence,
                sequenceFile = host::speedSequenceFile,
                dismiss = { speedPeer = null },
            )
        }
    }
    aliasPeer?.let { id ->
        PeerNameDialog(id, nameSettings.peerAliases[id], dismiss = { aliasPeer = null }) { name ->
            host.savePeerName(id, name)
            aliasPeer = null
        }
    }
    connection.peers.firstOrNull { it.id == addressPeer }?.let { peer ->
        AlertDialog(
            onDismissRequest = { addressPeer = null },
            title = { Text(stringResource(R.string.rusttier_peer_ips)) },
            text = {
                Column(
                    Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(peer.id, fontFamily = FontFamily.Monospace)
                    if (peer.networkIps.isEmpty()) {
                        Text(stringResource(R.string.rusttier_peer_ips_unknown), color = colors.onSurfaceVariant)
                    }
                    peer.networkIps.groupBy(PeerIp::networkId).forEach { (network, addresses) ->
                        HorizontalDivider()
                        Text(network, fontFamily = FontFamily.Monospace, color = colors.onSurfaceVariant)
                        addresses.forEach { Text(it.address, fontFamily = FontFamily.Monospace) }
                    }
                    if (observation.current && !peer.role.equals("planet", true)) {
                        PeerIpRequests(host, peer, activeNetworks, supportsIpRequest)
                    }
                }
            },
            confirmButton = { TextButton(onClick = { addressPeer = null }) { Text(stringResource(android.R.string.ok)) } },
        )
    }
}

@Composable
private fun Diagnostics(
    connection: ConnectionState,
    capabilities: RustTierHostCapabilities,
    modifier: Modifier,
) {
    val copyStyle = capabilities.copyStyle
    val observation = connection.observePeerAge(capabilities.supportsPeerObservation)
    val context = LocalContext.current
    val clipboardLabel = stringResource(R.string.rusttier_diagnostics)
    val colors = RustTierTheme.colorScheme
    LazyColumn(
        modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.rusttier_diagnostics), Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                ConnectionBadge(connection, copyStyle = copyStyle)
            }
        }
        if (connection.nodeId != null || connection.selectedProfiles.isNotEmpty() || connection.addresses.isNotEmpty()) {
            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        connection.nodeId?.let { DiagnosticValue(R.string.rusttier_node_id, it) }
                        connection.selectedProfiles.sorted().forEach { DiagnosticValue(R.string.rusttier_network_id, it) }
                        if (connection.addresses.isNotEmpty()) {
                            HorizontalDivider(color = colors.outlineVariant)
                            DiagnosticValue(
                                if (copyStyle == RustTierCopyStyle.Daemon) R.string.rusttier_addresses_daemon
                                else R.string.rusttier_addresses_vpn,
                                connection.addresses.joinToString("\n"),
                            )
                        }
                    }
                }
            }
        }
        item { PeerObservationLabel(observation) }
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
                    .put("peerObservation", observation.status.name)
                    .put("peersUpdatedAtMillis", observation.updatedAtMillis)
                    .put("peerCount", connection.peers.size.takeIf { observation.current })
                    .toString(2)
                copySensitiveText(context, clipboardLabel, report)
            }) { Text(stringResource(R.string.rusttier_copy_diagnostics)) }
        }
    }
}

@Composable
private fun DiagnosticValue(label: Int, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            stringResource(label),
            Modifier.weight(0.9f),
            color = RustTierTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            value,
            Modifier.weight(1.6f),
            fontFamily = FontFamily.Monospace,
            textAlign = TextAlign.End,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}
