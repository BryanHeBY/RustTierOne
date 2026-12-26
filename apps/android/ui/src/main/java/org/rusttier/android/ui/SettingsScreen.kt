// Present host-aware RustTier settings driven entirely by RustTierHost capabilities and hooks.
package org.rusttier.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch

@Composable
internal fun SettingsScreen(
    host: RustTierHost,
    appearance: RustTierAppearance,
    changeAppearance: (RustTierAppearance) -> Unit,
    openMoons: () -> Unit,
    openPerAppProxy: () -> Unit,
    openPortForwarding: () -> Unit,
    modifier: Modifier = Modifier,
    settingsHeader: (@Composable () -> Unit)? = null,
) {
    val scope = rememberCoroutineScope()
    val scheme = RustTierTheme.colorScheme
    val capabilities = host.capabilities
    val nameSettings by host.peerNames.collectAsState()
    val speedResponder by host.speedResponder.collectAsState()
    val perAppHost = host.perApp
    val portForwardHost = host.portForwarding
    val startOnBootHost = host.startOnBoot
    var editName by rememberSaveable { mutableStateOf(false) }

    LazyColumn(
        modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(vertical = 12.dp),
    ) {
        item { Text(stringResource(R.string.rusttier_settings_title), style = MaterialTheme.typography.headlineSmall) }
        if (settingsHeader != null) {
            item { settingsHeader() }
        }
        if (capabilities.showAppearanceSetting) {
            item {
                Text(stringResource(R.string.rusttier_appearance), style = MaterialTheme.typography.titleMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    RustTierAppearance.entries.forEach { mode ->
                        val labelRes = when (mode) {
                            RustTierAppearance.System -> R.string.rusttier_theme_system
                            RustTierAppearance.Light -> R.string.rusttier_theme_light
                            RustTierAppearance.Dark -> R.string.rusttier_theme_dark
                        }
                        FilterChip(
                            selected = appearance == mode,
                            onClick = { changeAppearance(mode) },
                            label = { Text(stringResource(labelRes)) },
                        )
                    }
                }
            }
        }
        if (startOnBootHost != null) {
            item {
                val bootState by startOnBootHost.state.collectAsState()
                val label = stringResource(R.string.rusttier_start_on_boot_title)
                val subtitle = bootState.subtitle
                    ?: if (!bootState.canEnable && !bootState.enabled) {
                        stringResource(R.string.rusttier_start_on_boot_requires_connection)
                    } else {
                        stringResource(R.string.rusttier_start_on_boot_desc)
                    }
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(label, style = MaterialTheme.typography.titleMedium)
                            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
                        }
                        Switch(
                            checked = bootState.enabled,
                            enabled = bootState.supported && !bootState.busy && (bootState.enabled || bootState.canEnable),
                            onCheckedChange = { enabled ->
                                scope.launch { startOnBootHost.setEnabled(enabled) }
                            },
                            modifier = Modifier.semantics { contentDescription = label },
                        )
                    }
                    bootState.lastError?.takeIf(String::isNotBlank)?.let { error ->
                        Text(error, style = MaterialTheme.typography.bodySmall, color = scheme.error)
                    }
                }
            }
        }
        if (perAppHost != null) {
            item {
                val perAppSummary by perAppHost.summaryFlow.collectAsState()
                Card(onClick = openPerAppProxy, modifier = Modifier.fillMaxWidth()) {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(stringResource(R.string.rusttier_perapp_title), style = MaterialTheme.typography.titleMedium)
                            Text(
                                perAppSummary.lastError ?: perAppPolicySummary(
                                    policy = perAppSummary.policy,
                                    supported = perAppSummary.supported,
                                ),
                                style = MaterialTheme.typography.bodySmall,
                                color = if (perAppSummary.lastError != null) scheme.error else scheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            stringResource(R.string.rusttier_perapp_open),
                            style = MaterialTheme.typography.labelLarge,
                            color = scheme.primary,
                        )
                    }
                }
            }
        }
        if (portForwardHost != null) {
            item {
                val portForwardSummary by portForwardHost.summaryFlow.collectAsState()
                Card(onClick = openPortForwarding, modifier = Modifier.fillMaxWidth()) {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(stringResource(R.string.rusttier_pf_title), style = MaterialTheme.typography.titleMedium)
                            Text(
                                portForwardingSummary(portForwardSummary),
                                style = MaterialTheme.typography.bodySmall,
                                color = scheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            stringResource(R.string.rusttier_perapp_open),
                            style = MaterialTheme.typography.labelLarge,
                            color = scheme.primary,
                        )
                    }
                }
            }
        }
        item {
            OutlinedButton(onClick = openMoons) { Text(stringResource(R.string.rusttier_open_moons_in_peers)) }
        }
        if (capabilities.supportsSpeedResponderToggle) {
            item {
                val label = stringResource(R.string.rusttier_peer_speed_responder)
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(label, style = MaterialTheme.typography.titleMedium)
                        Text(
                            stringResource(R.string.rusttier_peer_speed_responder_description),
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = speedResponder,
                        onCheckedChange = host::setSpeedResponder,
                        modifier = Modifier.semantics { contentDescription = label },
                    )
                }
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(stringResource(R.string.rusttier_node_display_name), style = MaterialTheme.typography.titleMedium)
                    Text(
                        nameSettings.displayName ?: stringResource(R.string.rusttier_node_name_not_shared),
                        color = scheme.onSurfaceVariant,
                    )
                }
                OutlinedButton(onClick = { editName = true }) { Text(stringResource(R.string.rusttier_edit_node_name)) }
            }
        }
    }
    if (editName) {
        PeerNameDialog(
            peer = null,
            current = nameSettings.displayName,
            dismiss = { editName = false },
        ) { name ->
            host.savePeerName(null, name)
            editName = false
        }
    }
}
