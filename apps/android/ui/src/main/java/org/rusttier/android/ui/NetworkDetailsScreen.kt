// Display and edit routing policy for one saved network profile.
package org.rusttier.android.ui

import android.net.Uri
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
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

@Composable
internal fun NetworkDetails(
    profile: Profile,
    live: ConnectionState?,
    vpnActive: Boolean,
    canChangeVpn: Boolean,
    capabilities: RustTierHostCapabilities,
    changeVpn: (Boolean) -> Unit,
    update: (Profile) -> Unit,
    remove: (Profile) -> Unit,
    openAuthUrl: (String) -> Unit,
    removePending: Boolean = false,
    removeFailed: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val scheme = RustTierTheme.colorScheme
    // A replacement profile or a recreated screen requires a new confirmation.
    var confirmRemove by remember(profile) { mutableStateOf<Profile?>(null) }
    val versioned = !profile.revision.isNullOrBlank()
    var label by rememberSaveable(profile.id) { mutableStateOf(profile.title) }
    var editingLabel by rememberSaveable(profile.id) { mutableStateOf(false) }
    val state = live ?: ConnectionState()
    val connecting = state.status == "CONNECTING"
    val disconnecting = state.status == "DISCONNECTING"
    val title = profile.title.ifBlank { state.networkName ?: profile.id }
    val policyCaps = capabilities.routingPolicy

    LazyColumn(
        modifier.fillMaxSize().padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 16.dp, bottom = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Text(title, style = MaterialTheme.typography.headlineSmall)
            if (title != profile.id) {
                Text(profile.id, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
            }
        }
        item {
            val connectionLabel = stringResource(R.string.rusttier_enable_this_network)
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(connectionLabel, style = MaterialTheme.typography.titleMedium)
                    ConnectionBadge(state, copyStyle = capabilities.copyStyle)
                }
                Switch(
                    checked = vpnActive,
                    enabled = canChangeVpn,
                    onCheckedChange = changeVpn,
                    modifier = Modifier.semantics { contentDescription = connectionLabel },
                )
            }
            state.error?.let { Text(it, color = scheme.error) }
            state.nodeId?.let { id ->
                val clipboardLabel = stringResource(R.string.rusttier_node_id)
                TextButton(onClick = {
                    copySensitiveText(context, clipboardLabel, id)
                }) { Text(stringResource(R.string.rusttier_copy_node_id)) }
            }
            if (state.status == "AUTHENTICATION_REQUIRED") {
                val url = state.authUrl
                val uri = url?.let { runCatching { Uri.parse(it) }.getOrNull() }
                if (state.hostedOidcRequired && !capabilities.supportsOidcSignIn) {
                    Text(stringResource(R.string.rusttier_hosted_oidc_unsupported))
                } else if (url != null && uri?.scheme == "https" && !uri.host.isNullOrBlank()) {
                    TextButton(onClick = { openAuthUrl(url) }) {
                        Text(stringResource(R.string.rusttier_sign_in))
                    }
                }
            }
        }
        if (state.status == "OK" || state.addresses.isNotEmpty()) {
            item {
                Text(
                    stringResource(
                        if (capabilities.copyStyle == RustTierCopyStyle.Daemon) R.string.rusttier_addresses_daemon
                        else R.string.rusttier_addresses_vpn,
                    ),
                    style = MaterialTheme.typography.titleMedium,
                )
            }
            items(state.addresses) { Text(it, fontFamily = FontFamily.Monospace) }
            if (state.addresses.isEmpty()) {
                item {
                    Text(stringResource(R.string.rusttier_vpn_no_addresses), color = scheme.onSurfaceVariant)
                }
            }
        }
        if (state.managedRoutes.isNotEmpty()) {
            item {
                Text(stringResource(R.string.rusttier_managed_routes), style = MaterialTheme.typography.titleMedium)
            }
            items(state.managedRoutes) { Text(it, fontFamily = FontFamily.Monospace) }
        }
        if (policyCaps.hasAnySwitch) {
            item {
                val editable = !connecting && !disconnecting
                Text(stringResource(R.string.rusttier_routing_policy), style = MaterialTheme.typography.titleMedium)
                if (policyCaps.allowManaged) {
                    PolicySwitch(R.string.rusttier_allow_managed, profile.managed, editable) {
                        update(profile.copy(managed = it))
                    }
                }
                if (policyCaps.allowGlobal) {
                    PolicySwitch(
                        R.string.rusttier_allow_global,
                        profile.global,
                        editable && (!policyCaps.allowManaged || profile.managed),
                    ) { update(profile.copy(global = it)) }
                }
                if (policyCaps.allowDefault) {
                    PolicySwitch(
                        R.string.rusttier_allow_default,
                        profile.defaultRoute,
                        editable && (!policyCaps.allowManaged || profile.managed),
                    ) { update(profile.copy(defaultRoute = it)) }
                }
                if (policyCaps.allowDns) {
                    PolicySwitch(
                        R.string.rusttier_allow_dns,
                        profile.dns,
                        editable && (!policyCaps.allowManaged || profile.managed) &&
                            (!policyCaps.allowDefault || profile.defaultRoute),
                    ) { update(profile.copy(dns = it)) }
                }
                if (policyCaps.showDnsHint) {
                    Text(
                        stringResource(
                            if (capabilities.copyStyle == RustTierCopyStyle.Daemon) R.string.rusttier_dns_hint_daemon
                            else R.string.rusttier_dns_hint_vpn,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.onSurfaceVariant,
                    )
                }
            }
        }
        item {
            Column(Modifier.fillMaxWidth().padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (editingLabel) {
                    OutlinedTextField(
                        value = label,
                        onValueChange = { label = it.take(80) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(stringResource(R.string.rusttier_local_label)) },
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                        TextButton(onClick = { editingLabel = false }) { Text(stringResource(R.string.rusttier_cancel)) }
                        Button(onClick = {
                            update(profile.copy(title = label.trim()))
                            editingLabel = false
                        }) { Text(stringResource(R.string.rusttier_save_label)) }
                    }
                } else {
                    OutlinedButton(
                        onClick = {
                            label = profile.title
                            editingLabel = true
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(stringResource(R.string.rusttier_edit_label)) }
                }
                if (!versioned || removeFailed) {
                    Text(
                        stringResource(
                            if (versioned) R.string.rusttier_remove_network_failed
                            else R.string.rusttier_remove_network_update_required,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.error,
                    )
                }
                FilledTonalButton(
                    onClick = { confirmRemove = profile },
                    enabled = versioned && !removePending,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = scheme.errorContainer,
                        contentColor = scheme.onErrorContainer,
                    ),
                ) { Text(stringResource(R.string.rusttier_remove_network)) }
            }
        }
    }
    confirmRemove?.let { confirmed ->
        AlertDialog(
            onDismissRequest = { confirmRemove = null },
            title = { Text(stringResource(R.string.rusttier_remove_network)) },
            text = { Text(stringResource(R.string.rusttier_remove_network_hint)) },
            dismissButton = { TextButton(onClick = { confirmRemove = null }) { Text(stringResource(R.string.rusttier_cancel)) } },
            confirmButton = {
                Button(
                    onClick = {
                        confirmRemove = null
                        remove(confirmed)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = scheme.error,
                        contentColor = scheme.onError,
                    ),
                ) { Text(stringResource(R.string.rusttier_remove)) }
            },
        )
    }
}

@Composable
private fun PolicySwitch(@StringRes label: Int, checked: Boolean, enabled: Boolean, change: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(stringResource(label), Modifier.weight(1f).padding(end = 10.dp))
        Switch(checked = checked, enabled = enabled, onCheckedChange = change)
    }
}
