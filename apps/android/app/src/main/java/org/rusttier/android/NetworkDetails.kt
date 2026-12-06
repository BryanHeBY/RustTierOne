// Display and edit routing policy for one saved network.
package org.rusttier.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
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

@StringRes
internal fun statusLabel(live: ConnectionState): Int = when (live.status) {
    "CONNECTING", "REQUESTING_CONFIGURATION" -> R.string.connecting
    "DISCONNECTING" -> R.string.disconnecting
    "ACCESS_DENIED" -> R.string.access_denied
    "NOT_FOUND" -> R.string.network_not_found
    "AUTHENTICATION_REQUIRED" -> R.string.authentication_required
    "CLIENT_TOO_OLD" -> R.string.client_too_old
    "PORT_ERROR", "ERROR" -> R.string.connection_error
    "OK" -> when {
        !live.online && !live.hasConnected -> R.string.connecting
        !live.interfaceReady -> R.string.authorized
        !live.online -> R.string.overlay_offline
        else -> R.string.connected
    }
    "DISCONNECTED" -> R.string.disconnected
    else -> R.string.status_unknown
}

@Composable
internal fun NetworkDetails(
    profile: Profile,
    live: ConnectionState?,
    vpnActive: Boolean,
    canChangeVpn: Boolean,
    changeVpn: (Boolean) -> Unit,
    update: (Profile) -> Unit,
    remove: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    var confirmRemove by rememberSaveable(profile.id) { mutableStateOf(false) }
    var label by rememberSaveable(profile.id) { mutableStateOf(profile.title) }
    var editingLabel by rememberSaveable(profile.id) { mutableStateOf(false) }
    val state = live ?: ConnectionState()
    val connecting = state.status == "CONNECTING"
    val disconnecting = state.status == "DISCONNECTING"
    val title = profile.title.ifBlank { state.networkName ?: profile.id }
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
            val connectionLabel = stringResource(R.string.enable_this_network)
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(connectionLabel, style = MaterialTheme.typography.titleMedium)
                    ConnectionBadge(state)
                }
                Switch(
                    checked = vpnActive,
                    enabled = canChangeVpn,
                    onCheckedChange = changeVpn,
                    modifier = Modifier.semantics { contentDescription = connectionLabel },
                )
            }
            state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            state.nodeId?.let { id ->
                val clipboardLabel = stringResource(R.string.node_id)
                TextButton(onClick = {
                    context.getSystemService(ClipboardManager::class.java)
                        .setPrimaryClip(ClipData.newPlainText(clipboardLabel, id))
                }) { Text(stringResource(R.string.copy_node_id)) }
            }
            if (state.status == "AUTHENTICATION_REQUIRED") {
                val uri = state.authUrl?.let(Uri::parse)
                if (state.hostedOidcRequired) {
                    Text(stringResource(R.string.hosted_oidc_unsupported))
                } else if (uri?.scheme == "https" && !uri.host.isNullOrBlank()) {
                    TextButton(onClick = {
                        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, uri)) }
                    }) { Text(stringResource(R.string.sign_in)) }
                }
            }
        }
        if (state.status == "OK" || state.addresses.isNotEmpty()) {
            item { Text(stringResource(R.string.vpn_addresses), style = MaterialTheme.typography.titleMedium) }
            items(state.addresses) { Text(it, fontFamily = FontFamily.Monospace) }
            if (state.addresses.isEmpty()) {
                item {
                    Text(stringResource(R.string.vpn_no_addresses), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item {
            val editable = !connecting && !disconnecting
            Text(stringResource(R.string.routing_policy), style = MaterialTheme.typography.titleMedium)
            PolicySwitch(R.string.allow_managed, profile.managed, editable) { update(profile.copy(managed = it)) }
            PolicySwitch(R.string.allow_global, profile.global, editable && profile.managed) { update(profile.copy(global = it)) }
            PolicySwitch(R.string.allow_default, profile.defaultRoute, editable && profile.managed) { update(profile.copy(defaultRoute = it)) }
            PolicySwitch(R.string.allow_dns, profile.dns, editable && profile.managed && profile.defaultRoute) { update(profile.copy(dns = it)) }
            Text(stringResource(R.string.vpn_dns_hint), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        item {
            Column(Modifier.fillMaxWidth().padding(top = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (editingLabel) {
                    OutlinedTextField(
                        value = label,
                        onValueChange = { label = it.take(80) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(stringResource(R.string.local_label)) },
                    )
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                        TextButton(onClick = { editingLabel = false }) { Text(stringResource(R.string.cancel)) }
                        Button(onClick = {
                            update(profile.copy(title = label.trim()))
                            editingLabel = false
                        }) { Text(stringResource(R.string.save_label)) }
                    }
                } else {
                    OutlinedButton(
                        onClick = {
                            label = profile.title
                            editingLabel = true
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(stringResource(R.string.edit_label)) }
                }
                FilledTonalButton(
                    onClick = { confirmRemove = true },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    ),
                ) { Text(stringResource(R.string.remove_network)) }
            }
        }
    }
    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text(stringResource(R.string.remove_network)) },
            text = { Text(stringResource(R.string.remove_network_hint)) },
            dismissButton = { TextButton(onClick = { confirmRemove = false }) { Text(stringResource(R.string.cancel)) } },
            confirmButton = {
                Button(
                    onClick = remove,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) { Text(stringResource(R.string.remove)) }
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
