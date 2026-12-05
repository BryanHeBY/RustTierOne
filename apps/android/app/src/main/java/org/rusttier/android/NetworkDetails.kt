// Display and edit routing policy for one saved network.
package org.rusttier.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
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
    otherActive: Boolean,
    close: () -> Unit,
    disconnect: () -> Unit,
    connect: () -> Unit,
    update: (Profile) -> Unit,
    remove: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    var confirmRemove by rememberSaveable(profile.id) { mutableStateOf(false) }
    var label by rememberSaveable(profile.id) { mutableStateOf(profile.title) }
    val state = live ?: ConnectionState()
    val connecting = state.status == "CONNECTING"
    val disconnecting = state.status == "DISCONNECTING"
    val running = live != null && state.status !in setOf("DISCONNECTED", "ERROR")
    LazyColumn(modifier.fillMaxSize().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            TextButton(onClick = close) { Text(stringResource(R.string.back_networks)) }
            Text(
                profile.title.ifBlank { state.networkName ?: profile.id },
                style = MaterialTheme.typography.headlineSmall,
            )
            Text(profile.id)
        }
        item {
            Text(stringResource(statusLabel(state)), style = MaterialTheme.typography.titleMedium)
            state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (running) {
                    Button(onClick = disconnect, enabled = !disconnecting) {
                        Text(stringResource(R.string.disconnect))
                    }
                } else {
                    Button(onClick = connect) {
                        Text(stringResource(if (otherActive) R.string.switch_network else R.string.connect))
                    }
                }
                state.nodeId?.let { id ->
                    TextButton(onClick = {
                        context.getSystemService(ClipboardManager::class.java)
                            .setPrimaryClip(ClipData.newPlainText(context.getString(R.string.node_id), id))
                    }) { Text(stringResource(R.string.copy_node_id)) }
                }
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
        items(state.addresses) { Text(it) }
        item {
            OutlinedTextField(
                value = label,
                onValueChange = { label = it.take(80) },
                singleLine = true,
                label = { Text(stringResource(R.string.local_label)) },
            )
            if (label.trim() != profile.title) {
                TextButton(onClick = { update(profile.copy(title = label.trim())) }) {
                    Text(stringResource(R.string.save_label))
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
            Text(stringResource(R.string.vpn_dns_hint), style = MaterialTheme.typography.bodySmall)
        }
        item {
            TextButton(onClick = { confirmRemove = true }) { Text(stringResource(R.string.remove_network)) }
        }
    }
    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text(stringResource(R.string.remove_network)) },
            text = { Text(stringResource(R.string.remove_network_hint)) },
            dismissButton = { TextButton(onClick = { confirmRemove = false }) { Text(stringResource(R.string.cancel)) } },
            confirmButton = { TextButton(onClick = remove) { Text(stringResource(R.string.remove)) } },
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
