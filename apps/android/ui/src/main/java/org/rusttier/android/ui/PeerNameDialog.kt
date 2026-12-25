// Dialog for editing the local node display name or a private peer alias.
package org.rusttier.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp

@Composable
internal fun PeerNameDialog(
    peer: String?,
    current: String?,
    dismiss: () -> Unit,
    save: (String?) -> Unit,
) {
    val title = stringResource(if (peer == null) R.string.rusttier_node_display_name else R.string.rusttier_peer_local_alias)
    val explanation = if (peer == null) R.string.rusttier_node_display_name_help else R.string.rusttier_peer_local_alias_help
    var input by rememberSaveable(peer) { mutableStateOf(current.orEmpty()) }
    val value = input.trim()
    val valid = value.encodeToByteArray().size <= 128 &&
        value.none { it.isISOControl() || it in '\u2028'..'\u202e' || it in '\u2066'..'\u2069' }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                peer?.let { Text(it, fontFamily = FontFamily.Monospace) }
                Text(stringResource(explanation))
                OutlinedTextField(
                    input,
                    { input = it },
                    Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text(title) },
                    isError = !valid,
                    supportingText = { Text(stringResource(R.string.rusttier_peer_name_limit)) },
                )
            }
        },
        confirmButton = {
            Button(enabled = valid, onClick = { save(value.takeIf(String::isNotEmpty)) }) {
                Text(stringResource(R.string.rusttier_save))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.rusttier_cancel)) } },
    )
}
