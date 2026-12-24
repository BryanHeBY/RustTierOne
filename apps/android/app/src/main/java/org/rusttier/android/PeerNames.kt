// Keep the node display name and private peer aliases across Android VPN sessions.
package org.rusttier.android

import android.content.Context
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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject

internal data class PeerNameSettings(
    val displayName: String? = null,
    val peerAliases: Map<String, String> = emptyMap(),
) {
    fun encoded() = JSONObject().put("displayName", displayName)
        .put("peerAliases", JSONObject(peerAliases)).toString()

    companion object {
        fun decode(encoded: String): PeerNameSettings {
            val settings = JSONObject(encoded)
            val aliases = settings.optJSONObject("peerAliases") ?: JSONObject()
            return PeerNameSettings(
                settings.optString("displayName").takeIf(String::isNotBlank),
                aliases.keys().asSequence().associateWith(aliases::getString),
            )
        }
    }
}

internal class PeerNames private constructor(context: Context) {
    private val appContext = context.applicationContext
    private val preferences = appContext.getSharedPreferences("peer-names", Context.MODE_PRIVATE)
    private val state = MutableStateFlow(runCatching {
        PeerNameSettings.decode(preferences.getString("settings", "{}") ?: "{}")
    }.getOrDefault(PeerNameSettings()))
    val view = state.asStateFlow()

    fun encoded() = state.value.encoded()

    fun save(peer: String?, name: String?) {
        val current = state.value
        val next = if (peer == null) {
            current.copy(displayName = name)
        } else {
            val aliases = if (name == null) current.peerAliases - peer else current.peerAliases + (peer to name)
            current.copy(peerAliases = aliases)
        }
        val encoded = next.encoded()
        preferences.edit().putString("settings", encoded).apply()
        state.value = next
        AppBackend.savePeerName(appContext, peer, name, encoded)
    }

    fun applyDaemonSnapshot(settings: PeerNameSettings) {
        state.value = settings
    }

    companion object {
        private var current: PeerNames? = null

        @Synchronized
        fun get(context: Context): PeerNames =
            current ?: PeerNames(context.applicationContext).also { current = it }
    }
}

@Composable
internal fun PeerNameDialog(peer: String?, current: String?, dismiss: () -> Unit, save: (String?) -> Unit) {
    val title = stringResource(if (peer == null) R.string.node_display_name else R.string.peer_local_alias)
    val explanation = if (peer == null) R.string.node_display_name_help else R.string.peer_local_alias_help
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
                OutlinedTextField(input, { input = it }, Modifier.fillMaxWidth(), singleLine = true,
                    label = { Text(title) }, isError = !valid,
                    supportingText = { Text(stringResource(R.string.peer_name_limit)) })
            }
        },
        confirmButton = {
            Button(enabled = valid, onClick = { save(value.takeIf(String::isNotEmpty)) }) {
                Text(stringResource(R.string.save))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
