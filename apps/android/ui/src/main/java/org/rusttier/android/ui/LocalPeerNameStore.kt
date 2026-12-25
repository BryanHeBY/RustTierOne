// Instantiable peer display name and local alias store preserving existing SharedPreferences keys.
package org.rusttier.android.ui

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class LocalPeerNameStore(
    context: Context,
    private val onSavePeerName: (peer: String?, name: String?, encodedSettings: String) -> Unit,
    preferencesPrefix: String = "",
) {
    private val preferences = (context.applicationContext ?: context)
        .getSharedPreferences(prefixedPreferencesName(preferencesPrefix, "peer-names"), Context.MODE_PRIVATE)
    private val state = MutableStateFlow(
        runCatching {
            PeerNameSettings.decode(preferences.getString("settings", "{}") ?: "{}")
        }.getOrDefault(PeerNameSettings()),
    )
    val view: StateFlow<PeerNameSettings> = state.asStateFlow()

    fun encoded(): String = state.value.encoded()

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
        onSavePeerName(peer, name, encoded)
    }

    fun applyDaemonSnapshot(settings: PeerNameSettings) {
        state.value = settings
    }
}
