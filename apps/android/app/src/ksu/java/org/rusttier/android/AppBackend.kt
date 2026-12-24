// Pure-daemon KSU APK backend speaking HTTP/1.1 + NDJSON over LocalSocket.
package org.rusttier.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Process
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.flow.StateFlow
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardSummary

internal object AppBackend {
    val requiresVpnConsent: Boolean = false
    val connection: StateFlow<ConnectionState> = DaemonController.connection

    fun init(context: Context) {
        DaemonController.init(context)
    }

    fun profilesFlow(context: Context): StateFlow<List<Profile>> {
        DaemonController.init(context)
        return DaemonController.profiles
    }

    fun responderFlow(context: Context): StateFlow<Boolean> {
        DaemonController.init(context)
        return DaemonController.responder
    }

    fun perAppSummaryFlow(context: Context): StateFlow<PerAppRuntimeSummary> {
        DaemonController.init(context)
        return DaemonController.perAppSummary
    }

    suspend fun loadPerAppSummary(context: Context): PerAppRuntimeSummary =
        DaemonController.loadPerAppSummary(context)

    suspend fun savePerAppPolicy(
        context: Context,
        policy: PerAppPolicy,
    ): Result<PerAppRuntimeSummary> = DaemonController.savePerAppPolicy(context, policy)

    fun portForwardingSummaryFlow(context: Context): StateFlow<PortForwardSummary> {
        DaemonController.init(context)
        return DaemonController.portForwardingSummary
    }

    suspend fun loadPortForwardingSummary(context: Context): PortForwardSummary =
        DaemonController.loadPortForwardingSummary(context)

    suspend fun savePortForwardingConfig(
        context: Context,
        config: PortForwardConfig,
    ): Result<PortForwardSummary> = DaemonController.savePortForwardingConfig(context, config)

    fun prepareConsent(context: Context, ids: Set<String>): Intent? = null

    fun onForegroundChanged(context: Context, visible: Boolean, observePeers: Boolean) {
        DaemonController.onForegroundChanged(context, visible, observePeers)
    }

    fun configureNetworks(context: Context, ids: Set<String>) {
        DaemonController.configureNetworks(context, ids)
    }

    fun saveProfile(context: Context, profile: Profile, isActive: Boolean) {
        DaemonController.saveProfile(context, profile)
    }

    fun removeProfile(context: Context, id: String, isActive: Boolean) {
        DaemonController.removeProfile(context, id)
    }

    fun refreshPeers(context: Context): Boolean {
        DaemonController.pollOnce()
        return true
    }

    fun requestPeerIps(context: Context, peer: String, network: String) {
        DaemonController.requestPeerIps(context, peer, network)
    }

    fun addMoon(context: Context, editsJson: String, id: String, seed: String?, name: String?, definition: String?) {
        DaemonController.addMoon(context, id, seed, name, definition)
    }

    fun removeMoon(context: Context, editsJson: String, id: String) {
        DaemonController.removeMoon(context, id)
    }

    fun preferMoonEndpoint(context: Context, choicesJson: String, id: String, endpoint: MoonEndpointRow?) {
        DaemonController.preferMoonEndpoint(context, id, endpoint)
    }

    fun probeMoon(context: Context, id: String, endpoint: MoonEndpointRow?, requestJson: String): Boolean =
        DaemonController.probeMoon(context, id, endpoint)

    fun inspectMoonBytes(payload: ByteArray): String? = MoonBinaryInspector.inspectWorldId(payload)

    fun savePeerName(context: Context, peer: String?, name: String?, encodedSettings: String) {
        DaemonController.savePeerName(context, peer, name)
    }

    fun setPeerSpeedResponder(context: Context, enabled: Boolean) {
        DaemonController.setPeerSpeedResponder(context, enabled)
    }

    fun checkPeerSpeedSupport(context: Context?, requestJson: String): Boolean =
        DaemonController.checkPeerSpeedSupport(context, requestJson)

    fun cancelPeerSpeedSupport() {
        DaemonController.cancelPeerSpeedSupport()
    }

    fun startPeerSpeedTest(context: Context, requestJson: String): Boolean =
        DaemonController.startPeerSpeedTest(context, requestJson)

    fun cancelPeerSpeedTest() {
        DaemonController.cancelPeerSpeedTest()
    }

    @Composable
    fun SettingsHeader(context: Context) {
        val saved = remember { DaemonController.config(context) }
        val status by DaemonController.linkStatus.collectAsState()
        var socketPath by rememberSaveable { mutableStateOf(saved.socketPath) }
        var expectedUid by rememberSaveable { mutableStateOf(saved.expectedPeerUid.toString()) }
        var allowPrivileged by rememberSaveable { mutableStateOf(saved.allowPrivilegedPeer) }
        val appUid = Process.myUid()
        val colors = MaterialTheme.colorScheme

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.daemon_connection), style = MaterialTheme.typography.titleMedium)
                Text(
                    if (status.connected) {
                        stringResource(
                            R.string.daemon_connected,
                            status.version ?: status.nodeId ?: "?",
                            status.peerUid ?: saved.expectedPeerUid,
                        )
                    } else {
                        stringResource(R.string.daemon_disconnected)
                    },
                    color = if (status.connected) colors.primary else colors.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                )
                status.error?.let { Text(it, color = colors.error, style = MaterialTheme.typography.bodySmall) }
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(R.string.daemon_app_uid, appUid),
                        Modifier.weight(1f),
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    TextButton(onClick = {
                        context.getSystemService(ClipboardManager::class.java)
                            .setPrimaryClip(ClipData.newPlainText("UID", appUid.toString()))
                    }) { Text(stringResource(R.string.daemon_copy_uid)) }
                }
                OutlinedTextField(
                    value = socketPath,
                    onValueChange = { socketPath = it },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.daemon_socket_path)) },
                )
                OutlinedTextField(
                    value = expectedUid,
                    onValueChange = { expectedUid = it.filter(Char::isDigit).take(10) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.daemon_expected_uid)) },
                )
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.daemon_allow_privileged), Modifier.weight(1f))
                    Switch(checked = allowPrivileged, onCheckedChange = { allowPrivileged = it })
                }
                Text(
                    stringResource(R.string.daemon_ksu_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant,
                )
                Button(
                    enabled = !status.testing,
                    onClick = {
                        val uid = expectedUid.toIntOrNull() ?: -1
                        DaemonController.saveAndTest(
                            context,
                            DaemonConnectionConfig(socketPath.trim(), uid, allowPrivileged),
                        )
                    },
                ) { Text(stringResource(R.string.daemon_save_test)) }
            }
        }
    }
}
