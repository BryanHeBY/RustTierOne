// Pure-daemon KSU APK backend implementing RustTierHost over HTTP/1.1 + NDJSON LocalSocket.
package org.rusttier.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import org.rusttier.android.ui.ConnectionState
import org.rusttier.android.ui.LocalMoonStore
import org.rusttier.android.ui.LocalPeerNameStore
import org.rusttier.android.ui.MoonEndpointRow
import org.rusttier.android.ui.MoonEntry
import org.rusttier.android.ui.MoonProbeState
import org.rusttier.android.ui.MoonSpeedPath
import org.rusttier.android.ui.PeerNameSettings
import org.rusttier.android.ui.PeerSpeedSessionController
import org.rusttier.android.ui.PeerSpeedState
import org.rusttier.android.ui.PerAppRuntimeSummary
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardSummary
import org.rusttier.android.ui.Profile
import org.rusttier.android.ui.RustTierCopyStyle
import org.rusttier.android.ui.RustTierHost
import org.rusttier.android.ui.RustTierHostCapabilities
import org.rusttier.android.ui.RustTierPerAppHost
import org.rusttier.android.ui.RustTierPortForwardingHost
import org.rusttier.android.ui.SpeedSupport
import org.rusttier.android.ui.SpeedSupportTarget

internal object AppBackend {
    private var appContext: Context? = null
    private var moonStoreInstance: LocalMoonStore? = null
    private var peerNameStoreInstance: LocalPeerNameStore? = null
    private var speedControllerInstance: PeerSpeedSessionController? = null
    private var hostInstance: RustTierHost? = null

    @Synchronized
    fun init(context: Context) {
        val app = context.applicationContext
        appContext = app
        DaemonController.init(app)
        if (moonStoreInstance == null) {
            moonStoreInstance = LocalMoonStore(
                context = app,
                onRefreshPeers = {
                    DaemonController.pollOnce()
                    true
                },
                onAddMoon = { _, id, seed, name, definition ->
                    DaemonController.addMoon(app, id, seed, name, definition)
                },
                onRemoveMoon = { _, id ->
                    DaemonController.removeMoon(app, id)
                },
                onPreferEndpoint = { _, id, endpoint ->
                    DaemonController.preferMoonEndpoint(app, id, endpoint)
                },
                onProbeMoon = { id, endpoint, request ->
                    DaemonController.probeMoon(app, id, endpoint, org.json.JSONObject(request).getString("requestId"))
                },
            ).also { it.markInterruptedEdits() }
        }
        if (peerNameStoreInstance == null) {
            peerNameStoreInstance = LocalPeerNameStore(
                context = app,
                onSavePeerName = { peer, name, _ ->
                    DaemonController.savePeerName(app, peer, name)
                },
            )
        }
        if (speedControllerInstance == null) {
            speedControllerInstance = PeerSpeedSessionController(
                onCheckSupport = { requestJson -> DaemonController.checkPeerSpeedSupport(app, requestJson) },
                onCancelSupport = { DaemonController.cancelPeerSpeedSupport() },
                onStartTest = { requestJson -> DaemonController.startPeerSpeedTest(app, requestJson) },
                onCancelTest = { DaemonController.cancelPeerSpeedTest() },
                captureSequence = false,
            )
        }
    }

    fun moonStore(context: Context): LocalMoonStore {
        init(context)
        return checkNotNull(moonStoreInstance)
    }

    fun peerNameStore(context: Context): LocalPeerNameStore {
        init(context)
        return checkNotNull(peerNameStoreInstance)
    }

    fun speedController(context: Context): PeerSpeedSessionController {
        init(context)
        return checkNotNull(speedControllerInstance)
    }

    @Synchronized
    fun host(context: Context): RustTierHost {
        init(context)
        return hostInstance ?: KsuHost(
            app = checkNotNull(appContext),
            moonStore = checkNotNull(moonStoreInstance),
            peerNameStore = checkNotNull(peerNameStoreInstance),
            speedController = checkNotNull(speedControllerInstance),
        ).also { hostInstance = it }
    }

    fun settingsHeaderProvider(context: Context): (@Composable () -> Unit) = {
        SettingsHeader(context)
    }

    private class KsuHost(
        private val app: Context,
        private val moonStore: LocalMoonStore,
        private val peerNameStore: LocalPeerNameStore,
        private val speedController: PeerSpeedSessionController,
    ) : RustTierHost {
        override val connection: StateFlow<ConnectionState> = DaemonController.connection
        override val profiles: StateFlow<List<Profile>> = DaemonController.profiles
        private val baseCapabilities = RustTierHostCapabilities(
            supportsMultiNetwork = true,
            supportsSpeedResponderToggle = true,
            supportsPeerSpeedTest = true,
            supportsOidcSignIn = false,
            showAppearanceSetting = true,
            requiresVpnConsent = false,
            requiresNotificationPermissionPrompt = false,
            captureSpeedSequence = false,
            copyStyle = RustTierCopyStyle.Daemon,
        )
        private val importCapabilities = baseCapabilities.copy(supportsMoonFileImport = true)
        override val capabilities: RustTierHostCapabilities
            get() = if (DaemonController.supportsMoonFileImport) importCapabilities else baseCapabilities
        override val peerNames: StateFlow<PeerNameSettings> = peerNameStore.view
        override val moons: StateFlow<List<MoonEntry>> = moonStore.view
        override val moonProbes: StateFlow<Map<String, MoonProbeState>> = moonStore.probes
        override val moonsRefreshing: StateFlow<Boolean> = moonStore.refreshing
        override val speedResponder: StateFlow<Boolean> = DaemonController.responder
        override val speedSupport: StateFlow<Map<SpeedSupportTarget, SpeedSupport>> = speedController.support
        override val speedTestState: StateFlow<PeerSpeedState?> = speedController.state

        override val perApp: RustTierPerAppHost = object : RustTierPerAppHost {
            override val summaryFlow: StateFlow<PerAppRuntimeSummary> = DaemonController.perAppSummary
            override suspend fun inspectSelection(policy: PerAppPolicy) = inspectPerApp(app, policy)
            override val showIncludeRootOption: Boolean = true

            override suspend fun loadSummary(): PerAppRuntimeSummary =
                DaemonController.loadPerAppSummary(app)

            override suspend fun savePolicy(policy: PerAppPolicy): Result<PerAppRuntimeSummary> {
                val inspection = inspectPerApp(app, policy)
                inspection.lastError?.let { return Result.failure(IllegalStateException(it)) }
                return DaemonController.savePerAppPolicy(app, policy)
            }
        }

        override val portForwarding: RustTierPortForwardingHost = object : RustTierPortForwardingHost {
            override val summaryFlow: StateFlow<PortForwardSummary> = DaemonController.portForwardingSummary

            override suspend fun loadSummary(): PortForwardSummary =
                DaemonController.loadPortForwardingSummary(app)

            override suspend fun saveConfig(config: PortForwardConfig): Result<PortForwardSummary> =
                DaemonController.savePortForwardingConfig(app, config)
        }

        override fun onForegroundChanged(visible: Boolean, observePeers: Boolean) {
            DaemonController.onForegroundChanged(app, visible, observePeers)
        }

        override fun configureNetworks(ids: Set<String>) {
            DaemonController.configureNetworks(app, ids)
        }

        override fun saveProfile(profile: Profile, isActive: Boolean) {
            DaemonController.saveProfile(app, profile)
        }

        override suspend fun removeProfile(profile: Profile, isActive: Boolean): Boolean =
            DaemonController.removeProfile(app, profile)

        override fun refreshPeers(): Boolean = moonStore.refresh()

        override fun requestPeerIps(peer: String, network: String) {
            DaemonController.requestPeerIps(app, peer, network)
        }

        override suspend fun submitPeerIpRequest(peer: String, network: String): Boolean =
            DaemonController.submitPeerIpRequest(app, peer, network)

        override fun savePeerName(peer: String?, name: String?) {
            peerNameStore.save(peer, name)
        }

        override fun addMoon(id: String, seed: String?, name: String?, definitionHex: String?) {
            moonStore.add(id, seed, name.orEmpty(), definitionHex)
        }

        override fun retryMoonEdit(id: String): Boolean {
            moonStore.retry(id)
            return true
        }

        override fun removeMoon(id: String) {
            moonStore.remove(id)
        }

        override fun preferMoonEndpoint(id: String, endpoint: MoonEndpointRow?) {
            moonStore.prefer(id, endpoint)
        }

        override fun probeMoon(id: String, endpoint: MoonEndpointRow?): Boolean =
            moonStore.probe(id, endpoint)

        override fun inspectMoon(bytes: ByteArray): String? = DaemonController.inspectMoon(bytes)

        override fun setSpeedResponder(enabled: Boolean) {
            DaemonController.setPeerSpeedResponder(app, enabled)
        }

        override fun checkPeerSpeedSupport(target: SpeedSupportTarget, repeat: Boolean) {
            speedController.checkSupport(target, repeat)
        }

        override fun cancelPeerSpeedSupport(target: SpeedSupportTarget) {
            speedController.cancelSupport(target)
        }

        override fun startPeerSpeedTest(
            target: String,
            peer: String,
            network: String,
            seconds: Int,
            moon: MoonSpeedPath?,
        ) {
            speedController.startTest(target, peer, network, seconds, moon)
        }

        override fun cancelPeerSpeedTest(target: String) {
            speedController.cancelTest(target)
        }

        override fun clearPeerSpeedTest(target: String?) {
            speedController.clearTest(target)
        }
    }

    @Composable
    private fun SettingsHeader(context: Context) {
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
