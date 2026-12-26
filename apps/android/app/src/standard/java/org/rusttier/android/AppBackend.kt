// Standard APK backend implementing RustTierHost over the in-app VpnService and JNI runtime.
package org.rusttier.android

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.compose.runtime.Composable
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.rusttier.android.perapp.AtomicPerAppStore
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.perapp.PolicyRead
import org.rusttier.android.ui.ConnectionState
import org.rusttier.android.ui.LocalMoonStore
import org.rusttier.android.ui.LocalPeerNameStore
import org.rusttier.android.ui.LocalProfileStore
import org.rusttier.android.ui.MoonEndpointRow
import org.rusttier.android.ui.MoonEntry
import org.rusttier.android.ui.MoonProbeState
import org.rusttier.android.ui.MoonSpeedPath
import org.rusttier.android.ui.PeerNameSettings
import org.rusttier.android.ui.PeerSpeedSessionController
import org.rusttier.android.ui.PeerSpeedState
import org.rusttier.android.ui.PerAppRuntimeSummary
import org.rusttier.android.ui.Profile
import org.rusttier.android.ui.RustTierCopyStyle
import org.rusttier.android.ui.RustTierHost
import org.rusttier.android.ui.RustTierHostCapabilities
import org.rusttier.android.ui.RustTierPerAppHost
import org.rusttier.android.ui.SpeedSupport
import org.rusttier.android.ui.SpeedSupportTarget

internal object AppBackend {
    private var appContext: Context? = null
    private var profilesStore: LocalProfileStore? = null
    private var moonStoreInstance: LocalMoonStore? = null
    private var peerNameStoreInstance: LocalPeerNameStore? = null
    private var speedControllerInstance: PeerSpeedSessionController? = null
    private var responderState: MutableStateFlow<Boolean>? = null
    private var perAppStore: AtomicPerAppStore? = null
    private var perAppSummaryState: MutableStateFlow<PerAppRuntimeSummary>? = null
    private var hostInstance: RustTierHost? = null

    @Synchronized
    fun init(context: Context) {
        val app = context.applicationContext
        appContext = app
        if (profilesStore == null) {
            profilesStore = LocalProfileStore(app)
        } else {
            profilesStore?.reload()
        }
        val responder = PeerSpeedResponderPreference.load(app)
        if (responderState == null) {
            responderState = MutableStateFlow(responder)
        } else {
            responderState?.value = responder
        }
        val store = perAppStore ?: AtomicPerAppStore.default(app).also { perAppStore = it }
        val summary = readSummary(app, store, perAppSummaryState?.value)
        if (perAppSummaryState == null) {
            perAppSummaryState = MutableStateFlow(summary)
        } else {
            perAppSummaryState?.value = summary
        }
        if (moonStoreInstance == null) {
            moonStoreInstance = LocalMoonStore(
                context = app,
                onRefreshPeers = { RustTierVpnService.refreshPeers() },
                onAddMoon = { editsJson, _, _, _, _ -> RustTierVpnService.updateMoons(editsJson) },
                onRemoveMoon = { editsJson, _ -> RustTierVpnService.updateMoons(editsJson) },
                onPreferEndpoint = { choicesJson, _, _ -> RustTierVpnService.updateMoonPreferences(choicesJson) },
                onProbeMoon = { _, _, requestJson -> RustTierVpnService.probeMoon(requestJson) },
            )
        }
        if (peerNameStoreInstance == null) {
            peerNameStoreInstance = LocalPeerNameStore(
                context = app,
                onSavePeerName = { _, _, encodedSettings -> RustTierVpnService.updatePeerNames(encodedSettings) },
            )
        }
        if (speedControllerInstance == null) {
            speedControllerInstance = PeerSpeedSessionController(
                onCheckSupport = { requestJson -> RustTierVpnService.checkPeerSpeedSupport(requestJson) },
                onCancelSupport = { RustTierVpnService.checkPeerSpeedSupport("") },
                onStartTest = { requestJson -> RustTierVpnService.testPeerSpeed(requestJson) },
                onCancelTest = { RustTierVpnService.testPeerSpeed("") },
                captureSequence = BuildConfig.RUSTTIER_SPEED_DIAGNOSTICS,
                cacheDirProvider = { app.cacheDir },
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

    fun speedControllerIfInitialized(): PeerSpeedSessionController? = speedControllerInstance

    @Synchronized
    fun host(context: Context): RustTierHost {
        init(context)
        return hostInstance ?: StandardHost(
            app = checkNotNull(appContext),
            profileStore = checkNotNull(profilesStore),
            moonStore = checkNotNull(moonStoreInstance),
            peerNameStore = checkNotNull(peerNameStoreInstance),
            speedController = checkNotNull(speedControllerInstance),
            responder = checkNotNull(responderState),
            perAppStore = checkNotNull(perAppStore),
            perAppSummary = checkNotNull(perAppSummaryState),
        ).also { hostInstance = it }
    }

    fun settingsHeaderProvider(context: Context): (@Composable () -> Unit)? = null

    private fun readSummary(
        app: Context,
        store: AtomicPerAppStore,
        previous: PerAppRuntimeSummary?,
    ): PerAppRuntimeSummary {
        val read = store.read()
        if (read == PolicyRead.Missing || read is PolicyRead.Valid) return localSummary(read.requirePolicy())
        return (previous ?: PerAppRuntimeSummary()).copy(
            loadFailed = true,
            canReset = read == PolicyRead.Corrupt,
            enforced = false,
            lastError = app.getString(
                if (read == PolicyRead.Corrupt) org.rusttier.android.ui.R.string.rusttier_perapp_corrupt
                else org.rusttier.android.ui.R.string.rusttier_perapp_unavailable,
            ),
        )
    }

    private fun localSummary(policy: PerAppPolicy) = PerAppRuntimeSummary(
        policy = policy,
        supported = true,
        // Stored settings alone cannot establish live enforcement on the current VPN.
        enforced = false,
        liveAppliesImmediately = false,
    )

    private class StandardHost(
        private val app: Context,
        private val profileStore: LocalProfileStore,
        private val moonStore: LocalMoonStore,
        private val peerNameStore: LocalPeerNameStore,
        private val speedController: PeerSpeedSessionController,
        private val responder: MutableStateFlow<Boolean>,
        private val perAppStore: AtomicPerAppStore,
        private val perAppSummary: MutableStateFlow<PerAppRuntimeSummary>,
    ) : RustTierHost {
        override val connection: StateFlow<ConnectionState> = RustTierVpnService.connection
        override val profiles: StateFlow<List<Profile>> = profileStore.entries
        override val capabilities: RustTierHostCapabilities = RustTierHostCapabilities(
            supportsMultiNetwork = true,
            supportsSpeedResponderToggle = true,
            supportsPeerSpeedTest = true,
            supportsOidcSignIn = false,
            showAppearanceSetting = true,
            requiresVpnConsent = true,
            requiresNotificationPermissionPrompt = true,
            captureSpeedSequence = BuildConfig.RUSTTIER_SPEED_DIAGNOSTICS,
            copyStyle = RustTierCopyStyle.Vpn,
            supportsMoonFileImport = true,
        )
        override val peerNames: StateFlow<PeerNameSettings> = peerNameStore.view
        override val moons: StateFlow<List<MoonEntry>> = moonStore.view
        override val moonProbes: StateFlow<Map<String, MoonProbeState>> = moonStore.probes
        override val moonsRefreshing: StateFlow<Boolean> = moonStore.refreshing
        override val speedResponder: StateFlow<Boolean> = responder.asStateFlow()
        override val speedSupport: StateFlow<Map<SpeedSupportTarget, SpeedSupport>> = speedController.support
        override val speedTestState: StateFlow<PeerSpeedState?> = speedController.state

        override val perApp: RustTierPerAppHost = object : RustTierPerAppHost {
            override val summaryFlow: StateFlow<PerAppRuntimeSummary> = perAppSummary.asStateFlow()
            override suspend fun inspectSelection(policy: PerAppPolicy) = inspectPerApp(app, policy)
            override val showIncludeRootOption: Boolean = false

            override suspend fun loadSummary(): PerAppRuntimeSummary = withContext(Dispatchers.IO) {
                readSummary(app, perAppStore, perAppSummary.value).also { perAppSummary.value = it }
            }

            override suspend fun resetCorruptPolicy() = withContext(Dispatchers.IO) {
                perAppStore.resetCorruptPolicy()
                perAppSummary.value = localSummary(PerAppPolicy())
            }

            override suspend fun savePolicy(policy: PerAppPolicy): Result<PerAppRuntimeSummary> =
                withContext(Dispatchers.IO) {
                    runCatching {
                        val canonical = policy.normalized()
                        val inspection = inspectPerApp(app, canonical)
                        check(inspection.lastError == null) { inspection.lastError.orEmpty() }
                        perAppStore.save(canonical)
                        localSummary(canonical).also { perAppSummary.value = it }
                    }
                }
        }

        override fun prepareVpnConsent(context: Context, ids: Set<String>): Intent? =
            if (ids.isEmpty()) null else VpnService.prepare(context)

        override fun onForegroundChanged(visible: Boolean, observePeers: Boolean) {
            RustTierVpnService.observePeers(visible && observePeers)
        }

        override fun configureNetworks(ids: Set<String>) {
            check(RustTierVpnService.configure(app, ids)) { "Could not dispatch VPN selection" }
        }

        override fun saveProfile(profile: Profile, isActive: Boolean) {
            val previous = profileStore.find(profile.id)
            profileStore.save(profile)
            if (isActive && previous != null && profile.flags != previous.flags) {
                RustTierVpnService.configure(app, connection.value.selectedProfiles)
            }
        }

        override suspend fun removeProfile(profile: Profile, isActive: Boolean): Boolean =
            profileStore.remove(profile) {
                val selected = connection.value.selectedProfiles
                profile.id !in selected || RustTierVpnService.configure(app, selected - profile.id)
            }

        override fun refreshPeers(): Boolean = moonStore.refresh()

        override fun requestPeerIps(peer: String, network: String) {
            RustTierVpnService.requestPeerIps(peer, network)
        }

        override suspend fun submitPeerIpRequest(peer: String, network: String): Boolean =
            RustTierVpnService.requestPeerIps(peer, network)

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

        override fun inspectMoon(bytes: ByteArray): String? = NativeVpn.inspectMoon(bytes)

        override fun setSpeedResponder(enabled: Boolean) {
            PeerSpeedResponderPreference.save(app, enabled)
            responder.value = enabled
            RustTierVpnService.setPeerSpeedResponder(enabled)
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

        override fun speedSequenceFile(token: String): File? = speedController.sequenceFile(token)
    }
}
