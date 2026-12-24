// Standard APK backend backed by the in-app VpnService and JNI runtime.
package org.rusttier.android

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.compose.runtime.Composable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.rusttier.android.perapp.AtomicPerAppStore
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardSummary

internal object AppBackend {
    val requiresVpnConsent: Boolean = true
    val connection: StateFlow<ConnectionState> = RustTierVpnService.connection

    private var profilesStore: Profiles? = null
    private var responderState: MutableStateFlow<Boolean>? = null
    private var perAppStore: AtomicPerAppStore? = null
    private var perAppSummaryState: MutableStateFlow<PerAppRuntimeSummary>? = null
    private val portForwardingState = MutableStateFlow(PortForwardSummary(supported = false))

    private fun ensureInitialized(context: Context) {
        val app = context.applicationContext
        if (profilesStore == null) {
            profilesStore = Profiles(app)
        }
        if (responderState == null) {
            responderState = MutableStateFlow(PeerSpeedResponderPreference.load(app))
        }
        if (perAppStore == null) {
            val store = AtomicPerAppStore.default(app)
            perAppStore = store
            perAppSummaryState = MutableStateFlow(localSummary(store.load()))
        }
    }

    fun init(context: Context) {
        val app = context.applicationContext
        if (profilesStore == null) {
            profilesStore = Profiles(app)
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
        val summary = localSummary(store.load())
        if (perAppSummaryState == null) {
            perAppSummaryState = MutableStateFlow(summary)
        } else {
            perAppSummaryState?.value = summary
        }
    }

    private fun localSummary(policy: PerAppPolicy) = PerAppRuntimeSummary(
        policy = policy,
        supported = true,
        enforced = true,
        liveAppliesImmediately = false,
    )

    fun perAppSummaryFlow(context: Context): StateFlow<PerAppRuntimeSummary> {
        ensureInitialized(context)
        return checkNotNull(perAppSummaryState).asStateFlow()
    }

    suspend fun loadPerAppSummary(context: Context): PerAppRuntimeSummary {
        ensureInitialized(context)
        val store = checkNotNull(perAppStore)
        return withContext(Dispatchers.IO) {
            localSummary(store.load()).also { perAppSummaryState?.value = it }
        }
    }

    suspend fun savePerAppPolicy(
        context: Context,
        policy: PerAppPolicy,
    ): Result<PerAppRuntimeSummary> {
        ensureInitialized(context)
        val store = checkNotNull(perAppStore)
        return withContext(Dispatchers.IO) {
            runCatching {
                val canonical = policy.normalized()
                store.save(canonical)
                localSummary(canonical).also { perAppSummaryState?.value = it }
            }
        }
    }

    fun portForwardingSummaryFlow(context: Context): StateFlow<PortForwardSummary> =
        portForwardingState.asStateFlow()

    suspend fun loadPortForwardingSummary(context: Context): PortForwardSummary =
        portForwardingState.value

    suspend fun savePortForwardingConfig(
        context: Context,
        config: PortForwardConfig,
    ): Result<PortForwardSummary> =
        Result.failure(UnsupportedOperationException("RT-interface port forwarding requires the KSU daemon"))

    fun profilesFlow(context: Context): StateFlow<List<Profile>> {
        ensureInitialized(context)
        return checkNotNull(profilesStore).entries
    }

    fun responderFlow(context: Context): StateFlow<Boolean> {
        ensureInitialized(context)
        return checkNotNull(responderState).asStateFlow()
    }

    fun prepareConsent(context: Context, ids: Set<String>): Intent? =
        if (ids.isEmpty()) null else VpnService.prepare(context)

    fun onForegroundChanged(context: Context, visible: Boolean, observePeers: Boolean) {
        ensureInitialized(context)
        RustTierVpnService.observePeers(visible && observePeers)
    }

    fun configureNetworks(context: Context, ids: Set<String>) {
        RustTierVpnService.configure(context, ids)
    }

    fun saveProfile(context: Context, profile: Profile, isActive: Boolean) {
        ensureInitialized(context)
        val store = checkNotNull(profilesStore)
        val previous = store.find(profile.id)
        store.save(profile)
        if (isActive && previous != null && profile.flags != previous.flags) {
            RustTierVpnService.configure(context, connection.value.selectedProfiles)
        }
    }

    fun removeProfile(context: Context, id: String, isActive: Boolean) {
        ensureInitialized(context)
        if (isActive) {
            RustTierVpnService.configure(context, connection.value.selectedProfiles - id)
        }
        checkNotNull(profilesStore).remove(id)
    }

    fun refreshPeers(context: Context): Boolean = RustTierVpnService.refreshPeers()

    fun requestPeerIps(context: Context, peer: String, network: String) {
        RustTierVpnService.requestPeerIps(peer, network)
    }

    fun addMoon(context: Context, editsJson: String, id: String, seed: String?, name: String?, definition: String?) {
        RustTierVpnService.updateMoons(editsJson)
    }

    fun removeMoon(context: Context, editsJson: String, id: String) {
        RustTierVpnService.updateMoons(editsJson)
    }

    fun preferMoonEndpoint(context: Context, choicesJson: String, id: String, endpoint: MoonEndpointRow?) {
        RustTierVpnService.updateMoonPreferences(choicesJson)
    }

    fun probeMoon(context: Context, id: String, endpoint: MoonEndpointRow?, requestJson: String): Boolean =
        RustTierVpnService.probeMoon(requestJson)

    fun inspectMoonBytes(payload: ByteArray): String? = NativeVpn.inspectMoon(payload)

    fun savePeerName(context: Context, peer: String?, name: String?, encodedSettings: String) {
        RustTierVpnService.updatePeerNames(encodedSettings)
    }

    fun setPeerSpeedResponder(context: Context, enabled: Boolean) {
        ensureInitialized(context)
        PeerSpeedResponderPreference.save(context, enabled)
        responderState?.value = enabled
        RustTierVpnService.setPeerSpeedResponder(enabled)
    }

    fun checkPeerSpeedSupport(context: Context?, requestJson: String): Boolean =
        RustTierVpnService.checkPeerSpeedSupport(requestJson)

    fun cancelPeerSpeedSupport() {
        RustTierVpnService.checkPeerSpeedSupport("")
    }

    fun startPeerSpeedTest(context: Context, requestJson: String): Boolean =
        RustTierVpnService.testPeerSpeed(requestJson)

    fun cancelPeerSpeedTest() {
        RustTierVpnService.testPeerSpeed("")
    }

    @Composable
    fun SettingsHeader(context: Context) = Unit
}
