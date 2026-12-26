// Public host contract decoupling RustTier's native Compose UI from backend implementations.
package org.rusttier.android.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.runtime.Immutable
import java.io.File
import kotlinx.coroutines.flow.StateFlow
import org.rusttier.android.perapp.PerAppPolicy

enum class RustTierCopyStyle {
    Vpn,
    Daemon,
    Hosted,
}

@Immutable
data class RoutingPolicyCapabilities(
    val allowManaged: Boolean = true,
    val allowGlobal: Boolean = true,
    val allowDefault: Boolean = true,
    val allowDns: Boolean = true,
    val showDnsHint: Boolean = true,
) {
    val hasAnySwitch: Boolean get() = allowManaged || allowGlobal || allowDefault || allowDns
}

@Immutable
data class RustTierHostCapabilities(
    val supportsMultiNetwork: Boolean = true,
    val routingPolicy: RoutingPolicyCapabilities = RoutingPolicyCapabilities(),
    val supportsSpeedResponderToggle: Boolean = true,
    val supportsPeerSpeedTest: Boolean = true,
    val supportsOidcSignIn: Boolean = false,
    val showAppearanceSetting: Boolean = true,
    val requiresVpnConsent: Boolean = true,
    val requiresNotificationPermissionPrompt: Boolean = true,
    val captureSpeedSequence: Boolean = false,
    val copyStyle: RustTierCopyStyle = RustTierCopyStyle.Vpn,
    val supportsMoonProbe: Boolean = true,
    val supportsMoonSpeedTest: Boolean = supportsPeerSpeedTest,
    val supportsMoonManagement: Boolean = true,
    val supportsPeerIpRequest: Boolean = true,
    val supportsPeerObservation: Boolean = true,
    /** Enable only when the host can inspect and submit a user-confirmed binary .moon file. */
    val supportsMoonFileImport: Boolean = false,
)

interface RustTierPerAppHost {
    val summaryFlow: StateFlow<PerAppRuntimeSummary>
    val pruneUninstalledOnOpen: Boolean get() = true
    val showIncludeRootOption: Boolean get() = false

    suspend fun loadSummary(): PerAppRuntimeSummary
    suspend fun resetCorruptPolicy(): Unit = error("Per-app reset unavailable")
    suspend fun savePolicy(policy: PerAppPolicy): Result<PerAppRuntimeSummary>
    suspend fun inspectSelection(policy: PerAppPolicy): PerAppSelectionInspection? = null
}

interface RustTierPortForwardingHost {
    val summaryFlow: StateFlow<PortForwardSummary>

    suspend fun loadSummary(): PortForwardSummary
    suspend fun saveConfig(config: PortForwardConfig): Result<PortForwardSummary>
    suspend fun reapply(): Result<PortForwardSummary> = loadSummary().let { Result.success(it) }
}

interface RustTierStartOnBootHost {
    val state: StateFlow<StartOnBootState>

    suspend fun setEnabled(enabled: Boolean): Result<Unit>
}

interface RustTierRouteReviewHost {
    val review: StateFlow<RouteReviewState?>

    suspend fun confirm(): Result<Unit>
    suspend fun retry(): Result<Unit>
    fun cancel()
}

interface RustTierHost {
    val connection: StateFlow<ConnectionState>
    val profiles: StateFlow<List<Profile>>
    val capabilities: RustTierHostCapabilities

    val peerNames: StateFlow<PeerNameSettings>
    val moons: StateFlow<List<MoonEntry>>
    val moonProbes: StateFlow<Map<String, MoonProbeState>>
    val moonsRefreshing: StateFlow<Boolean>

    val speedResponder: StateFlow<Boolean>
    val speedSupport: StateFlow<Map<SpeedSupportTarget, SpeedSupport>>
    val speedTestState: StateFlow<PeerSpeedState?>

    fun prepareVpnConsent(context: Context, ids: Set<String>): Intent? = null
    fun onForegroundChanged(visible: Boolean, observePeers: Boolean) {}
    fun configureNetworks(ids: Set<String>)
    fun saveProfile(profile: Profile, isActive: Boolean)
    /**
     * Remove only the version shown in the confirmation dialog. Keep [profile] across
     * asynchronous work and check its revision at commit, e.g. [LocalProfileStore.remove].
     * Recheck current selection before stopping a network. [isActive] is a UI hint.
     */
    suspend fun removeProfile(profile: Profile, isActive: Boolean): Boolean

    fun refreshPeers(): Boolean
    fun requestPeerIps(peer: String, network: String)
    /** True means the request was accepted, not that the peer replied. */
    suspend fun submitPeerIpRequest(peer: String, network: String): Boolean {
        requestPeerIps(peer, network)
        return true
    }
    fun savePeerName(peer: String?, name: String?)

    fun addMoon(id: String, seed: String?, name: String?, definitionHex: String?)
    fun removeMoon(id: String)
    fun retryMoonEdit(id: String): Boolean = false
    fun preferMoonEndpoint(id: String, endpoint: MoonEndpointRow?)
    fun probeMoon(id: String, endpoint: MoonEndpointRow?): Boolean
    /** Preview a file offline without installing it. Return its 16-digit world ID or null. */
    fun inspectMoon(bytes: ByteArray): String? = null

    fun setSpeedResponder(enabled: Boolean)
    fun checkPeerSpeedSupport(target: SpeedSupportTarget, repeat: Boolean = false)
    fun cancelPeerSpeedSupport(target: SpeedSupportTarget)
    fun startPeerSpeedTest(target: String, peer: String, network: String, seconds: Int, moon: MoonSpeedPath?)
    fun cancelPeerSpeedTest(target: String)
    fun clearPeerSpeedTest(target: String? = null)
    fun speedSequenceFile(token: String): File? = null

    fun openAuthUrl(context: Context, url: String) {
        val uri = runCatching { Uri.parse(url) }.getOrNull() ?: return
        if (uri.scheme == "https" && !uri.host.isNullOrBlank()) {
            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, uri)) }
        }
    }

    val perApp: RustTierPerAppHost? get() = null
    val portForwarding: RustTierPortForwardingHost? get() = null
    val startOnBoot: RustTierStartOnBootHost? get() = null
    val routeReview: RustTierRouteReviewHost? get() = null
}
