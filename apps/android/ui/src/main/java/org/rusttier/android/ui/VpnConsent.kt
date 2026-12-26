package org.rusttier.android.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import java.util.UUID

/** Object identity distinguishes retries, even when the requested IDs have not changed. */
internal class VpnConsentRequest(
    ids: Set<String>,
    connection: ConnectionState,
    profiles: List<Profile>,
) {
    val target = ids.toSet()
    private val generation = connection.selectionGeneration
    private val previous = connection.selectedProfiles.toSet()
    private val flags = profiles.filter { it.id in target }.associate { it.id to it.flags }

    fun matches(connection: ConnectionState, profiles: List<Profile>): Boolean =
        connection.selectionGeneration == generation &&
            connection.selectedProfiles == previous &&
            connection.status != "DISCONNECTING" &&
            flags.keys == target &&
            profiles.filter { it.id in target }.associate { it.id to it.flags } == flags

    fun denialReason(
        granted: Boolean,
        connection: ConnectionState,
        profiles: List<Profile>,
        verifyPermission: () -> Boolean,
    ): Int? = when {
        !granted -> R.string.rusttier_consent_denied
        !matches(connection, profiles) -> R.string.rusttier_consent_changed
        runCatching(verifyPermission).getOrDefault(false) -> null
        else -> R.string.rusttier_consent_denied
    }
}

internal class VpnConsentGate {
    var pending by mutableStateOf<VpnConsentRequest?>(null)
        private set

    fun begin(request: VpnConsentRequest): Boolean {
        if (pending != null) return false
        pending = request
        return true
    }

    fun consume(request: VpnConsentRequest): Boolean {
        if (pending !== request) return false
        pending = null
        return true
    }
}

internal data class NetworkSelection(
    val pending: Boolean,
    val issue: String?,
    val configure: (Set<String>) -> Unit,
)

/** A pending approval belongs to this UI instance. Never replay its target after recreation. */
@Composable
internal fun rememberNetworkSelection(
    host: RustTierHost,
    connection: ConnectionState,
    profiles: List<Profile>,
    preferencesPrefix: String,
): NetworkSelection {
    val context = LocalContext.current
    val registry = LocalActivityResultRegistryOwner.current?.activityResultRegistry
    val gate = remember(host, registry) { VpnConsentGate() }
    var launcher by remember(gate) { mutableStateOf<ActivityResultLauncher<Intent>?>(null) }
    var wasWaiting by rememberSaveable { mutableStateOf(false) }
    var issue by remember(gate) { mutableStateOf<String?>(null) }
    val notification = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }

    fun clear(request: VpnConsentRequest): Boolean {
        if (!gate.consume(request)) return false
        wasWaiting = false
        launcher?.unregister()
        launcher = null
        return true
    }

    DisposableEffect(gate) {
        onDispose {
            gate.pending?.let(gate::consume)
            launcher?.unregister()
        }
    }
    LaunchedEffect(gate, connection.selectionGeneration, connection.selectedProfiles, connection.status, profiles) {
        val request = gate.pending
        if (request == null) {
            if (!wasWaiting) return@LaunchedEffect
            wasWaiting = false
        } else if (request.matches(connection, profiles) || !clear(request)) {
            return@LaunchedEffect
        }
        issue = context.getString(R.string.rusttier_consent_changed)
    }

    fun start(ids: Set<String>) {
        try {
            host.configureNetworks(ids)
        } catch (_: Exception) {
            issue = context.getString(R.string.rusttier_consent_start_failed)
            return
        }
        val capabilities = host.capabilities
        if (capabilities.requiresNotificationPermissionPrompt && capabilities.requiresVpnConsent &&
            ids.isNotEmpty() && Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            // Notification permission is independent of VPN authorization and startup.
            val prompts = (context.applicationContext ?: context)
                .getSharedPreferences(prefixedPreferencesName(preferencesPrefix, "permissions"), Context.MODE_PRIVATE)
            if (!prompts.getBoolean("notification", false)) {
                runCatching {
                    notification.launch(Manifest.permission.POST_NOTIFICATIONS)
                    prompts.edit().putBoolean("notification", true).apply()
                }
            }
        }
    }

    fun configure(ids: Set<String>) {
        if (gate.pending != null || host.connection.value.status == "DISCONNECTING") return
        issue = null
        val request = VpnConsentRequest(ids, host.connection.value, host.profiles.value)
        try {
            val intent = host.prepareVpnConsent(context, request.target)
            if (intent == null) {
                start(request.target)
                return
            }
            if (!gate.begin(request)) return
            wasWaiting = true
            // A late result for an older launch must never consume a new request.
            launcher = checkNotNull(registry).register(
                "rusttier-vpn-${UUID.randomUUID()}",
                ActivityResultContracts.StartActivityForResult(),
            ) { result ->
                if (!clear(request)) return@register
                val denial = request.denialReason(
                    result.resultCode == Activity.RESULT_OK,
                    host.connection.value,
                    host.profiles.value,
                ) { host.prepareVpnConsent(context, request.target) == null }
                issue = denial?.let(context::getString)
                if (issue == null) start(request.target)
            }
            checkNotNull(launcher).launch(intent)
        } catch (_: Exception) {
            clear(request)
            issue = context.getString(R.string.rusttier_consent_launch_failed)
        }
    }
    return NetworkSelection(gate.pending != null, issue, ::configure)
}
