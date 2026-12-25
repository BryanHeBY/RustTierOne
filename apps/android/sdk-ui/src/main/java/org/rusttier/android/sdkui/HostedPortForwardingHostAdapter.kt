// Adapter bridging :sdk hosted port-forwarding stores/control into :ui's RustTierPortForwardingHost.
package org.rusttier.android.sdkui

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.rusttier.android.HostedPortControlReadback
import org.rusttier.android.HostedPortControlState
import org.rusttier.android.HostedPortForwardingControl
import org.rusttier.android.HostedPortPreferenceStore
import org.rusttier.android.MappedTransport
import org.rusttier.android.PortDraftSaveResult
import org.rusttier.android.PortDraftSnapshot
import org.rusttier.android.PortMappingDraft
import org.rusttier.android.RustTierPortDraftStore
import org.rusttier.android.ui.PortForwardActiveStatus
import org.rusttier.android.ui.PortForwardBoundEndpoint
import org.rusttier.android.ui.PortForwardCapabilities
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardPhase
import org.rusttier.android.ui.PortForwardProtocol
import org.rusttier.android.ui.PortForwardRule
import org.rusttier.android.ui.PortForwardSummary
import org.rusttier.android.ui.RustTierPortForwardingHost

data class HostedPortForwardingRuntimeSnapshot(
    val supported: Boolean = true,
    val activeNetworkId: String? = null,
    val availableEntrances: List<String> = emptyList(),
    val readback: HostedPortControlReadback = HostedPortControlReadback(),
    val activeConfigurationGeneration: Long? = null,
    val boundInterfaceName: String? = null,
    val boundEntranceAddress: String? = null,
    val lastError: String? = null,
)

/**
 * Thin runtime bridge implemented by the host (typically forwarded over AIDL to the
 * VPN process that owns [HostedPortForwardingControl]).
 */
interface HostedPortForwardingRuntimeBridge {
    val runtimeState: StateFlow<HostedPortForwardingRuntimeSnapshot>

    suspend fun enablePersistent(
        configurationGeneration: Long,
        entrance: String?,
        expectedPreferenceRevision: Long,
    ): String?

    suspend fun disablePersistent(expectedPreferenceRevision: Long): String?
}

/** Default in-process bridge wrapping a [HostedPortForwardingControl] directly. */
class InProcessHostedPortForwardingBridge(
    private val preferences: HostedPortPreferenceStore,
    private val control: () -> HostedPortForwardingControl?,
    private val sequence: () -> Long,
    override val runtimeState: StateFlow<HostedPortForwardingRuntimeSnapshot>,
) : HostedPortForwardingRuntimeBridge {
    override suspend fun enablePersistent(
        configurationGeneration: Long,
        entrance: String?,
        expectedPreferenceRevision: Long,
    ): String? {
        val controller = control() ?: return "stale_owner"
        val selection = HostedPortForwardingControl.Selection.create(configurationGeneration, entrance)
            ?: return "invalid_selection"
        return controller.enablePersistent(
            sequence = sequence(),
            selected = selection,
            preferences = preferences,
            expectedRevision = expectedPreferenceRevision,
        )
    }

    override suspend fun disablePersistent(expectedPreferenceRevision: Long): String? =
        HostedPortForwardingControl.disablePersistent(
            preferences = preferences,
            expectedRevision = expectedPreferenceRevision,
            controller = control(),
        )
}

object HostedPortForwardingMapper {
    val hostedCapabilities: PortForwardCapabilities = PortForwardCapabilities(
        allowedProtocols = setOf(
            PortForwardProtocol.Tcp,
            PortForwardProtocol.Udp,
            PortForwardProtocol.Both,
        ),
        supportsPerRuleToggle = true,
        supportsRuleLabels = true,
        forbidsDebugPorts = true,
        supportsIpv6Sources = false,
        requiresRulesToEnable = true,
        supportsEntranceSelection = true,
        hostedScopeNotice = true,
    )

    fun toRule(draft: PortMappingDraft): PortForwardRule = PortForwardRule(
        protocol = when (draft.transport) {
            MappedTransport.TCP -> PortForwardProtocol.Tcp
            MappedTransport.UDP -> PortForwardProtocol.Udp
            MappedTransport.BOTH -> PortForwardProtocol.Both
        },
        listenPort = draft.entry.first,
        listenPortEnd = draft.entry.last.takeIf { it != draft.entry.first },
        targetAddress = draft.targetAddress ?: PortMappingDraft.DEFAULT_EDITOR_TARGET,
        targetPort = draft.service.first,
        enabled = draft.enabled,
        label = draft.label,
    )

    fun toDraft(rule: PortForwardRule): PortMappingDraft? {
        val transport = when (rule.protocol) {
            PortForwardProtocol.Tcp -> MappedTransport.TCP
            PortForwardProtocol.Udp -> MappedTransport.UDP
            PortForwardProtocol.Both -> MappedTransport.BOTH
        }
        val clean = rule.normalized()
        return PortMappingDraft.validate(
            transport = transport,
            entry = clean.listenDisplay(),
            service = if (clean.effectiveListenEnd == clean.listenPort) {
                clean.targetPort.toString()
            } else {
                "${clean.targetPort}-${clean.targetPortEnd}"
            },
            target = clean.targetAddress,
            enabled = clean.enabled,
            label = clean.label,
        )
    }

    fun buildSummary(
        drafts: PortDraftSnapshot?,
        preference: HostedPortPreferenceStore.Snapshot,
        runtime: HostedPortForwardingRuntimeSnapshot,
        draftError: String? = null,
    ): PortForwardSummary {
        val desired = preference.desired
        val enabled = desired != null
        val rules = drafts?.rules.orEmpty().map(::toRule)
        val allowedSources = drafts?.sources?.text
            ?.split(',')
            ?.map(String::trim)
            ?.filter(String::isNotEmpty)
            .orEmpty()
        val entrance = desired?.entrance ?: runtime.availableEntrances.singleOrNull()
        val readbackState = runtime.readback.state
        val generationMismatch = desired != null && drafts != null &&
            (desired.configurationGeneration != drafts.generation ||
                (readbackState == HostedPortControlState.Applied &&
                    runtime.activeConfigurationGeneration != null &&
                    runtime.activeConfigurationGeneration != drafts.generation))
        val phase = when {
            !runtime.supported -> PortForwardPhase.Unavailable
            readbackState == HostedPortControlState.WithdrawalPending -> PortForwardPhase.Stopping
            generationMismatch -> PortForwardPhase.NeedsReapply
            readbackState == HostedPortControlState.Applied -> PortForwardPhase.Active
            readbackState == HostedPortControlState.Prepared ||
                readbackState == HostedPortControlState.ReadyForAdmission -> PortForwardPhase.Applying
            enabled -> PortForwardPhase.Waiting
            else -> PortForwardPhase.Off
        }
        val boundEndpoints = if (runtime.boundInterfaceName != null && runtime.boundEntranceAddress != null &&
            (readbackState == HostedPortControlState.Applied || phase == PortForwardPhase.NeedsReapply)
        ) {
            listOf(PortForwardBoundEndpoint(runtime.boundInterfaceName, runtime.boundEntranceAddress))
        } else {
            emptyList()
        }
        val activeListeners = if (readbackState == HostedPortControlState.Applied && drafts != null) {
            drafts.rules.filter(PortMappingDraft::enabled)
                .flatMap(PortMappingDraft::expandTransports)
                .sumOf { it.entry.last - it.entry.first + 1 }
        } else {
            0
        }
        val statusDetail = when (phase) {
            PortForwardPhase.NeedsReapply -> "Saved rules or sources differ from the active session. Reapply to update listeners."
            PortForwardPhase.Waiting -> "Waiting for an active hosted network connection."
            PortForwardPhase.Stopping -> "Withdrawing active listeners."
            PortForwardPhase.Applying -> "Confirming tunnel scope and opening listeners."
            else -> null
        }
        val lastError = draftError
            ?: preference.issue?.let { describePreferenceIssue(it) }
            ?: runtime.readback.issue?.let(::describeIssue)
            ?: runtime.lastError
        return PortForwardSummary(
            config = PortForwardConfig(
                enabled = enabled,
                allowedSources = allowedSources,
                rules = rules,
                entranceAddress = entrance,
            ),
            supported = runtime.supported,
            active = PortForwardActiveStatus(
                active = readbackState == HostedPortControlState.Applied,
                activeListeners = activeListeners,
                boundEndpoints = boundEndpoints,
                lastError = lastError,
                phase = phase,
                statusDetail = statusDetail,
            ),
            lastError = lastError,
            capabilities = hostedCapabilities,
            availableEntrances = runtime.availableEntrances,
        )
    }

    fun describeIssue(code: String): String = when (code) {
        "stale_owner" -> "Connect a hosted network before enabling port forwarding."
        "configuration_changed" -> "Rules changed while applying. Review and reapply."
        "configuration_unreadable" -> "Could not read saved port-forwarding rules."
        "invalid_rules" -> "Check that enabled rules are valid and within limits."
        "enter_target_address" -> "Every forwarding rule requires a target IP address."
        "mapping_targets_own_entry" -> "A forwarding rule cannot target its own entrance port."
        "select_signed_address" -> "Select which signed IPv4 entrance address to listen on."
        "source_subnets_unavailable" -> "Source subnet filtering is unavailable in this build."
        "binding_unconfirmed" -> "Could not verify the active tunnel scope for listeners."
        "local_entry_unavailable" -> "Could not open local entrance listeners on the tunnel."
        "debug_safety_denied" -> "Debug ports are blocked by runtime safety policy."
        "preference_corrupt" -> "Saved forwarding preference is corrupt."
        "preference_unavailable" -> "Saved forwarding preference is unavailable."
        "preference_revision_exhausted" -> "Forwarding preference revision counter is exhausted."
        "preference_changed" -> "Forwarding preference changed concurrently. Retry."
        "superseded" -> "Superseded by a newer port-forwarding action."
        "request_pending" -> "A previous forwarding transition is still settling."
        "invalid_selection" -> "Selected configuration or entrance address is invalid."
        else -> code
    }

    private fun describePreferenceIssue(issue: HostedPortPreferenceStore.Issue): String = when (issue) {
        HostedPortPreferenceStore.Issue.Corrupt -> describeIssue("preference_corrupt")
        HostedPortPreferenceStore.Issue.Unavailable -> describeIssue("preference_unavailable")
        HostedPortPreferenceStore.Issue.RevisionExhausted -> describeIssue("preference_revision_exhausted")
    }
}

class HostedPortForwardingHostAdapter(
    private val draftStore: RustTierPortDraftStore,
    private val preferenceStore: HostedPortPreferenceStore,
    private val bridge: HostedPortForwardingRuntimeBridge,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate),
) : RustTierPortForwardingHost {
    private val summaryState = MutableStateFlow(readSummary(bridge.runtimeState.value))
    override val summaryFlow: StateFlow<PortForwardSummary> = summaryState.asStateFlow()

    init {
        scope.launch {
            bridge.runtimeState.collectLatest { runtime ->
                val updated = withContext(ioDispatcher) { readSummary(runtime) }
                summaryState.value = updated
            }
        }
    }

    override suspend fun loadSummary(): PortForwardSummary = withContext(ioDispatcher) {
        readSummary(bridge.runtimeState.value).also { summaryState.value = it }
    }

    override suspend fun saveConfig(config: PortForwardConfig): Result<PortForwardSummary> =
        withContext(ioDispatcher) {
            runCatching {
                val currentDrafts = draftStore.load()
                val currentPreference = preferenceStore.load()
                val targetDrafts = config.rules.map { rule ->
                    HostedPortForwardingMapper.toDraft(rule)
                        ?: error("Invalid port-forwarding rule: ${rule.listenDisplay()} -> ${rule.targetDisplay()}")
                }
                val targetSources = config.allowedSources.joinToString(", ")
                val draftsChanged = targetDrafts != currentDrafts.rules ||
                    targetSources != currentDrafts.sources.text
                val updatedDrafts = if (draftsChanged) {
                    when (val saved = draftStore.save(currentDrafts, targetDrafts, targetSources)) {
                        is PortDraftSaveResult.Saved -> saved.snapshot
                        PortDraftSaveResult.Invalid -> error("Rules or source CIDRs are invalid.")
                        PortDraftSaveResult.Conflict -> error("Forwarding rules overlap on the same protocol.")
                        PortDraftSaveResult.Changed -> error("Saved rules changed concurrently. Retry.")
                    }
                } else {
                    currentDrafts
                }

                val runtime = bridge.runtimeState.value
                val wasEnabled = currentPreference.desired != null
                if (!config.enabled) {
                    if (wasEnabled || runtime.readback.state in activeReadbackStates) {
                        val issue = bridge.disablePersistent(currentPreference.revision)
                        if (issue != null) error(HostedPortForwardingMapper.describeIssue(issue))
                    }
                } else {
                    if (updatedDrafts.rules.none(PortMappingDraft::enabled)) {
                        error("Add at least one enabled rule before enabling port forwarding.")
                    }
                    val entrance = config.entranceAddress
                        ?: currentPreference.desired?.entrance
                        ?: runtime.availableEntrances.singleOrNull()
                    val needEnable = !wasEnabled || currentPreference.desired?.entrance != entrance
                    if (needEnable) {
                        val issue = bridge.enablePersistent(
                            configurationGeneration = updatedDrafts.generation,
                            entrance = entrance,
                            expectedPreferenceRevision = currentPreference.revision,
                        )
                        if (issue != null) error(HostedPortForwardingMapper.describeIssue(issue))
                    }
                }
                readSummary(bridge.runtimeState.value).also { summaryState.value = it }
            }
        }

    override suspend fun reapply(): Result<PortForwardSummary> = withContext(ioDispatcher) {
        runCatching {
            val drafts = draftStore.load()
            val preference = preferenceStore.load()
            if (drafts.rules.none(PortMappingDraft::enabled)) {
                error("Add at least one enabled rule before enabling port forwarding.")
            }
            val runtime = bridge.runtimeState.value
            val entrance = preference.desired?.entrance ?: runtime.availableEntrances.singleOrNull()
            val issue = bridge.enablePersistent(
                configurationGeneration = drafts.generation,
                entrance = entrance,
                expectedPreferenceRevision = preference.revision,
            )
            if (issue != null) error(HostedPortForwardingMapper.describeIssue(issue))
            readSummary(bridge.runtimeState.value).also { summaryState.value = it }
        }
    }

    private fun readSummary(runtime: HostedPortForwardingRuntimeSnapshot): PortForwardSummary {
        var draftError: String? = null
        val drafts = runCatching { draftStore.load() }.getOrElse { error ->
            draftError = error.message ?: "Could not read saved port-forwarding rules."
            null
        }
        val preference = preferenceStore.load()
        return HostedPortForwardingMapper.buildSummary(drafts, preference, runtime, draftError)
    }

    private companion object {
        val activeReadbackStates = setOf(
            HostedPortControlState.ReadyForAdmission,
            HostedPortControlState.Prepared,
            HostedPortControlState.Applied,
        )
    }
}
