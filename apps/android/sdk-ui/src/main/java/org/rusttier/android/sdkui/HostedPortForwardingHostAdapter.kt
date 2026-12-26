// Adapter bridging :sdk hosted port-forwarding stores/control into :ui's RustTierPortForwardingHost.
package org.rusttier.android.sdkui

import android.content.Context
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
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

/** IPC-safe identity allocated by the host. Use positive generations and a new
 * instance ID on every service restart. Each listener attempt has a fresh installation. */
data class HostedPortRuntimeOwner(
    val runtimeInstance: String,
    val ownerGeneration: Long,
    val installationGeneration: Long,
)

data class HostedPortForwardingRuntimeSnapshot(
    val supported: Boolean = true,
    val activeNetworkId: String? = null,
    val availableEntrances: List<String> = emptyList(),
    val readback: HostedPortControlReadback = HostedPortControlReadback(),
    val activeConfigurationGeneration: Long? = null,
    val boundInterfaceName: String? = null,
    val boundEntranceAddress: String? = null,
    val lastError: String? = null,
    /** Capture these values with the operation. Never stamp a queued callback at delivery time. */
    val owner: HostedPortRuntimeOwner? = null,
    val preferenceRevision: Long? = null,
) {
    internal fun matches(expected: HostedPortRuntimeOwner?, preference: HostedPortPreferenceStore.Snapshot): Boolean {
        if (owner == null || owner != expected || owner.runtimeInstance.isBlank() ||
            owner.ownerGeneration <= 0 || owner.installationGeneration <= 0 ||
            preference.issue != null || preferenceRevision != preference.revision
        ) return false
        if (readback.retirementConfirmed && !retired) return false
        if (readback.state !in activeReadbackStates) return true
        val desired = preference.desired ?: return false
        if (readback.state == HostedPortControlState.Applied &&
            readback.activeListeners !in 1..PortMappingDraft.MAX_TOTAL_PORTS
        ) return false
        return desired.network.toULong() == activeNetworkId?.toULongOrNull(16) &&
            activeConfigurationGeneration == desired.configurationGeneration &&
            (desired.entrance == null || boundEntranceAddress == null || boundEntranceAddress == desired.entrance)
    }

    internal val retired: Boolean
        get() = readback.retirementConfirmed && readback.activeListeners == 0 &&
            (readback.state == HostedPortControlState.Withdrawn || readback.state == HostedPortControlState.Disabled)

    // A new attempt requires a fresh installation. Earlier admission snapshots
    // and empty reads cannot undo a successful installation on this one.
    internal fun supersedes(next: HostedPortForwardingRuntimeSnapshot): Boolean = when {
        next.retired -> false
        retired || readback.state == HostedPortControlState.WithdrawalPending -> true
        readback.state != HostedPortControlState.Applied || !next.supported -> false
        next.readback.state == HostedPortControlState.Disabled -> next.readback.issue == null && next.lastError == null
        else -> next.readback.state == HostedPortControlState.ReadyForAdmission ||
            next.readback.state == HostedPortControlState.Prepared
    }
}

private fun HostedPortForwardingRuntimeSnapshot?.stopping(preference: HostedPortPreferenceStore.Snapshot): Boolean =
    this?.readback?.state == HostedPortControlState.WithdrawalPending ||
        (preference.desired == null && preference.revision > 0 && this?.retired != true)

// Reconnecting on the same network can preserve both the rules and the
// preference revision. A click from the previous installation must still expire.
private fun PortDraftSnapshot.editTag(owner: HostedPortRuntimeOwner?): String =
    if (owner == null) generation.toString()
    else "$generation:${owner.ownerGeneration}:${owner.installationGeneration}:${owner.runtimeInstance}"

private val activeReadbackStates = setOf(
    HostedPortControlState.ReadyForAdmission,
    HostedPortControlState.Prepared,
    HostedPortControlState.Applied,
)

/**
 * Thin runtime bridge implemented by the host (typically forwarded over AIDL to the
 * VPN process that owns [HostedPortForwardingControl]).
 */
interface HostedPortForwardingRuntimeBridge {
    /**
     * Authoritative owner from the host lifecycle, independent of readback delivery.
     * Publish a new identity before replacing an installation. Retain a retiring
     * identity until its final receipt is observed. Publish null on loss of contact.
     */
    val currentOwner: StateFlow<HostedPortRuntimeOwner?>
    val runtimeState: StateFlow<HostedPortForwardingRuntimeSnapshot>

    /** Also used to change an active entrance. Allocate a fresh installation
     * sequence, keep the packet actor running and await the SDK's decision.
     * Never relabel the retiring attempt's receipts with the new identity. */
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
    override val currentOwner: StateFlow<HostedPortRuntimeOwner?>,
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
        strings: HostedUiStrings = HostedUiStrings.English,
        currentOwner: HostedPortRuntimeOwner? = null,
    ): PortForwardSummary {
        val desired = preference.desired
        val enabled = desired != null
        val rules = drafts?.rules.orEmpty().map(::toRule)
        val allowedSources = drafts?.sources?.text
            ?.split(',')
            ?.map(String::trim)
            ?.filter(String::isNotEmpty)
            .orEmpty()
        val entrance = desired?.entrance
        val observed = runtime.takeIf { it.matches(currentOwner, preference) }
        val supported = observed?.supported ?: (runtime.owner != null || runtime.supported)
        val readbackState = observed?.readback?.state
        val applied = supported && readbackState == HostedPortControlState.Applied
        val generationMismatch = desired != null && drafts != null &&
            desired.configurationGeneration != drafts.generation
        val phase = when {
            !supported || preference.issue != null -> PortForwardPhase.Unavailable
            // Saving Off fences intent. Only a matching, settled receipt proves cleanup.
            observed.stopping(preference) -> PortForwardPhase.Stopping
            generationMismatch -> PortForwardPhase.NeedsReapply
            applied -> PortForwardPhase.Active
            readbackState == HostedPortControlState.Prepared ||
                readbackState == HostedPortControlState.ReadyForAdmission -> PortForwardPhase.Applying
            enabled -> PortForwardPhase.Waiting
            else -> PortForwardPhase.Off
        }
        val boundEndpoints = if (
            applied && observed.boundInterfaceName != null && observed.boundEntranceAddress != null
        ) {
            listOf(PortForwardBoundEndpoint(observed.boundInterfaceName, observed.boundEntranceAddress))
        } else {
            emptyList()
        }
        // The editable draft can already describe an entirely different listener set.
        val activeListeners = if (applied) observed.readback.activeListeners else 0
        val statusDetail = strings.portForwardPhaseDetail(phase)
        val lastError = draftError
            ?: preference.issue?.let { describeIssue(preferenceIssueCode(it), strings) }
            ?: observed?.readback?.issue?.let { describeIssue(it, strings) }
            ?: observed?.lastError
        return PortForwardSummary(
            config = PortForwardConfig(
                enabled = enabled,
                allowedSources = allowedSources,
                rules = rules,
                entranceAddress = entrance,
                etag = drafts?.editTag(observed?.owner),
                connectionGeneration = preference.revision,
                ownerNetwork = observed?.activeNetworkId,
            ),
            supported = supported,
            active = PortForwardActiveStatus(
                active = applied,
                activeListeners = activeListeners,
                boundEndpoints = boundEndpoints,
                lastError = lastError,
                phase = phase,
                statusDetail = statusDetail,
            ),
            lastError = lastError,
            capabilities = hostedCapabilities,
            availableEntrances = observed?.availableEntrances.orEmpty(),
        )
    }

    fun describeIssue(code: String, strings: HostedUiStrings = HostedUiStrings.English): String =
        strings.portForwardIssue(code)

    internal fun preferenceIssueCode(issue: HostedPortPreferenceStore.Issue): String = when (issue) {
        HostedPortPreferenceStore.Issue.Corrupt -> "preference_corrupt"
        HostedPortPreferenceStore.Issue.Unavailable -> "preference_unavailable"
        HostedPortPreferenceStore.Issue.RevisionExhausted -> "preference_revision_exhausted"
    }
}

class HostedPortForwardingHostAdapter(
    private val draftStore: RustTierPortDraftStore,
    private val preferenceStore: HostedPortPreferenceStore,
    private val bridge: HostedPortForwardingRuntimeBridge,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate),
    private val strings: HostedUiStrings = HostedUiStrings.English,
) : RustTierPortForwardingHost, AutoCloseable {
    constructor(
        context: Context,
        draftStore: RustTierPortDraftStore,
        preferenceStore: HostedPortPreferenceStore,
        bridge: HostedPortForwardingRuntimeBridge,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate),
    ) : this(
        draftStore = draftStore,
        preferenceStore = preferenceStore,
        bridge = bridge,
        ioDispatcher = ioDispatcher,
        scope = scope,
        strings = HostedUiStrings.from(context),
    )
    private var accepted: HostedPortForwardingRuntimeSnapshot? = null
    // Selecting an address while Off must not create an On preference or advance
    // the revision that proves withdrawal. Fence stale UI edits with an opaque tag.
    private data class EntranceDraft(
        val owner: HostedPortRuntimeOwner,
        val network: String,
        val revision: Long,
        val generation: Long,
        val available: Set<String>,
        val address: String? = null,
    ) {
        // A copy is a new edit, even when clearing the selection back to null.
        val tag: String = UUID.randomUUID().toString()
    }

    private var entranceDraft: EntranceDraft? = null

    private fun currentEntranceDraft(
        runtime: HostedPortForwardingRuntimeSnapshot,
        preference: HostedPortPreferenceStore.Snapshot,
        drafts: PortDraftSnapshot?,
    ): EntranceDraft? {
        val previous = entranceDraft
        val available = runtime.availableEntrances.toSet()
        entranceDraft = when {
            drafts == null || preference.desired != null || preference.issue != null || !runtime.supported ||
                runtime.stopping(preference) || runtime.owner == null || runtime.activeNetworkId == null -> null
            previous == null || runtime.owner != previous.owner || runtime.activeNetworkId != previous.network ||
                preference.revision != previous.revision || drafts.generation != previous.generation ->
                EntranceDraft(runtime.owner, runtime.activeNetworkId, preference.revision, drafts.generation, available)
            previous.available != available -> previous.copy(available = available)
            else -> previous
        }
        return entranceDraft
    }

    private fun resolveEntrance(runtime: HostedPortForwardingRuntimeSnapshot, requested: String?): String {
        if (runtime.activeNetworkId == null || !runtime.supported) error(strings.portForwardIssue("stale_owner"))
        // Never replace an expired explicit choice with a different, now unique, address.
        return (requested ?: runtime.availableEntrances.singleOrNull())
            ?.takeIf { it in runtime.availableEntrances }
            ?: error(strings.portForwardIssue("select_signed_address"))
    }

    private val summaryState = MutableStateFlow(readSummary())
    override val summaryFlow: StateFlow<PortForwardSummary> = summaryState.asStateFlow()

    private val edits = Mutex()
    private val observer = scope.launch {
        combine(bridge.currentOwner, bridge.runtimeState) { _, _ -> Unit }.collectLatest {
            loadSummary()
        }
    }

    override fun close() { observer.cancel() }

    override suspend fun loadSummary(): PortForwardSummary = withContext(ioDispatcher) {
        edits.withLock { readSummary().also { summaryState.value = it } }
    }

    // A host can lose the Binder reply or be cancelled after persisting a change.
    // Refresh from disk even then, before releasing the edit lock.
    private suspend fun edit(action: suspend () -> Unit): Result<PortForwardSummary> =
        withContext(ioDispatcher) {
            edits.withLock {
                val result = runCatching { action() }
                val summary = readSummary().also { summaryState.value = it }
                result.exceptionOrNull()?.let { if (it is CancellationException) throw it }
                result.map { summary }
            }
        }

    override suspend fun saveConfig(config: PortForwardConfig): Result<PortForwardSummary> =
        edit {
            val currentPreference = preferenceStore.load()
            val runtime = currentRuntime(currentPreference)
            if ((config.connectionGeneration ?: 0) != currentPreference.revision) {
                error(strings.portForwardIssue("preference_changed"))
            }
            // Stopping must remain possible even if rules cannot be read.
            // Never use a stop request to replace or repair a damaged file.
            if (!config.enabled && (currentPreference.desired != null || runtime.readback.state in activeReadbackStates)) {
                val issue = bridge.disablePersistent(currentPreference.revision)
                if (issue != null) error(strings.portForwardIssue(issue))
                return@edit
            }
            val currentDrafts = draftStore.load()
            val pending = currentEntranceDraft(runtime, currentPreference, currentDrafts)
            val initial = config.etag == null && config.connectionGeneration == null &&
                currentDrafts.generation == 0L && currentPreference.revision == 0L && pending?.address == null
            if (!initial && (config.etag != (pending?.tag ?: currentDrafts.editTag(runtime.owner)) ||
                    (runtime.activeNetworkId != null && config.ownerNetwork != runtime.activeNetworkId))
            ) error(strings.portForwardChangedDrafts)
            val targetDrafts = config.rules.map { rule ->
                HostedPortForwardingMapper.toDraft(rule)
                    ?: error(strings.portForwardInvalidRule(rule.listenDisplay(), rule.targetDisplay()))
            }
            val savedDesired = currentPreference.desired
            val wasEnabled = savedDesired != null
            if (config.enabled && targetDrafts.none(PortMappingDraft::enabled)) error(strings.portForwardNoEnabledRules)
            if ((config.enabled || config.entranceAddress != null) && runtime.stopping(currentPreference)) {
                error(strings.portForwardIssue("request_pending"))
            }
            val entrance = when {
                config.enabled && !wasEnabled -> resolveEntrance(runtime, config.entranceAddress ?: pending?.address)
                config.entranceAddress != null && config.entranceAddress != (savedDesired?.entrance ?: pending?.address) ->
                    resolveEntrance(runtime, config.entranceAddress)
                else -> config.entranceAddress
            }
            val targetSources = config.allowedSources.joinToString(", ")
            val draftsChanged = targetDrafts != currentDrafts.rules ||
                targetSources != currentDrafts.sources.text
            val updatedDrafts = if (draftsChanged) {
                when (val saved = draftStore.save(currentDrafts, targetDrafts, targetSources)) {
                    is PortDraftSaveResult.Saved -> saved.snapshot
                    PortDraftSaveResult.Invalid -> error(strings.portForwardInvalidDrafts)
                    PortDraftSaveResult.Conflict -> error(strings.portForwardConflictDrafts)
                    PortDraftSaveResult.Changed -> error(strings.portForwardChangedDrafts)
                }
            } else {
                currentDrafts
            }

            if (pending != null && (draftsChanged || pending.address != entrance)) {
                entranceDraft = pending.copy(generation = updatedDrafts.generation, address = entrance)
            }
            if (config.enabled && (savedDesired == null || savedDesired.entrance != entrance)) {
                val canClearOffline = savedDesired != null &&
                    entrance == null &&
                    runtime.activeNetworkId == null &&
                    runtime.readback.state !in activeReadbackStates
                if (canClearOffline) {
                    when (val write = preferenceStore.enable(
                        expected = currentPreference,
                        network = savedDesired.network,
                        configurationGeneration = savedDesired.configurationGeneration,
                        entrance = null,
                    )) {
                        is HostedPortPreferenceStore.WriteResult.Saved -> Unit
                        is HostedPortPreferenceStore.WriteResult.Changed ->
                            error(strings.portForwardIssue("preference_changed"))
                        HostedPortPreferenceStore.WriteResult.InvalidSelection ->
                            error(strings.portForwardIssue("invalid_selection"))
                        is HostedPortPreferenceStore.WriteResult.Failed ->
                            error(
                                strings.portForwardIssue(
                                    HostedPortForwardingMapper.preferenceIssueCode(write.issue),
                                ),
                            )
                    }
                } else {
                    val latest = currentRuntime(currentPreference)
                    if (runtime.activeNetworkId == null || latest.owner != runtime.owner || !latest.supported ||
                        latest.activeNetworkId != runtime.activeNetworkId || latest.stopping(currentPreference) ||
                        latest.availableEntrances.toSet() != runtime.availableEntrances.toSet() ||
                        (savedDesired != null && savedDesired.network.toULong() != runtime.activeNetworkId.toULongOrNull(16))
                    ) error(strings.portForwardIssue("stale_owner"))
                    val issue = bridge.enablePersistent(
                        configurationGeneration = updatedDrafts.generation,
                        entrance = entrance,
                        expectedPreferenceRevision = currentPreference.revision,
                    )
                    if (issue != null) error(strings.portForwardIssue(issue))
                }
            }
        }

    override suspend fun reapply(): Result<PortForwardSummary> =
        edit {
            val drafts = draftStore.load()
            val preference = preferenceStore.load()
            val config = summaryState.value.config
            val desired = preference.desired
            if (desired == null || preference.revision != config.connectionGeneration) {
                error(strings.portForwardIssue("preference_changed"))
            }
            val runtime = currentRuntime(preference)
            if (config.etag != drafts.editTag(runtime.owner)) error(strings.portForwardChangedDrafts)
            if (drafts.rules.none(PortMappingDraft::enabled)) {
                error(strings.portForwardNoEnabledRules)
            }
            if (runtime.stopping(preference)) error(strings.portForwardIssue("request_pending"))
            if (runtime.activeNetworkId == null || runtime.activeNetworkId != config.ownerNetwork ||
                desired.network.toULong() != runtime.activeNetworkId.toULongOrNull(16)
            ) {
                error(strings.portForwardIssue("stale_owner"))
            }
            val entrance = resolveEntrance(runtime, desired.entrance)
            val issue = bridge.enablePersistent(
                configurationGeneration = drafts.generation,
                entrance = entrance,
                expectedPreferenceRevision = preference.revision,
            )
            if (issue != null) error(strings.portForwardIssue(issue))
        }

    /** Read under edits. A late Binder callback cannot evict a newer accepted
     * receipt. Only a settled Off survives owner teardown, for that exact revision. */
    private fun currentRuntime(preference: HostedPortPreferenceStore.Snapshot): HostedPortForwardingRuntimeSnapshot {
        val candidate = bridge.runtimeState.value
        val owner = bridge.currentOwner.value
        val previous = accepted?.takeIf { it.preferenceRevision == preference.revision && preference.issue == null }
        accepted = when {
            previous?.retired == true && preference.desired == null && owner == null ->
                previous.copy(activeNetworkId = null, availableEntrances = emptyList(), lastError = null)
            owner == null -> null
            previous != null && previous.owner == owner && previous.supersedes(candidate) -> previous
            candidate.matches(owner, preference) -> candidate
            else -> previous?.takeIf { it.owner == owner }
        }
        return accepted ?: HostedPortForwardingRuntimeSnapshot(supported = candidate.owner != null || candidate.supported)
    }

    private fun readSummary(): PortForwardSummary {
        var draftError: String? = null
        val drafts = runCatching { draftStore.load() }.getOrElse { error ->
            draftError = error.message ?: strings.portForwardIssue("configuration_unreadable")
            null
        }
        val preference = preferenceStore.load()
        val runtime = currentRuntime(preference)
        val summary = HostedPortForwardingMapper.buildSummary(
            drafts, preference, runtime, draftError, strings, currentOwner = runtime.owner,
        )
        val pending = currentEntranceDraft(runtime, preference, drafts) ?: return summary
        return summary.copy(config = summary.config.copy(entranceAddress = pending.address, etag = pending.tag))
    }
}
