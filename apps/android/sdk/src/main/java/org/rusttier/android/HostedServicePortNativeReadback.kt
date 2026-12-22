package org.rusttier.android

import java.io.Closeable

/** Captured after the real hosted transport acknowledges the installed TUN. IPv4 words are network order. */
internal class HostedServiceNativeInstall(
    val scope: HostedServiceApplicationScope,
    val tun: HostedServiceTun,
    val signedNetwork: ULong,
    val entranceIpv4: Int,
    val localIpv4: Int,
) {
    init {
        require(tun.generation == scope.installationGeneration && tun.key == scope.route && tun.fd >= 0)
        require(signedNetwork != 0uL && entranceIpv4 != 0 && localIpv4 != 0)
    }

    fun matches(other: HostedServiceNativeInstall?): Boolean =
        other != null && scope.matches(other.scope) && tun == other.tun && signedNetwork == other.signedNetwork &&
            entranceIpv4 == other.entranceIpv4 && localIpv4 == other.localIpv4
}

/** A bounded in-process read from the host's one installer. No side effects, owner calls or IO waits. */
internal interface HostedServiceNativeReadSource<Descriptor : Any> {
    fun readApplication(ticket: HostedServicePortApplication.Application): HostedServiceNativeApplication<Descriptor>?
    fun readWithdrawal(ticket: HostedServicePortApplication.Withdrawal): HostedServiceNativeWithdrawal?
}

internal enum class HostedServiceNativeCommit { Pending, Committed, Failed }

/** Produced by reading the exact borrowed listener/socket, never by copying a requested address. */
internal data class HostedServiceNativeTarget<Descriptor : Any>(
    val binding: HostedServicePortEvidence.Binding<Descriptor>,
    val protocol: HostedServiceProtocol,
    val port: Int,
    val localIpv4: Int,
)

internal data class HostedServiceNativeApplication<Descriptor : Any>(
    val installation: HostedServiceNativeInstall,
    val ticket: HostedServicePortApplication.Application,
    val lane: Closeable,
    val commit: HostedServiceNativeCommit,
    val rules: List<HostedServiceRule>,
    val bindings: List<HostedServiceNativeTarget<Descriptor>>,
)

internal data class HostedServiceNativeWithdrawal(
    val installation: HostedServiceNativeInstall,
    val ticket: HostedServicePortApplication.Withdrawal,
    val lane: Closeable?,
    val writerRetired: Boolean,
    val operationsSettled: Boolean,
    val remainingRules: List<HostedServiceRule>,
)

enum class HostedServiceApplicationState { Disabled, ReadyForAdmission, Prepared, Applied }
enum class HostedServiceCleanupState { None, Pending, Withdrawn, NotInstalled }

/** Read-only UI projection. It is not a policy or packet-write credential. */
data class HostedServiceApplicationStatus(
    val installationGeneration: Long,
    val state: HostedServiceApplicationState,
    val cleanup: HostedServiceCleanupState,
)

/**
 * One instance per accepted installation and configuration. The actor reports its existing lane
 * lifecycle. Read on the serialized control path outside the actor's packet-write lock.
 * This class never opens, dispatches to, closes or retires a real lane.
 */
internal class HostedServicePortNativeReadback<Descriptor : Any>(
    private val actor: Any,
    private val installation: HostedServiceNativeInstall,
    private val current: () -> HostedServiceNativeInstall?,
    private val evidence: HostedServicePortEvidence<Descriptor>,
    configuredRules: List<HostedServiceRule>,
    private val reader: HostedServiceNativeReadSource<Descriptor>? = null,
    private val enabled: () -> Boolean = { false },
) {
    private val rules = configuredRules.toList()
    private val boundary = HostedServicePortActorBoundary(actor, reader, installation.scope,
        { matchingScope()?.scope }, evidence)
    private var application: HostedServicePortApplication.Application? = null
    private var observation: HostedServiceEvidenceSnapshot? = null
    private var targets: Set<HostedServicePortEvidence.Binding<Descriptor>> = emptySet()
    private var lane: Closeable? = null
    private var entered = false
    private var exited = false
    private var retired = false
    private var committed = false
    private var withdrawal: HostedServicePortApplication.Withdrawal? = null
    private var withdrawn = false

    /** Correlate an existing installer operation. This never starts it. */
    @Synchronized
    fun prepare(): HostedServicePortApplication.Application? {
        if (retired || entered || application != null) return null
        val source = reader ?: return null
        val observed = readyObservation() ?: return null
        val selected = evidence.witnessedBindings(observed) ?: return null
        val ticket = runCatching { boundary.prepare(source, observed) }.getOrNull() ?: return null
        application = ticket
        observation = observed
        targets = selected
        return ticket
    }

    /** Wrapper supplied the lane at its existing `services().use` seam. */
    @Synchronized
    fun actorLaneEntered(source: Any, activeLane: Closeable?) {
        if (source !== actor || entered || exited) return
        entered = true
        boundary.actorLaneEntered(source, activeLane)
        lane = activeLane.takeIf { application != null }
        if (lane == null) retirementRequested()
    }

    /** Latch disabled before handing retirement to the actual owner. */
    @Synchronized
    fun retirementRequested() {
        if (retired) return
        retired = true
        withdrawal = reader?.let(boundary::retirementStarted)
    }

    /** Call after the original actor has left the lane's use scope, including on failure. */
    @Synchronized
    fun actorExited(source: Any) {
        if (source !== actor || exited) return
        exited = true
        retired = true
        withdrawal = boundary.actorExited(source)
    }

    @Synchronized
    fun read(): HostedServiceApplicationStatus {
        if (retired) return readCleanup()
        val ticket = application ?: return status(
            if (readyObservation() != null) HostedServiceApplicationState.ReadyForAdmission
            else HostedServiceApplicationState.Disabled,
        )
        if (!stillEligible()) return fail()
        val active = lane ?: return status(HostedServiceApplicationState.Prepared)
        val source = reader ?: return fail()
        val actual = runCatching { source.readApplication(ticket) }.getOrNull() ?: return fail()
        if (actual.ticket !== ticket || actual.lane !== active || !installation.matches(actual.installation) ||
            !stillEligible()
        ) return fail()

        return when (actual.commit) {
            HostedServiceNativeCommit.Pending ->
                if (!committed && actual.rules.isEmpty() && actual.bindings.isEmpty()) {
                    status(HostedServiceApplicationState.Prepared)
                } else fail()
            HostedServiceNativeCommit.Failed -> fail()
            HostedServiceNativeCommit.Committed -> {
                if (actual.rules != rules || !matchesBindings(actual.bindings)) return fail()
                if (!committed) {
                    val receipt = HostedServicePortApplication.ApplyReadback(actual.installation.scope, true, true, actual.rules)
                    committed = runCatching { boundary.applied(source, ticket, active, receipt) }.getOrNull() != null
                    if (!committed) return fail()
                }
                if (runCatching { boundary.currentApplied() }.getOrNull() == null) return fail()
                status(HostedServiceApplicationState.Applied)
            }
        }
    }

    private fun matchingScope(): HostedServiceNativeInstall? = runCatching {
        current()?.takeIf { enabled() && installation.matches(it) }
    }.getOrNull()

    private fun readyObservation(): HostedServiceEvidenceSnapshot? {
        if (reader == null || matchingScope() == null) return null
        return runCatching {
            evidence.readRules(true, rules).takeIf { view ->
                evidence.witnessedRules(view) == rules && matchingScope() != null
            }
        }.getOrNull()
    }

    private fun stillEligible(): Boolean =
        observation?.let(evidence::isCurrent) == true && readyObservation() != null

    private fun matchesBindings(actual: List<HostedServiceNativeTarget<Descriptor>>): Boolean =
        actual.size == targets.size && actual.map { it.binding }.toSet() == targets && actual.all {
            it.protocol == it.binding.protocol && it.port == it.binding.port && it.localIpv4 == installation.localIpv4
        }

    private fun fail(): HostedServiceApplicationStatus {
        retirementRequested()
        return readCleanup()
    }

    private fun readCleanup(): HostedServiceApplicationStatus {
        val pending = withdrawal
        if (exited && pending != null) {
            val source = reader
            val actual = runCatching { source?.readWithdrawal(pending) }.getOrNull()
            if (source != null && actual != null && actual.ticket === pending && actual.lane === lane &&
                installation.matches(actual.installation)
            ) {
                val receipt = HostedServicePortApplication.WithdrawalReadback(
                    actual.installation.scope, actual.writerRetired, actual.operationsSettled, actual.remainingRules,
                )
                if (boundary.withdrawn(source, pending, lane, receipt) != null) {
                    withdrawn = true
                    withdrawal = null
                    lane = null
                    targets = emptySet()
                    observation = null
                }
            }
        }
        return status(HostedServiceApplicationState.Disabled, when {
            withdrawn -> HostedServiceCleanupState.Withdrawn
            pending != null -> HostedServiceCleanupState.Pending
            else -> HostedServiceCleanupState.None
        })
    }

    private fun status(
        state: HostedServiceApplicationState,
        cleanup: HostedServiceCleanupState = HostedServiceCleanupState.None,
    ) = HostedServiceApplicationStatus(installation.tun.generation, state, cleanup)
}
