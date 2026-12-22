package org.rusttier.android

/** Immutable scope from the packet owner that actually confirmed the current installation. */
internal class HostedServiceApplicationScope(
    val owner: Any,
    val route: HostedRouteKey,
    val installationGeneration: Long,
    val authorizationGeneration: Long,
    val configurationGeneration: Long,
    val authorizedPolicy: Any,
) {
    init {
        require(installationGeneration > 0 && authorizationGeneration > 0 && configurationGeneration > 0)
    }

    fun matches(other: HostedServiceApplicationScope?): Boolean = other != null &&
        owner === other.owner && route == other.route && installationGeneration == other.installationGeneration &&
        authorizationGeneration == other.authorizationGeneration && configurationGeneration == other.configurationGeneration &&
        authorizedPolicy === other.authorizedPolicy
}

/**
 * In-process correlation only. The trusted installer owns all real apply and withdrawal operations.
 * Its identity is retained by the packet owner and never exposed over settings IPC.
 * Neither this class nor a ticket may open a lane or authorize packet dispatch.
 */
internal class HostedServicePortApplication<Descriptor : Any>(
    private val installer: Any,
    private val installation: HostedServiceApplicationScope,
    private val currentInstallation: () -> HostedServiceApplicationScope?,
    private val evidence: HostedServicePortEvidence<Descriptor>,
) {
    class Application internal constructor()
    class Withdrawal internal constructor()

    data class ApplyReadback(
        val scope: HostedServiceApplicationScope,
        val nativePolicyCommitted: Boolean,
        val actorLaneAttached: Boolean,
        val committedRules: List<HostedServiceRule>,
    )

    data class WithdrawalReadback(
        val scope: HostedServiceApplicationScope,
        val nativeWriterRetired: Boolean,
        val actorOperationsSettled: Boolean,
        val remainingRules: List<HostedServiceRule>,
    )

    sealed interface Receipt {
        val scope: HostedServiceApplicationScope
        val application: Application

        class Applied internal constructor(
            override val scope: HostedServiceApplicationScope,
            override val application: Application,
        ) : Receipt

        class Withdrawn internal constructor(
            override val scope: HostedServiceApplicationScope,
            override val application: Application,
        ) : Receipt
    }

    private class Attempt(
        val application: Application,
        val observation: HostedServiceEvidenceSnapshot,
        val rules: List<HostedServiceRule>,
    ) {
        var applicationSettled = false
    }

    private var attempt: Attempt? = null
    private var applied: Receipt.Applied? = null
    private var withdrawal: Withdrawal? = null

    /** Remember a selected and freshly witnessed set before an existing installer operation. */
    @Synchronized
    fun expectApplication(source: Any, observation: HostedServiceEvidenceSnapshot): Application? {
        if (source !== installer || attempt != null || !installation.matches(currentInstallation()) ||
            observation.installationGeneration != installation.installationGeneration
        ) return null
        val rules = evidence.witnessedRules(observation) ?: return null
        val candidate = Attempt(Application(), observation, rules)
        if (!stillWitnessed(candidate)) return null
        attempt = candidate
        return candidate.application
    }

    /** Consume a full rule-set readback from the original installer, once, after real commit. */
    @Synchronized
    fun confirmApplied(
        source: Any,
        application: Application,
        readback: ApplyReadback,
    ): Receipt.Applied? {
        val current = attempt ?: return null
        if (source !== installer || current.application !== application || current.applicationSettled ||
            withdrawal != null || !installation.matches(readback.scope)
        ) return null
        if (!readback.nativePolicyCommitted || !readback.actorLaneAttached || readback.committedRules != current.rules) {
            return null
        }
        current.applicationSettled = true
        if (!stillWitnessed(current)) return null
        return Receipt.Applied(installation, application).also { applied = it }
    }

    /** When the proof is stale, recovering the proof cannot restore an old receipt. */
    @Synchronized
    fun currentApplied(): Receipt.Applied? {
        val receipt = applied ?: return null
        if (attempt?.let(::stillWitnessed) != true) {
            applied = null
            return null
        }
        return receipt
    }

    /** Stop showing applied even if cleanup is pending or the original apply never confirmed. */
    @Synchronized
    fun expectWithdrawal(source: Any, application: Application): Withdrawal? {
        if (source !== installer || attempt?.application !== application || withdrawal != null) return null
        applied = null
        return Withdrawal().also { withdrawal = it }
    }

    /** Confirm that the original actor's writer is retired and no operation for this ticket can commit. */
    @Synchronized
    fun confirmWithdrawn(
        source: Any,
        receipt: Withdrawal,
        readback: WithdrawalReadback,
    ): Receipt.Withdrawn? {
        val current = attempt ?: return null
        if (source !== installer || withdrawal !== receipt || !installation.matches(readback.scope) ||
            !readback.nativeWriterRetired || !readback.actorOperationsSettled || readback.remainingRules.isNotEmpty()
        ) return null
        val result = Receipt.Withdrawn(installation, current.application)
        attempt = null
        withdrawal = null
        return result
    }

    private fun stillWitnessed(attempt: Attempt): Boolean {
        if (!installation.matches(currentInstallation()) || !evidence.isCurrent(attempt.observation)) return false
        val fresh = evidence.readRules(true, attempt.rules)
        return evidence.witnessedRules(fresh) == attempt.rules && evidence.isCurrent(attempt.observation) &&
            installation.matches(currentInstallation())
    }
}
