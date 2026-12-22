package org.rusttier.android

import java.io.Closeable

/** Observes the host actor lifecycle. It never opens, invokes, or closes a service lane. */
internal class HostedServicePortActorBoundary<Descriptor : Any>(
    private val actor: Any,
    private val installer: Any?,
    private val installation: HostedServiceApplicationScope,
    private val currentInstallation: () -> HostedServiceApplicationScope?,
    evidence: HostedServicePortEvidence<Descriptor>,
) {
    private val application = installer?.let {
        HostedServicePortApplication(it, installation, currentInstallation, evidence)
    }
    private var candidate: HostedServicePortApplication.Application? = null
    private var withdrawal: HostedServicePortApplication.Withdrawal? = null
    private var attachedLane: Closeable? = null
    private var entered = false
    private var attachedWhileCurrent = false
    private var retiring = false
    private var exited = false

    /** Called after the host confirms its install, before the actor's optional lane starts. */
    @Synchronized
    fun prepare(source: Any, observation: HostedServiceEvidenceSnapshot): HostedServicePortApplication.Application? {
        if (source !== installer || entered || retiring || candidate != null) return null
        return application?.expectApplication(source, observation)?.also { candidate = it }
    }

    /** Called within the existing actor's lane-use scope, with the lane it actually received. */
    @Synchronized
    fun actorLaneEntered(source: Any, lane: Closeable?) {
        if (source !== actor || entered || exited) return
        entered = true
        if (lane == null || candidate == null) return
        attachedLane = lane
        attachedWhileCurrent = !retiring && installation.matches(currentInstallation())
    }

    /** The installer must still supply the real same-lane policy readback. */
    @Synchronized
    fun applied(
        source: Any,
        ticket: HostedServicePortApplication.Application,
        lane: Closeable,
        readback: HostedServicePortApplication.ApplyReadback,
    ): HostedServicePortApplication.Receipt.Applied? {
        if (source !== installer || ticket !== candidate || lane !== attachedLane || !attachedWhileCurrent || retiring) {
            return null
        }
        return application?.confirmApplied(source, ticket, readback)
    }

    @Synchronized
    fun currentApplied(): HostedServicePortApplication.Receipt.Applied? =
        if (retiring) null else application?.currentApplied()

    /** Latch before requesting actor retirement. An unconfirmed apply can also need cleanup. */
    @Synchronized
    fun retirementStarted(source: Any): HostedServicePortApplication.Withdrawal? {
        if (source !== installer || retiring) return null
        return startRetirement()
    }

    /** Record the actor exiting its use scope, including unexpected exit before a retire request. */
    @Synchronized
    fun actorExited(source: Any): HostedServicePortApplication.Withdrawal? {
        if (source !== actor || exited) return null
        exited = true
        return if (retiring) withdrawal else startRetirement()
    }

    @Synchronized
    fun withdrawalPending(): Boolean = withdrawal != null

    /** Final readback after the actor has left. Actor exit alone is not evidence of native cleanup. */
    @Synchronized
    fun withdrawn(
        source: Any,
        ticket: HostedServicePortApplication.Withdrawal,
        lane: Closeable?,
        readback: HostedServicePortApplication.WithdrawalReadback,
    ): HostedServicePortApplication.Receipt.Withdrawn? {
        if (source !== installer || !exited || ticket !== withdrawal || lane !== attachedLane) return null
        return application?.confirmWithdrawn(source, ticket, readback)?.also {
            withdrawal = null
            candidate = null
            attachedLane = null
        }
    }

    private fun startRetirement(): HostedServicePortApplication.Withdrawal? {
        retiring = true
        val source = installer ?: return null
        val ticket = candidate ?: return null
        return application?.expectWithdrawal(source, ticket)?.also { withdrawal = it }
    }
}
