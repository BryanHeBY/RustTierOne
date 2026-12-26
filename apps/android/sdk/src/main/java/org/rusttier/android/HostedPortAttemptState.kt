package org.rusttier.android

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The owner, the packet actor and the receipt poller share one attempt. Keep the
 * user intent and the displayed phase in a single snapshot so a late native
 * Applied cannot override a concurrent stop. This class performs no I/O.
 */
internal class HostedPortAttemptState(private val authorization: Long, private val listeners: Int) {
    private data class Snapshot(
        val enabled: Boolean,
        val settled: Boolean,
        val readback: HostedPortControlReadback,
    )

    private val retired = CompletableDeferred<Unit>()

    @Volatile
    private var snapshot = Snapshot(true, false, readback(HostedPortControlState.Prepared))

    val enabled get() = snapshot.enabled
    val settled get() = snapshot.settled
    fun observation() = snapshot.readback

    /** Each waiter owns its deadline, never the cleanup job or completion signal. */
    suspend fun awaitRetirement(timeoutMs: Long): Boolean {
        val state = snapshot
        if (state.settled) return true
        if (state.enabled || timeoutMs <= 0) return false
        return withTimeoutOrNull(timeoutMs) { retired.await() } != null
    }

    /** Only an explicit switch of a live entrance may drain a working lane.
     * The receipt poller retains the old attempt until native and relay cleanup
     * have both completed. Timing out or cancelling never schedules a later On. */
    suspend fun prepareReplacement(
        previous: HostedServiceForwardingInstallation,
        replacement: HostedServiceForwardingInstallation,
        validate: () -> String?,
        retireLane: () -> Unit,
        timeoutMs: Long = 5_000,
    ): String? {
        if (replacement.installationGeneration <= previous.installationGeneration ||
            replacement.signedNetwork != previous.signedNetwork ||
            replacement.authorizationGeneration != previous.authorizationGeneration ||
            replacement.tunFd != previous.tunFd
        ) return "stale_owner"
        if (replacement.entrance == previous.entrance ||
            observation().state != HostedPortControlState.Applied
        ) return "request_pending"
        validate()?.let { return it }
        currentCoroutineContext().ensureActive()
        if (!stop(null)) return "request_pending"
        retireLane()
        if (!awaitRetirement(timeoutMs)) return "request_pending"
        currentCoroutineContext().ensureActive()
        validate()?.let { return it }
        currentCoroutineContext().ensureActive()
        return null
    }

    /** The caller fences the relay and actor after this intent becomes visible. */
    @Synchronized
    fun stop(failure: String?): Boolean {
        if (!snapshot.enabled) return false
        snapshot = Snapshot(false, false, readback(HostedPortControlState.WithdrawalPending, failure))
        return true
    }

    /** No actor reservation or native lease exists yet, so there is nothing to drain. */
    @Synchronized
    fun preparationFailed(failure: String) {
        val reason = snapshot.readback.issue ?: failure.takeIf { snapshot.enabled }
        snapshot = Snapshot(false, true, readback(HostedPortControlState.Disabled, reason, settled = true))
        retired.complete(Unit)
    }

    /**
     * The caller supplies the matching receipt after activating the real relay.
     * A terminal native result also needs the actor's reservation to be released
     * before another attempt can replace this one.
     */
    @Synchronized
    fun observe(receipt: HostedServiceForwardingReceipt, reservationReleased: Boolean) {
        val previous = snapshot
        if (previous.settled) return
        val cleanup = receipt.cleanup
        val terminal = reservationReleased && (cleanup == HostedServiceCleanupState.Withdrawn ||
            cleanup == HostedServiceCleanupState.NotInstalled)
        val issue = when {
            receipt.openFailure == HostedServiceForwardingOpenFailure.DebugSafetyDenied -> "debug_safety_denied"
            cleanup == HostedServiceCleanupState.NotInstalled ->
                previous.readback.issue ?: "binding_unconfirmed".takeIf { previous.enabled }
            else -> previous.readback.issue
        }
        val enabled = previous.enabled && cleanup == HostedServiceCleanupState.None
        val phase = when {
            terminal -> if (cleanup == HostedServiceCleanupState.Withdrawn) HostedPortControlState.Withdrawn
                else HostedPortControlState.Disabled
            !enabled -> HostedPortControlState.WithdrawalPending
            else -> when (receipt.application) {
                HostedServiceApplicationState.Disabled -> HostedPortControlState.Disabled
                HostedServiceApplicationState.ReadyForAdmission -> HostedPortControlState.ReadyForAdmission
                HostedServiceApplicationState.Prepared -> HostedPortControlState.Prepared
                HostedServiceApplicationState.Applied -> HostedPortControlState.Applied
            }
        }
        snapshot = Snapshot(enabled, terminal, readback(phase, issue, terminal))
        if (terminal) retired.complete(Unit)
    }

    private fun readback(phase: HostedPortControlState, issue: String? = null, settled: Boolean = false) =
        HostedPortControlReadback(
            phase, authorization, issue,
            activeListeners = if (phase == HostedPortControlState.Applied) listeners else 0,
            retirementConfirmed = settled,
        )
}
