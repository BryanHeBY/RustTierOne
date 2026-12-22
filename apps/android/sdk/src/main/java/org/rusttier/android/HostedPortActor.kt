package org.rusttier.android

/** Control handoff to the host's existing TUN reader. No new reader or VPN is created. */
interface HostedPortActor {
    fun currentThread(): Thread?

    fun reserve(
        open: () -> HostedServiceForwardingLane?,
        skip: () -> Boolean,
        fence: () -> Unit,
        replyScope: HostedPortReplyScope,
    ): Reservation?

    interface Reservation {
        fun arm(): Boolean
        fun wake()
        fun retire()
        fun settle(): Boolean
    }
}

enum class HostedPortControlState { Disabled, ReadyForAdmission, Prepared, Applied, WithdrawalPending, Withdrawn }

data class HostedPortControlReadback(
    val state: HostedPortControlState = HostedPortControlState.Disabled,
    val authorizationGeneration: Long? = null,
    val issue: String? = null,
)
