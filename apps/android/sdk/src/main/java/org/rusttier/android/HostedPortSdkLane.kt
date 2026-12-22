package org.rusttier.android

import java.net.Inet4Address
import java.nio.ByteBuffer
import org.rusttier.android.HostedServiceForwardingEngine.OpenResult

/** The SDK owns the listeners and the native request on the existing packet actor. */
internal class HostedPortSdkLane private constructor(
    private val relay: HostedPortRelay,
    private val adapter: HostedServiceForwardingAdapter,
    private val reservation: HostedPortActor.Reservation,
) {
    private var terminal: HostedServiceForwardingReceipt? = null
    private var settled = false

    fun isSettled() = settled

    fun retire() {
        relay.fence()
        reservation.retire()
        relay.retire()
    }

    fun activate(): Boolean {
        if (!relay.activate()) return false
        reservation.wake()
        return true
    }

    fun readReceipt(): HostedServiceForwardingReceipt? {
        val receipt = terminal ?: adapter.readReceipt()
        if (receipt.request !== adapter.request) return null
        if (receipt.cleanup in setOf(HostedServiceCleanupState.Withdrawn, HostedServiceCleanupState.NotInstalled)) {
            terminal = receipt
            retire()
            if (reservation.settle()) {
                relay.close()
                settled = true
            }
        }
        return receipt
    }

    private class NativeAttempt(
        private val session: Long,
        private val route: Long,
        private val installation: HostedServiceForwardingInstallation,
        private val relay: HostedPortRelay,
        private val sources: PortSourceSubnets,
    ) {
        @Volatile private var handle = 0L
        private var withdrawn = false

        fun open(): OpenResult {
            if (session <= 0) return OpenResult.NotInstalled()
            val rules = relay.rules.flatMap {
                listOf(it.protocol.ipProtocol.toLong(), it.first.toLong(), it.last.toLong(), it.targetFirst.toLong())
            }.toLongArray()
            val bindings = relay.bindings.flatMap {
                if (!it.borrowed.fileDescriptor.valid()) return OpenResult.NotInstalled()
                listOf(it.protocol.ipProtocol, it.port, it.borrowed.fd)
            }.toIntArray()
            fun word(address: Inet4Address): Int = ByteBuffer.wrap(address.address).int
            val opened = RustTierServiceForwardingNative.openNetwork(
                session, route, installation.installationGeneration, installation.signedNetwork,
                word(installation.entrance), installation.tunFd, word(installation.local), rules, bindings, sources.nativeTerms(),
            )
            if (opened <= 0) return forwardingOpenFailure(opened)
            handle = opened
            return OpenResult.Opened(object : HostedServiceForwardingEngine.EngineLane, HostedCombinedReply {
                override fun dispatch() = when (RustTierServiceForwardingNative.dispatch(session, opened)) {
                    1 -> HostedServiceForwardingWrite.Wrote
                    0 -> HostedServiceForwardingWrite.Empty
                    2 -> HostedServiceForwardingWrite.WaitWritable
                    else -> HostedServiceForwardingWrite.Denied
                }

                override fun claimsReply(packet: ByteArray) =
                    RustTierServiceForwardingNative.reply(session, opened, packet, true) != 3

                override fun replyClaimed(packet: ByteArray) = classifyAndReply(packet)

                override fun classifyAndReply(packet: ByteArray) =
                    when (RustTierServiceForwardingNative.reply(session, opened, packet, false)) {
                        0 -> HostedServiceForwardingReply.Queued
                        2 -> HostedServiceForwardingReply.QueueFull
                        3 -> HostedServiceForwardingReply.Unclaimed
                        else -> HostedServiceForwardingReply.Denied
                    }

                override fun fence() = RustTierServiceForwardingNative.fence(session, opened)
                override fun close() = RustTierServiceForwardingNative.close(session, opened)
            })
        }

        fun read(): HostedServiceApplicationStatus {
            val generation = installation.installationGeneration
            if (withdrawn) return HostedServiceApplicationStatus(
                generation, HostedServiceApplicationState.Disabled, HostedServiceCleanupState.Withdrawn,
            )
            val opened = handle
            if (opened == 0L) return HostedServiceApplicationStatus(
                generation, HostedServiceApplicationState.Prepared, HostedServiceCleanupState.None,
            )
            return when (RustTierServiceForwardingNative.readback(session, opened, true)) {
                1 -> HostedServiceApplicationStatus(generation, HostedServiceApplicationState.Applied, HostedServiceCleanupState.None)
                3 -> {
                    withdrawn = true
                    HostedServiceApplicationStatus(generation, HostedServiceApplicationState.Disabled, HostedServiceCleanupState.Withdrawn)
                }
                else -> HostedServiceApplicationStatus(generation, HostedServiceApplicationState.Disabled, HostedServiceCleanupState.Pending)
            }
        }
    }

    companion object {
        fun prepare(
            actor: HostedPortActor,
            session: RustTierHostedSession,
            route: HostedRouteOffer,
            installation: HostedServiceForwardingInstallation,
            current: () -> Boolean,
            relay: HostedPortRelay,
            sources: PortSourceSubnets,
        ): HostedPortSdkLane? {
            var owned = false
            try {
                val thread = actor.currentThread() ?: return null
                val request = HostedServiceForwardingRequest(
                    HostedServiceForwardingOwnerId(), installation.installationGeneration,
                    installation.configurationGeneration, installation.authorizationGeneration,
                    relay.rules.indices.map { it + 1L },
                )
                val native = NativeAttempt(session.privateSdkOwnerId(), route.key.token, installation, relay, sources)
                val adapter = HostedServiceForwardingAdapter(
                    request, thread, stillOwned = current,
                    // The actor revalidates the same TUN policy used during preparation.
                    // Local debug state must not split these two checks.
                    verifyRegistration = {
                        session.networkPortScope(route, installation, current) == HostedServiceScope.Current &&
                            relay.bindings.all { it.borrowed.fileDescriptor.valid() }
                    },
                    nativeOpen = native::open,
                    actorEntered = {}, beginRetire = {}, actorExited = {},
                    nativeRead = native::read, terminal = {},
                )
                val replyScope = HostedPortReplyScope(
                    installation.local,
                    relay.bindings.filter { it.protocol == HostedServiceProtocol.Tcp }.map { it.port }.toSet(),
                    relay.bindings.filter { it.protocol == HostedServiceProtocol.Udp }.map { it.port }.toSet(),
                )
                val reservation = actor.reserve(
                    adapter::openLane, adapter::skipLane, {
                        relay.fence()
                        adapter.revoke()
                    }, replyScope,
                ) ?: return null
                val lane = HostedPortSdkLane(relay, adapter, reservation)
                owned = true
                if (!reservation.arm()) lane.retire()
                return lane
            } finally {
                if (!owned) relay.close()
            }
        }
    }
}
