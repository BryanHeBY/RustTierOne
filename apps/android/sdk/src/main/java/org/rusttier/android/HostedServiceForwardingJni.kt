package org.rusttier.android

import android.os.ParcelFileDescriptor
import androidx.annotation.Keep
import org.rusttier.android.HostedServiceForwardingEngine.OpenResult

/** The v1 native method returns a positive handle, zero, or the documented local denial. */
internal fun forwardingOpenFailure(code: Long): OpenResult.NotInstalled = when (code) {
    0L -> OpenResult.NotInstalled()
    -2L -> OpenResult.NotInstalled(HostedServiceForwardingOpenFailure.DebugSafetyDenied)
    else -> error("Unrecognized hosted forwarding open result")
}

@Keep
internal object RustTierServiceForwardingNative {
    external fun abi(): Int
    external fun hasNetworkRules(): Boolean
    external fun openNetwork(
        session: Long, route: Long, installation: Long, network: Long,
        entrance: Int, fd: Int, local: Int, rules: LongArray, bindings: IntArray, prefixes: LongArray,
    ): Long
    external fun open(
        session: Long, route: Long, installation: Long, network: Long,
        entrance: Int, fd: Int, local: Int, rules: LongArray, bindings: IntArray,
    ): Long
    external fun dispatch(session: Long, handle: Long): Int
    external fun reply(session: Long, handle: Long, packet: ByteArray, claimOnly: Boolean): Int
    external fun fence(session: Long, handle: Long)
    external fun close(session: Long, handle: Long)
    external fun readback(session: Long, handle: Long, consumeTerminal: Boolean): Int
}

/** Production SDK provider. No host app call to a raw C scope or caller-supplied UID occurs here. */
internal class HostedServiceForwardingJni(
    private val session: Long,
    private val peerAddress: (Long) -> Long?,
) : HostedServiceForwardingEngine<ParcelFileDescriptor> {
    override val version = runCatching(RustTierServiceForwardingNative::abi).getOrDefault(0)
    private data class Opened(
        val ticket: HostedServicePortApplication.Application,
        val installation: HostedServiceNativeInstall,
        val lane: Lane,
        val rules: List<HostedServiceRule>,
        val bindings: List<HostedServiceNativeTarget<ParcelFileDescriptor>>,
    )

    @Volatile private var current: Opened? = null

    override fun open(
        installation: HostedServiceNativeInstall,
        registration: List<HostedServiceRegistrationRegistry.Source<ParcelFileDescriptor>>,
        application: HostedServicePortApplication.Application,
    ): OpenResult {
        if (version != HostedServiceForwardingAdapter.ABI_VERSION || current != null) return OpenResult.NotInstalled()
        val rules = registration.flatMap { it.rules }
        val ports = registration.flatMap { it.bindings }
        val peers = rules.map { it.member }.distinct().associateWith { peerAddress(it) ?: return OpenResult.NotInstalled() }
        val encodedRules = rules.flatMap {
            listOf(it.member, peers.getValue(it.member), it.protocol.ipProtocol.toLong(),
                it.first.toLong(), it.last.toLong(), it.targetFirst.toLong())
        }.toLongArray()
        val encodedBindings = ports.flatMap {
            if (!it.descriptor.fileDescriptor.valid()) return OpenResult.NotInstalled()
            listOf(it.protocol.ipProtocol, it.port, it.descriptor.fd)
        }.toIntArray()
        val scope = installation.scope
        val handle = RustTierServiceForwardingNative.open(
            session, scope.route.token, scope.installationGeneration, installation.signedNetwork.toLong(),
            installation.entranceIpv4, installation.tun.fd, installation.localIpv4, encodedRules, encodedBindings,
        )
        if (handle <= 0) return forwardingOpenFailure(handle)
        val lane = Lane(handle)
        current = Opened(application, installation, lane, rules,
            ports.map { HostedServiceNativeTarget(it, it.protocol, it.port, installation.localIpv4) })
        return OpenResult.Opened(lane)
    }

    override fun readApplication(ticket: HostedServicePortApplication.Application): HostedServiceNativeApplication<ParcelFileDescriptor>? {
        val value = current?.takeIf { it.ticket === ticket } ?: return null
        if (RustTierServiceForwardingNative.readback(session, value.lane.handle, false) != 1) return null
        return HostedServiceNativeApplication(value.installation, ticket, value.lane,
            HostedServiceNativeCommit.Committed, value.rules, value.bindings)
    }

    override fun readWithdrawal(ticket: HostedServicePortApplication.Withdrawal): HostedServiceNativeWithdrawal? {
        val value = current ?: return null
        val phase = RustTierServiceForwardingNative.readback(session, value.lane.handle, true)
        if (phase != 2 && phase != 3) return null
        if (phase == 3) current = null
        return HostedServiceNativeWithdrawal(value.installation, ticket, value.lane,
            writerRetired = true, operationsSettled = phase == 3, remainingRules = emptyList())
    }

    private inner class Lane(val handle: Long) : HostedServiceForwardingEngine.EngineLane, HostedCombinedReply {
        override fun dispatch() = when (RustTierServiceForwardingNative.dispatch(session, handle)) {
            1 -> HostedServiceForwardingWrite.Wrote
            0 -> HostedServiceForwardingWrite.Empty
            2 -> HostedServiceForwardingWrite.WaitWritable
            else -> HostedServiceForwardingWrite.Denied
        }

        override fun claimsReply(packet: ByteArray) =
            RustTierServiceForwardingNative.reply(session, handle, packet, true) != 3

        override fun replyClaimed(packet: ByteArray) = classifyAndReply(packet)

        override fun classifyAndReply(packet: ByteArray) = when (RustTierServiceForwardingNative.reply(session, handle, packet, false)) {
            0 -> HostedServiceForwardingReply.Queued
            2 -> HostedServiceForwardingReply.QueueFull
            3 -> HostedServiceForwardingReply.Unclaimed
            else -> HostedServiceForwardingReply.Denied
        }

        override fun fence() = RustTierServiceForwardingNative.fence(session, handle)
        override fun close() = RustTierServiceForwardingNative.close(session, handle)
    }
}
