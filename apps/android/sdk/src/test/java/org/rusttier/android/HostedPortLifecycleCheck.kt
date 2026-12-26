package org.rusttier.android

import kotlinx.coroutines.runBlocking

import org.rusttier.android.HostedServiceApplicationState.Applied
import org.rusttier.android.HostedServiceApplicationState.Disabled
import org.rusttier.android.HostedServiceApplicationState.Prepared
import org.rusttier.android.HostedServiceCleanupState.None
import org.rusttier.android.HostedServiceCleanupState.NotInstalled
import org.rusttier.android.HostedServiceCleanupState.Pending
import org.rusttier.android.HostedServiceCleanupState.Withdrawn
import org.rusttier.android.HostedServiceForwardingEngine.OpenResult

private class PortFixture(
    var scopeCode: Int = 2,
    useLegacyCheck: Boolean = false,
) {
    var current = true
    var throwOnOpen = false
    var throwOnDispatch = false
    var throwOnClose = false
    var opens = 0
    var fences = 0
    var writes = 0
    var release = false
    var native = HostedServiceApplicationStatus(11, Prepared, None)
    val owner = HostedServiceEvidenceOwnerRead { current }
    private val requested = HostedServiceForwardingRequest(HostedServiceForwardingOwnerId(), 11, 5, 23, listOf(1))
    val state = HostedPortAttemptState(requested.authorizationGeneration, listeners = 4)
    private val engine = object : HostedServiceForwardingEngine.EngineLane {
        override fun claimsReply(packet: ByteArray) = true
        override fun dispatch(): HostedServiceForwardingWrite {
            if (throwOnDispatch) error("Synthetic optional dispatch failure")
            writes++
            return HostedServiceForwardingWrite.Wrote
        }
        override fun replyClaimed(packet: ByteArray) = HostedServiceForwardingReply.Queued
        override fun fence() { fences++ }
        override fun close() { if (throwOnClose) error("Synthetic optional close failure") }
    }
    val adapter = HostedServiceForwardingAdapter(requested, Thread.currentThread(), { current && state.enabled },
        verifyRegistration = {
            val scope = if (useLegacyCheck) owner.scope { scopeCode } else owner.networkMappingScope { scopeCode }
            scope == HostedServiceScope.Current
        },
        nativeOpen = {
            opens++
            if (throwOnOpen) error("Unknown native result")
            OpenResult.Opened(engine)
        },
        actorEntered = {}, beginRetire = {}, actorExited = {},
        nativeRead = { native }, terminal = {},
    )
    fun receive() = adapter.readReceipt().also { state.observe(it, release) }
    fun markApplied() { native = HostedServiceApplicationStatus(11, Applied, None) }
    fun markWithdrawn() { native = HostedServiceApplicationStatus(11, Disabled, Withdrawn) }
}

fun main() {
    val legacy = PortFixture(useLegacyCheck = true)
    check(legacy.adapter.openLane() == null)
    check(legacy.adapter.readReceipt().cleanup == NotInstalled && legacy.opens == 0)
    println("PASS reproduces the old second check rejecting verified TUN code 2")

    for (code in 1..2) {
        val rt = PortFixture(scopeCode = code)
        check(rt.owner.networkMappingScope { code } == HostedServiceScope.Current)
        check(rt.state.observation() == HostedPortControlReadback(HostedPortControlState.Prepared, 23))
        val lane = checkNotNull(rt.adapter.openLane())
        check(lane.dispatch() == HostedServiceForwardingWrite.Denied && rt.writes == 0)
        check(rt.receive().application == Prepared)
        rt.markApplied()
        check(rt.receive().application == Applied)
        check(rt.state.observation().state == HostedPortControlState.Applied)
        check(rt.state.observation().activeListeners == 4 && !rt.state.observation().retirementConfirmed)
        check(lane.dispatch() == HostedServiceForwardingWrite.Wrote && rt.writes == 1 && rt.opens == 1)
        lane.close()
    }
    println("PASS verified TUN codes 1 and 2 both enter the same actor and wait for the same native receipt")

    val gone = PortFixture()
    val missing = HostedServiceEvidenceOwnerRead { true }
    check(gone.owner.networkMappingScope { gone.current = false; 2 } == HostedServiceScope.Unverified)
    check(missing.networkMappingScope { throw UnsatisfiedLinkError() } == HostedServiceScope.Unavailable)
    check(missing.networkMappingScope { error("Known missing JNI must not be queried again") } == HostedServiceScope.Unavailable)
    for (code in listOf(0, 7)) {
        val rejected = PortFixture(scopeCode = code)
        check(rejected.adapter.openLane() == null && rejected.opens == 0)
        val terminal = rejected.receive()
        check(terminal.cleanup == NotInstalled)
        check(!rejected.state.settled && rejected.state.observation().state == HostedPortControlState.WithdrawalPending)
        rejected.release = true
        rejected.receive()
        check(rejected.state.settled)
        check(rejected.state.observation() == HostedPortControlReadback(
            HostedPortControlState.Disabled, 23, "binding_unconfirmed", retirementConfirmed = true,
        ))
    }
    println("PASS wrong TUN, missing JNI and changed owner fail closed without stale applying text")

    val beforeOpen = PortFixture()
    val slot = HostedPortActorLaneSlot<HostedServiceForwardingLane>()
    val scope = HostedPortReplyScope(java.net.InetAddress.getByAddress(byteArrayOf(10, 23, 0, 1)) as java.net.Inet4Address, setOf(39125), emptySet())
    val plan = HostedPortActorLaneSlot.Plan(
        beforeOpen.state::enabled, beforeOpen.adapter::openLane, beforeOpen.adapter::skipLane,
        beforeOpen.adapter::revoke, scope,
    )
    check(slot.stage(plan))
    check(beforeOpen.state.stop(null) && !beforeOpen.state.stop(null))
    check(slot.retire(plan))
    check(!slot.arm(plan))
    check(slot.reconcile() == null && beforeOpen.opens == 0)
    check(beforeOpen.receive().cleanup == NotInstalled)
    check(beforeOpen.state.observation().state == HostedPortControlState.WithdrawalPending)
    check(!slot.stage(plan))
    beforeOpen.release = slot.settled(plan)
    beforeOpen.receive()
    check(beforeOpen.state.settled && beforeOpen.state.observation() ==
        HostedPortControlReadback(HostedPortControlState.Disabled, 23, retirementConfirmed = true))
    check(!HostedPortControlReadback().retirementConfirmed)
    println("PASS stop before the actor enters never opens and waits for reservation release")

    val live = PortFixture()
    val admitted = checkNotNull(live.adapter.openLane())
    live.markApplied()
    val lateApplied = live.receive()
    check(live.state.stop(null))
    live.adapter.revoke()
    live.state.observe(lateApplied, reservationReleased = false)
    check(live.state.observation().state == HostedPortControlState.WithdrawalPending)
    check(admitted.dispatch() == HostedServiceForwardingWrite.Denied && live.writes == 0 && live.fences > 0)
    admitted.close()
    live.markWithdrawn()
    live.receive()
    check(!live.state.settled && live.state.observation().state == HostedPortControlState.WithdrawalPending)
    check(live.state.observation().activeListeners == 0 && !live.state.observation().retirementConfirmed)
    // A Native Withdrawn receipt without actor settlement is still pending.
    check(!runBlocking { live.state.awaitRetirement(1) })
    live.release = true
    live.receive()
    check(live.state.settled && live.state.observation().state == HostedPortControlState.Withdrawn)
    check(live.state.observation().retirementConfirmed)
    check(runBlocking { live.state.awaitRetirement(0) })
    live.state.observe(lateApplied, reservationReleased = false)
    check(live.state.observation().state == HostedPortControlState.Withdrawn)
    println("PASS stop fences an installed lane and a late Applied receipt can never reopen it")

    val uncertain = PortFixture().also { it.throwOnOpen = true }
    check(uncertain.adapter.openLane() == null)
    val unknown = uncertain.receive()
    check(unknown.cleanup == Pending && unknown.application == Disabled)
    check(!uncertain.state.settled && uncertain.state.observation().state == HostedPortControlState.WithdrawalPending)
    println("PASS an unknown native failure stays pending instead of claiming stopped or preparing")

    replyOwnership()
    replyHistoryEquivalence()
    println("PASS only mapped replies enter service JNI even on a lane error or retirement")

    forwardingFaults()
    println("PASS an optional dispatch or cleanup failure cannot unwind the shared packet actor or fake settlement")
}

private fun replyPacket(protocol: Int, port: Int, firstFragment: Boolean = false): ByteArray =
    ByteArray(40).also {
        it[0] = 0x45
        it[3] = 40
        if (firstFragment) it[6] = 0x20
        it[9] = protocol.toByte()
        byteArrayOf(10, 23, 0, 1).copyInto(it, 12)
        it[20] = (port ushr 8).toByte()
        it[21] = port.toByte()
    }

private fun replyOwnership() {
    val owner = PortFixture()
    val slot = HostedPortActorLaneSlot<HostedServiceForwardingLane>()
    val scope = HostedPortReplyScope(
        java.net.InetAddress.getByAddress(byteArrayOf(10, 23, 0, 1)) as java.net.Inet4Address,
        setOf(39125), emptySet(),
    )
    val plan = HostedPortActorLaneSlot.Plan(
        owner.state::enabled, owner.adapter::openLane, owner.adapter::skipLane,
        owner.adapter::revoke, scope,
    )
    val icmp = replyPacket(1, 39125)
    val ordinaryTcp = replyPacket(6, 39126)
    val ordinaryUdp = replyPacket(17, 39125)
    val ownedTcp = replyPacket(6, 39125)
    fun assertOrdinary() {
        for (packet in listOf(icmp, ordinaryTcp, ordinaryUdp, replyPacket(6, 39126, firstFragment = true))) {
            var called = false
            check(!slot.consumeReply(packet) { called = true } && !called)
        }
    }
    check(!slot.consumeReply(ownedTcp) { error("No lane is installed") })
    assertOrdinary()
    check(slot.stage(plan) && slot.arm(plan))
    checkNotNull(slot.reconcile())
    assertOrdinary()
    var invoked = false
    check(slot.consumeReply(ownedTcp) { invoked = true; error("Synthetic SDK failure") } && invoked)
    check(slot.consumeReply(replyPacket(6, 39125, firstFragment = true)) {})
    check(slot.retire(plan) && slot.reconcile() == null && slot.settled(plan))
    check(slot.consumeReply(ownedTcp) {})
    assertOrdinary()
}


private fun forwardingFaults() {
    val owner = PortFixture().also {
        it.throwOnDispatch = true
        it.throwOnClose = true
    }
    val slot = HostedPortActorLaneSlot<HostedServiceForwardingLane>()
    val scope = HostedPortReplyScope(
        java.net.InetAddress.getByAddress(byteArrayOf(10, 23, 0, 1)) as java.net.Inet4Address,
        setOf(39125), emptySet(),
    )
    val plan = HostedPortActorLaneSlot.Plan(
        owner.state::enabled, owner.adapter::openLane, owner.adapter::skipLane,
        owner.adapter::revoke, scope,
    )
    check(slot.stage(plan) && slot.arm(plan))
    val lane = checkNotNull(slot.reconcile())
    owner.markApplied()
    owner.receive()
    check(lane.dispatch() == HostedServiceForwardingWrite.Denied)
    check(owner.fences > 0 && owner.writes == 0)
    check(owner.receive().cleanup == Pending)
    check(slot.retire(plan) && slot.reconcile() == null)
    check(!slot.stage(plan) && !owner.state.settled)
    check(!slot.consumeReply(replyPacket(1, 39125)) {})
}

private fun replyHistoryEquivalence() {
    val history = HostedPortReplyScope.History()
    val scopes = (0 until 1000).map { index ->
        val ip = byteArrayOf(10, 23, 0, (1 + index % 3).toByte())
        val local = java.net.InetAddress.getByAddress(ip) as java.net.Inet4Address
        val ports = setOf(30000 + index)
        if (index % 2 == 0) HostedPortReplyScope(local, ports, emptySet())
        else HostedPortReplyScope(local, emptySet(), ports)
    }
    scopes.forEach { history.remember(it) }
    fun compare(packet: ByteArray) {
        check(history.protects(packet) == scopes.any { it.protects(packet) })
    }
    for (protocol in listOf(1, 6, 17)) {
        for (source in 1..4) for (port in listOf(0, 30000, 30001, 30499, 30999, 31000)) {
            val packet = replyPacket(protocol, port, firstFragment = true)
            packet[15] = source.toByte()
            compare(packet)
            compare(packet.copyOf(20))
            packet[7] = 1
            compare(packet)
        }
    }
}
