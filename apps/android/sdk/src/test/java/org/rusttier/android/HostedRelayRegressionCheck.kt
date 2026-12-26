package org.rusttier.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.runBlocking
import org.rusttier.android.HostedMoonTerminals.Action
import org.rusttier.android.HostedMoonTerminals.Cancellation
import org.rusttier.android.HostedMoonTerminals.Leg
import org.rusttier.android.HostedMoonTerminals.Outcome

private fun repeatedRequests() {
    val target = HostedMoonTarget("11", "22", "33", "192.0.2.10:9993", "44")
    val owner = HostedMoonRequests(Any())
    val reducer = checkNotNull(owner.current(target, 1, 1, owner.generation(), 0))
    for (action in Action.entries) {
        val leg = if (action == Action.Probe) Leg.Probe else Leg.Qualification
        val first = reducer.begin(action, 1000, 2000)
        check(owner.submit(target, 1, 1, first, leg) { 19L } == 19L)
        repeat(12) {
            val duplicate = reducer.begin(action, 1001, 2000)
            check(reducer.terminal(duplicate.id)?.outcome == Outcome.Busy)
            check(reducer.latest(action) == null)
            check(owner.submit(target, 1, 1, duplicate, leg) { error("duplicate submitted") } == null)
        }
        val tokens = mutableListOf<Long>()
        val ended = owner.cancel(target, 1, 1, first, Cancellation.UserButton, 1020) { tokens += it }
        check(ended?.outcome == Outcome.Cancelled && reducer.latest(action) == ended)
        check(owner.cancel(target, 1, 1, first, Cancellation.UserButton, 1021) { tokens += it } == null)
        check(tokens == listOf(19L))
    }
    owner.retire(1030)
    val late = reducer.begin(Action.Both, 1040, 1000)
    check(reducer.terminal(late.id)?.outcome == Outcome.ScopeChanged)
    check(!reducer.expect(late, Leg.Qualification, 20))
}

private fun idleDeadlines() {
    fun seconds(n: Long) = TimeUnit.SECONDS.toNanos(n)
    val upload = HostedRelayActivity(true, 0)
    repeat(360) {
        val now = (it + 1) * 250_000_000L
        check(!upload.expire(now))
        upload.progress(true, now)
    }
    check(!upload.expire(seconds(120) - 1))
    check(upload.expire(seconds(120)))
    upload.progress(true, seconds(121))
    check(upload.expire(seconds(121)))
    val replies = HostedRelayActivity(true, 0)
    for (i in 1L..59L) {
        replies.progress(false, seconds(i))
        check(!replies.expire(seconds(i)))
    }
    check(replies.expire(seconds(60)))
    val tcp = HostedRelayActivity(false, 0)
    check(!tcp.expire(seconds(59)))
    tcp.progress(false, seconds(59))
    check(!tcp.expire(seconds(118)))
    check(tcp.expire(seconds(119)))
}

private fun queueOwnership() = runBlocking {
    val queue = HostedDatagramQueue()
    val bytes = ByteArray(65507)
    repeat(4) {
        bytes[0] = it.toByte()
        check(queue.offer(bytes, bytes.size))
    }
    check(!queue.offer(bytes, bytes.size))
    repeat(4) { check(queue.next()?.first() == it.toByte()) }
    repeat(8) { check(queue.offer(bytes, 0)) }
    check(!queue.offer(bytes, 0))
    check(checkNotNull(queue.next()).isEmpty())
    queue.cancel()
    check(queue.next() == null && !queue.offer(bytes, 0))
}

private fun descriptorGateLifecycle() {
    val retired = AtomicInteger()
    val closed = AtomicInteger()
    val order = mutableListOf<String>()
    val gate = HostedDescriptorGate(
        "fd-1",
        onRetire = { retired.incrementAndGet(); synchronized(order) { order += "retire" } },
        onClose = { closed.incrementAndGet(); synchronized(order) { order += "close" } },
    )
    val first = checkNotNull(gate.acquire())
    val second = checkNotNull(gate.acquire())
    check(first == "fd-1" && second == "fd-1")
    gate.requestClose()
    check(retired.get() == 1 && closed.get() == 0)
    check(gate.acquire() == null)
    check(gate.use { true } == null) { "closed gate accepted a lease" }
    gate.release()
    check(closed.get() == 0)
    gate.release()
    check(closed.get() == 1)
    gate.requestClose()
    check(retired.get() == 1 && closed.get() == 1)
    check(synchronized(order) { order.toList() } == listOf("retire", "close"))

    val idleOrder = mutableListOf<String>()
    val idleGate = HostedDescriptorGate(
        "fd-idle",
        onRetire = { synchronized(idleOrder) { idleOrder += "retire" } },
        onClose = { synchronized(idleOrder) { idleOrder += "close" } },
    )
    idleGate.requestClose()
    idleGate.requestClose()
    check(synchronized(idleOrder) { idleOrder.toList() } == listOf("retire", "close"))

    val retireEntered = CountDownLatch(1)
    val releaseRetire = CountDownLatch(1)
    val raceClosed = AtomicInteger()
    val raceOrder = mutableListOf<String>()
    val raceFailure = AtomicReference<Throwable?>()
    val raceGate = HostedDescriptorGate(
        "fd-race",
        onRetire = {
            retireEntered.countDown()
            check(releaseRetire.await(5, TimeUnit.SECONDS))
            synchronized(raceOrder) { raceOrder += "retire-done" }
        },
        onClose = {
            raceClosed.incrementAndGet()
            synchronized(raceOrder) { raceOrder += "close" }
        },
    )
    check(raceGate.acquire() == "fd-race")
    val closer = Thread {
        runCatching { raceGate.requestClose() }.onFailure { raceFailure.compareAndSet(null, it) }
    }
    closer.start()
    check(retireEntered.await(5, TimeUnit.SECONDS))
    raceGate.release()
    check(raceClosed.get() == 0)
    releaseRetire.countDown()
    closer.join(5_000)
    check(!closer.isAlive && raceFailure.get() == null)
    check(raceClosed.get() == 1)
    check(synchronized(raceOrder) { raceOrder.toList() } == listOf("retire-done", "close"))
}

private fun relayRangePortReservation() {
    for (reserved in listOf(5037, 5554, 5555)) {
        check(!relayRangeAvailable(reserved, 1, emptySet()))
        check(!relayRangeAvailable(reserved - 1, 2, emptySet()))
        check(!relayRangeAvailable(reserved - 2, 3, emptySet()))
    }
    check(!relayRangeAvailable(8080, 1, setOf(8080)))
    check(!relayRangeAvailable(8079, 3, setOf(8080)))
    check(!relayRangeAvailable(0, 1, emptySet()))
    check(!relayRangeAvailable(-1, 1, emptySet()))
    check(!relayRangeAvailable(1000, 0, emptySet()))
    check(!relayRangeAvailable(65535, 2, emptySet()))
    check(relayRangeAvailable(5036, 1, emptySet()))
    check(relayRangeAvailable(5038, 1, emptySet()))
    check(relayRangeAvailable(5556, 3, emptySet()))
    check(relayRangeAvailable(65535, 1, emptySet()))
}

fun main() {
    repeatedRequests()
    idleDeadlines()
    queueOwnership()
    descriptorGateLifecycle()
    relayRangePortReservation()
    println("PASS repeated Moon actions, relay idle deadlines, datagram queue ownership, descriptor gate, and debug port exclusions")
}
