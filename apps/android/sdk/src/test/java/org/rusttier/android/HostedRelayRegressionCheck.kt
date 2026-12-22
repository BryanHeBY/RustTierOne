package org.rusttier.android

import java.util.concurrent.TimeUnit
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

fun main() {
    repeatedRequests()
    idleDeadlines()
    queueOwnership()
    println("PASS repeated Moon actions, relay idle deadlines, datagram queue ownership and limits")
}
