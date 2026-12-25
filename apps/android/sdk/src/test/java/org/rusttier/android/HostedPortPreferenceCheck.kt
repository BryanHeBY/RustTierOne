package org.rusttier.android

import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

private val network = 0xfedcba9876543210UL.toLong()

private fun HostedPortPreferenceStore.WriteResult.saved(): HostedPortPreferenceStore.Snapshot =
    (this as HostedPortPreferenceStore.WriteResult.Saved).snapshot

fun main(args: Array<String>) {
    val directory = File(args.single())
    val existingDrafts = File(directory, "rusttier-port-drafts")
    val oldDraftBytes = "v1\t21\t\nTCP\t9100\t9200\t127.0.0.1\t1\t\n".toByteArray()
    existingDrafts.writeBytes(oldDraftBytes)
    val first = HostedPortPreferenceStore.inStorage(directory)
    val missing = first.load()
    check(missing.revision == 0L && missing.desired == null && missing.issue == null)
    println("PASS missing preference defaults off without adopting a saved rule")

    val enabled = first.enable(missing, network, 21, "10.244.4.81").saved()
    val afterRestart = HostedPortPreferenceStore.inStorage(directory)
    check(afterRestart.load() == enabled)
    val wanted = checkNotNull(enabled.desired)
    check(wanted.network == network && wanted.entrance == "10.244.4.81")
    check(wanted.matches(network, 21) && !wanted.matches(network, 22) && !wanted.matches(network xor 1, 21))
    println("PASS explicit on survives restart only for the same network and rules generation")

    check(first.enable(enabled, network, 21, "10.244.4.81").saved() == enabled)
    val savedOff = afterRestart.disable(enabled).saved()
    check(savedOff.desired == null && savedOff.revision == enabled.revision + 1)
    check(HostedPortPreferenceStore.inStorage(directory).load() == savedOff)
    val stale = first.enable(enabled, network, 21)
    check(stale == HostedPortPreferenceStore.WriteResult.Changed(savedOff))
    check(first.load() == savedOff && existingDrafts.readBytes().contentEquals(oldDraftBytes))
    println("PASS durable off wins over stale enable and leaves existing drafts intact")

    val start = CountDownLatch(1)
    val firstChoice = AtomicReference<HostedPortPreferenceStore.WriteResult>()
    val secondChoice = AtomicReference<HostedPortPreferenceStore.WriteResult>()
    val worker1 = thread {
        start.await()
        firstChoice.set(HostedPortPreferenceStore.inStorage(directory).enable(savedOff, network, 21))
    }
    val worker2 = thread {
        start.await()
        secondChoice.set(HostedPortPreferenceStore.inStorage(directory).enable(savedOff, network, 22))
    }
    start.countDown()
    worker1.join()
    worker2.join()
    val pair = listOf(firstChoice.get(), secondChoice.get())
    val winner = pair.filterIsInstance<HostedPortPreferenceStore.WriteResult.Saved>().single().snapshot
    check(pair.filterIsInstance<HostedPortPreferenceStore.WriteResult.Changed>().single().current == winner)
    check(first.load() == winner && winner.desired?.entrance == null)
    println("PASS concurrent settings revisions have one winner and an exact stale readback")

    val invalid = HostedPortPreferenceStore.WriteResult.InvalidSelection
    check(first.enable(winner, 0, 21) == invalid)
    check(first.enable(winner, network, 0) == invalid)
    check(first.enable(winner, network, 21, "a.example") == invalid)
    check(first.enable(winner, network, 21, "10.244.4.081") == invalid)
    check(first.enable(winner, network, 21, "0.0.0.0") == invalid)
    check(first.load() == winner && existingDrafts.readBytes().contentEquals(oldDraftBytes))
    println("PASS invalid intent leaves current preference and drafts untouched")

    val preference = File(directory, "rusttier-port-preference")
    for (record in listOf(
        "v2\t1\ton\tfedcba9876543210\t21\t10.244.4.81\n",
        "v1\t1\ton\tfedcba9876543210\t21\t10.244.4.81",
        "v1\t1\ton\tfedcba9876543210\t21\t10.244.4.81\nextra\n",
        "x".repeat(1024),
    )) {
        preference.writeText(record)
        val damaged = first.load()
        check(damaged.desired == null && damaged.issue == HostedPortPreferenceStore.Issue.Corrupt)
        check(first.enable(damaged, network, 21) == HostedPortPreferenceStore.WriteResult.Failed(HostedPortPreferenceStore.Issue.Corrupt))
        check(preference.readText() == record)
    }
    val unavailable = HostedPortPreferenceStore.inStorage(File(directory, "missing-parent")).load()
    check(unavailable.desired == null && unavailable.issue == HostedPortPreferenceStore.Issue.Unavailable)
    check(existingDrafts.readBytes().contentEquals(oldDraftBytes))
    println("PASS malformed, partial and unreadable preferences fail closed with an explicit issue")
}
