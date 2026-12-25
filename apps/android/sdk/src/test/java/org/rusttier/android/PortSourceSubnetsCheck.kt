package org.rusttier.android

import java.io.File

fun main(args: Array<String>) {
    val directory = File(args.single())
    val file = File(directory, "rusttier-port-drafts")
    file.writeText("v1\t7\t\nTCP\t30022\t30022\t127.0.0.1\t1\tSSH\n")
    val store = RustTierPortDraftStore.inStorage(directory)
    val old = store.load()
    check(old.sources == PortSourceSubnets.AllAuthorized && old.generation == 7L)
    check(old.rules.single().targetAddress == "127.0.0.1")
    check(old.rules.single().enabled && old.rules.single().label == "SSH")
    println("PASS v1 rule format preserves target, enabled flag and label")

    val list = "10.244.4.9/24, 10.245.0.0/16"
    val parsed = checkNotNull(PortSourceSubnets.parse(list))
    check(parsed.text == "10.244.4.0/24, 10.245.0.0/16")
    check(parsed.nativeTerms().size == 4)
    for (address in listOf("10.244.4.2", "10.245.8.9")) {
        check(parsed.permits(checkNotNull(HostedPrefix.numericAddress(address))))
    }
    check(!parsed.permits(checkNotNull(HostedPrefix.numericAddress("10.244.5.1"))))
    println("PASS a comma-separated list matches the union of its prefixes")

    val both = checkNotNull(PortMappingDraft.validate(MappedTransport.BOTH, "31022-31023", "22022-22023", "10.10.4.2", false, "Dual"))
    val savedBoth = store.save(old, old.rules + both, list) as PortDraftSaveResult.Saved
    val reloaded = store.load()
    check(reloaded == savedBoth.snapshot && reloaded.sources == parsed)
    check(reloaded.rules.last().transport == MappedTransport.BOTH)
    check(!reloaded.rules.last().enabled && reloaded.rules.last().label == "Dual")
    check(reloaded.rules.last().expandTransports().map { it.transport } == listOf(MappedTransport.TCP, MappedTransport.UDP))
    println("PASS v1 draft store persists BOTH transport, disabled flag and label")

    val overlappingUdp = checkNotNull(PortMappingDraft.validate(MappedTransport.UDP, "31023", "5353", "127.0.0.1"))
    check(store.save(reloaded, reloaded.rules + overlappingUdp, list) == PortDraftSaveResult.Conflict)
    check(PortMappingDraft.validate(MappedTransport.TCP, "40000", "40000", "127.0.0.1", label = "bad\tlabel") == null)
    check(PortMappingDraft.validate(MappedTransport.TCP, "40000", "40000", "127.0.0.1", label = "bad\nlabel") == null)
    check(store.load() == reloaded)
    println("PASS BOTH overlap and control-character labels are rejected cleanly")

    for (invalid in listOf("10.244.4.0/33", "10.244.4.0/24,", "10.244.4.0/24,,10.245.0.0/16", "bad", "::1/64")) {
        check(store.save(reloaded, reloaded.rules, invalid) == PortDraftSaveResult.Invalid)
        check(store.load() == reloaded)
    }
    check((store.save(reloaded, reloaded.rules, " ") as PortDraftSaveResult.Saved)
        .snapshot.sources == PortSourceSubnets.AllAuthorized)
    println("PASS malformed restrictions never turn into unrestricted configuration")
}
