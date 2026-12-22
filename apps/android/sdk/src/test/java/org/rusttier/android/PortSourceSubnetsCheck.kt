package org.rusttier.android

import java.io.File

fun main(args: Array<String>) {
    val directory = File(args.single())
    val file = File(directory, "rusttier-port-drafts")
    file.writeText("v3\t7\nTCP\t30022\t30022\t127.0.0.1\n")
    val store = RustTierPortDraftStore.inStorage(directory)
    val old = store.load()
    check(old.sources == PortSourceSubnets.AllAuthorized && old.generation == 7L)
    check(old.rules.single().targetAddress == "127.0.0.1")
    println("PASS current rule format is preserved at upgrade")

    val list = "10.244.4.9/24, 10.245.0.0/16"
    val parsed = checkNotNull(PortSourceSubnets.parse(list))
    check(parsed.text == "10.244.4.0/24, 10.245.0.0/16")
    check(parsed.nativeTerms().size == 4)
    for (address in listOf("10.244.4.2","10.245.8.9")) {
        check(parsed.permits(checkNotNull(HostedPrefix.numericAddress(address))))
    }
    check(!parsed.permits(checkNotNull(HostedPrefix.numericAddress("10.244.5.1"))))
    println("PASS a comma-separated list matches the union of its prefixes")

    val saved = store.save(old, old.rules, list) as PortDraftSaveResult.Saved
    check(store.load() == saved.snapshot && saved.snapshot.sources == parsed)
    for (invalid in listOf("10.244.4.0/33", "10.244.4.0/24,", "10.244.4.0/24,,10.245.0.0/16", "bad", "::1/64")) {
        check(store.save(saved.snapshot, saved.snapshot.rules, invalid) == PortDraftSaveResult.Invalid)
        check(store.load() == saved.snapshot)
    }
    check((store.save(saved.snapshot, saved.snapshot.rules, " ") as PortDraftSaveResult.Saved)
        .snapshot.sources == PortSourceSubnets.AllAuthorized)
    println("PASS malformed restrictions never turn into unrestricted configuration")
}
