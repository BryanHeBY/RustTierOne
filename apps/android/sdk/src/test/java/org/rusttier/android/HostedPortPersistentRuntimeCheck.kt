package org.rusttier.android

import java.io.File
import kotlinx.coroutines.runBlocking

private const val network = 0x123456789aff0123L

private fun HostedPortPreferenceAuthority.Grant.permit(): HostedPortPreferenceAuthority.Permit =
    (this as HostedPortPreferenceAuthority.Grant.Accepted).permit

private fun allocatedAuthority(directory: File, label: String): Pair<HostedPortPreferenceAuthority, HostedPortPreferenceStore> {
    val storage = File(directory, label)
    check(storage.mkdir())
    return HostedPortPreferenceAuthority() to HostedPortPreferenceStore.inStorage(storage)
}

private fun preferenceRequiresCurrentScope(directory: File) {
    val (authority, store) = allocatedAuthority(directory, "context")
    val missing = store.load()
    val stamp = authority.stamp()
    check(authority.enable(stamp, store, 0, network, 21, null) { "stale_owner" } ==
        HostedPortPreferenceAuthority.Grant.Rejected("stale_owner"))
    check(authority.enable(stamp, store, 0, network, 21, null) { "select_signed_address" } ==
        HostedPortPreferenceAuthority.Grant.Rejected("select_signed_address"))
    check(store.load() == missing && authority.stamp() === stamp)
    val permit = authority.enable(stamp, store, 0, network, 21, "10.244.4.81") { null }.permit()
    val snapshot = store.load()
    check(permit.current() && permit.stillDesired())
    check(snapshot.desired?.matches(network, 21) == true)
    check(authority.resume(authority.stamp(), store, snapshot) { "configuration_changed" } ==
        HostedPortPreferenceAuthority.Grant.Rejected("configuration_changed"))
    check(authority.resume(authority.stamp(), store, snapshot) { "stale_owner" } ==
        HostedPortPreferenceAuthority.Grant.Rejected("stale_owner"))
    check(permit.current() && store.load() == snapshot)
    println("PASS current signed context must qualify before writing On or resuming an exact rules generation")
}

private fun offFencesBeforeWrite(directory: File) {
    val (authority, store) = allocatedAuthority(directory, "ordering")
    val permit = authority.enable(authority.stamp(), store, 0, network, 21, null) { null }.permit()
    val on = store.load()
    val queuedStamp = authority.stamp()
    check(authority.disable(store, 0) { error("stale Off fenced a newer revision") } == "preference_changed")
    check(permit.current())
    check(authority.disable(store, on.revision) {
        check(!permit.current() && store.load() == on)
    } == null)
    check(store.load().desired == null)
    check(authority.resume(queuedStamp, store, on) { error("old resume reached the owner") } ==
        HostedPortPreferenceAuthority.Grant.Rejected("superseded"))
    check(authority.enable(queuedStamp, store, on.revision, network, 21, null) { error("old enable reached the owner") } ==
        HostedPortPreferenceAuthority.Grant.Rejected("superseded"))
    println("PASS accepted Off fences before storage write and a stale command is harmless")
}

private fun failedWriteDoesNotReapply(directory: File) {
    val (authority, store) = allocatedAuthority(directory, "failed-write")
    val permit = authority.enable(authority.stamp(), store, 0, network, 21, null) { null }.permit()
    val on = store.load()
    val disk = File(directory, "failed-write/rusttier-port-preference")
    val original = disk.readBytes()
    disk.writeText("broken")
    check(authority.disable(store, on.revision) { check(!permit.current()) } == "preference_corrupt")
    // Even if the old file becomes readable again, an explicit failed Off
    // remains a local fence. A later explicit On requires fresh validation.
    disk.writeBytes(original)
    check(store.load() == on)
    check(authority.resume(authority.stamp(), store, on) { error("failed Off was auto-resumed") } ==
        HostedPortPreferenceAuthority.Grant.Rejected("superseded"))
    val explicit = authority.enable(authority.stamp(), store, on.revision, network, 21, null) { null }.permit()
    check(explicit.current() && explicit.stillDesired())
    println("PASS an unavailable Off save fences this process and is not silently restored")
}

private fun oneResumeEachInstallation() {
    val gates = HostedPortResumeGate()
    check(!gates.claim(0L, true))
    check(!gates.claim(7L, false))
    check(gates.claim(7L, true))
    check(!gates.claim(7L, true))
    check(!gates.claim(6L, true))
    check(gates.claim(8L, true))
    println("PASS a stale, duplicate, or unconfirmed installation cannot queue another resume")
}

private fun resumeChecksLatestFile(directory: File) {
    val (authority, store) = allocatedAuthority(directory, "readback")
    val initial = authority.enable(authority.stamp(), store, 0, network, 21, null) { null }.permit()
    val old = store.load()
    val stamp = authority.stamp()
    val bumped = store.enable(old, network, 22, null) as HostedPortPreferenceStore.WriteResult.Saved
    check(!initial.stillDesired())
    check(authority.resume(stamp, store, old) { error("old settings reached the owner") } ==
        HostedPortPreferenceAuthority.Grant.Rejected("preference_changed"))
    val confirmed = authority.resume(stamp, store, bumped.snapshot) { null }.permit()
    check(confirmed.current() && confirmed.stillDesired() && !initial.current())
    println("PASS resume rechecks the current durable revision and releases the previous permit")
}

private fun disableWithoutInstallation(directory: File) = runBlocking {
    val (_, store) = allocatedAuthority(directory, "no-installation")
    val on = store.enable(store.load(), network, 23, null) as HostedPortPreferenceStore.WriteResult.Saved
    check(HostedPortForwardingControl.disablePersistent(store, on.snapshot.revision, null) == null)
    check(store.load().desired == null && store.load().revision == on.snapshot.revision + 1)
    println("PASS public Off persists cleanly with no installed session or packet actor")
}

fun main(args: Array<String>) {
    val storage = File(args.single())
    preferenceRequiresCurrentScope(storage)
    offFencesBeforeWrite(storage)
    failedWriteDoesNotReapply(storage)
    oneResumeEachInstallation()
    resumeChecksLatestFile(storage)
    disableWithoutInstallation(storage)
}
