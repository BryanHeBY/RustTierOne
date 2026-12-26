package org.rusttier.android

import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Exercise the full enablePersistent path with real disk stores and receipt polling. */
class HostedPortControlSwitchTest {
    @get:Rule val storage = TemporaryFolder()

    private val session = RustTierHostedSession()
    private val actor = TestActor()
    private val owner = AtomicReference<HostedPortForwardingControl.Transport?>()
    private val firstApplied = listOf("prepare-1-$FIRST", "applied-1")
    private val firstReleased = firstApplied + listOf("fenced-1", "released-1")
    private val rule = checkNotNull(PortMappingDraft.validate(MappedTransport.BOTH, "31022", "22022", "127.0.0.1"))
    private lateinit var transport: HostedPortForwardingControl.Transport
    private lateinit var control: HostedPortForwardingControl
    private lateinit var preferences: HostedPortPreferenceStore
    private lateinit var drafts: RustTierPortDraftStore
    private lateinit var initial: HostedPortPreferenceStore.Snapshot
    private var generation = 0L

    private suspend fun enable(sequence: Long, entrance: String, revision: Long) = control.enablePersistent(
        sequence, checkNotNull(HostedPortForwardingControl.Selection.create(generation, entrance)),
        preferences, revision, transport,
    )

    private suspend fun until(done: () -> Boolean) = withTimeout(5_000) {
        while (!done()) delay(10)
    }

    private fun withActiveEntrance(test: suspend () -> Unit) = runBlocking {
        preferences = HostedPortPreferenceStore.inStorage(storage.root)
        drafts = RustTierPortDraftStore.inStorage(storage.root)
        val saved = drafts.save(drafts.load(), listOf(rule)) as PortDraftSaveResult.Saved
        generation = saved.snapshot.generation
        // The Linux CI runner provides two interface indices. The test relay
        // never opens a socket, uses an actual interface address or sends data.
        val iface = NetworkInterface.getNetworkInterfaces().toList().first { !it.isLoopback }
        session.installedInterface = iface.name
        transport = checkNotNull(HostedPortForwardingControl.Transport.fromInstalledVpn(
            session, 1, ParcelFileDescriptor(71), HostedPrefix.numericAddress(FIRST) as Inet4Address,
            16, NETWORK, session.installedVpn, iface.name, Network(), emptyList(), VpnService(),
        ) { true })
        owner.set(transport)
        control = HostedPortForwardingControl(drafts, actor, owner::get)
        try {
            assertNull(enable(1, FIRST, 0))
            until { control.readback(1, generation).state == HostedPortControlState.Applied }
            initial = preferences.load()
            assertEquals(FIRST, initial.desired?.entrance)
            assertEquals(2, control.readback(1, generation).activeListeners)
            withTimeout(12_000) { test() }
        } finally {
            actor.withdrawn.set(true)
            actor.releaseAllowed.set(true)
            control.stop()
            assertTrue(control.awaitRetirement(5_000))
            assertFalse(actor.reserved.get())
        }
    }

    /** Wait for the controller to observe native withdrawal with the reservation
     * still held. Drive the race at this barrier instead of sleeping for a poll. */
    private suspend fun switching(atBarrier: suspend (Deferred<String?>) -> Unit) = coroutineScope {
        val change = async { enable(2, SECOND, initial.revision) }
        until { change.isCompleted || "fenced-1" in actor.events }
        if (change.isCompleted) error("Switch returned ${change.await()} before retirement")
        actor.withdrawn.set(true)
        until { change.isCompleted || actor.withdrawalObserved.isCompleted }
        assertFalse(change.isCompleted)
        assertEquals(firstApplied + "fenced-1", actor.events)
        assertTrue(actor.reserved.get())
        assertEquals(initial, preferences.load())
        val pending = control.readback(1, generation)
        assertEquals(HostedPortControlState.WithdrawalPending, pending.state)
        assertFalse(pending.retirementConfirmed)
        assertEquals(0, pending.activeListeners)
        atBarrier(change)
    }

    private fun interrupted(
        expectedIssue: String,
        interrupt: suspend (Deferred<String?>) -> Unit,
    ) = withActiveEntrance {
        switching { change ->
            interrupt(change)
            actor.releaseAllowed.set(true)
            if (change.isCancelled) assertEquals("cancelled", expectedIssue)
            else assertEquals(expectedIssue, change.await())
            assertTrue(control.awaitRetirement(5_000))
            assertTrue(control.readback(1, generation).retirementConfirmed)
            assertFalse(actor.reserved.get())
            assertEquals(firstReleased, actor.events)
            if (expectedIssue == "preference_changed") assertNull(preferences.load().desired)
            else assertEquals(initial, preferences.load())
        }
    }

    @Test
    fun replacesBothListenersOnlyAfterActorRelease() = withActiveEntrance {
        switching { change ->
            actor.releaseAllowed.set(true)
            assertNull(change.await())
            until { control.readback(2, generation).state == HostedPortControlState.Applied }
            assertEquals(firstReleased + listOf("prepare-2-$SECOND", "applied-2"), actor.events)
            assertEquals(2, control.readback(2, generation).activeListeners)
            assertEquals(0, control.readback(1, generation).activeListeners)
            val updated = HostedPortPreferenceStore.inStorage(storage.root).load()
            assertEquals(initial.revision + 1, updated.revision)
            assertEquals(SECOND, updated.desired?.entrance)
        }
    }

    @Test
    fun invalidReplacementPreservesFirstEntrance() = withActiveEntrance {
        assertEquals("select_signed_address", enable(2, "10.244.4.99", initial.revision))
        assertEquals("stale_owner", enable(1, SECOND, initial.revision))
        assertEquals("preference_changed", enable(2, SECOND, initial.revision + 1))
        session.allowSecond = false
        assertEquals("binding_unconfirmed", enable(2, SECOND, initial.revision))
        assertEquals(HostedPortControlState.Applied, control.readback(1, generation).state)
        assertEquals(firstApplied, actor.events)
        assertEquals(initial, preferences.load())
    }

    @Test
    fun mismatchedInterfaceCannotStartReplacement() = withActiveEntrance {
        session.installedInterface = "different-vpn"
        assertEquals("binding_unconfirmed", enable(2, SECOND, initial.revision))
        assertEquals(firstApplied, actor.events)
        assertEquals(initial, preferences.load())
    }

    @Test
    fun vpnChangedDuringDrainWithSameInterface() = interrupted("binding_unconfirmed") {
        session.installedVpn = Network()
    }

    @Test
    fun installationChangedBeforeActorRegistration() = withActiveEntrance {
        switching { change ->
            actor.beforeRegistration = { session.installedInterface = "different-vpn" }
            actor.releaseAllowed.set(true)
            assertNull(change.await())
            until { control.readback(2, generation).retirementConfirmed }
            val rejected = control.readback(2, generation)
            assertEquals(HostedPortControlState.Disabled, rejected.state)
            assertEquals("binding_unconfirmed", rejected.issue)
            assertEquals(0, rejected.activeListeners)
            assertEquals(firstReleased + listOf("prepare-2-$SECOND", "rejected-2"), actor.events)
            assertFalse(actor.reserved.get())
        }
    }

    @Test fun scopeRevokedDuringDrain() = interrupted("binding_unconfirmed") { session.allowSecond = false }
    @Test fun ownerLostDuringDrain() = interrupted("superseded") { owner.set(null) }
    @Test fun stoppedDuringDrain() = interrupted("superseded") { control.stop() }
    @Test fun callerCancelledDuringDrain() = interrupted("cancelled") { it.cancelAndJoin() }

    @Test
    fun draftChangedDuringDrain() = interrupted("configuration_changed") {
        assertTrue(drafts.save(drafts.load(), listOf(rule.copy(label = "changed"))) is PortDraftSaveResult.Saved)
    }

    @Test
    fun disabledDuringDrain() = interrupted("preference_changed") {
        assertNull(HostedPortForwardingControl.disablePersistent(preferences, initial.revision, control))
        assertNull(preferences.load().desired)
        assertFalse(control.readback(1, generation).retirementConfirmed)
    }

    @Test
    fun callerTimedOutBeforeRelease() = interrupted("request_pending") {
        assertEquals("request_pending", it.await())
        assertFalse(control.readback(1, generation).retirementConfirmed)
    }
}
