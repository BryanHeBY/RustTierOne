package org.rusttier.android

import java.net.Inet4Address
import java.net.InetAddress
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class HostedPortEntranceSwitchTest {
    private fun installation(sequence: Long, address: Int, network: Long = 7) = HostedServiceForwardingInstallation(
        sequence, 3, 9, network, 40,
        InetAddress.getByAddress(byteArrayOf(10, 0, 0, address.toByte())) as Inet4Address,
        InetAddress.getByAddress(byteArrayOf(10, 0, 0, 1)) as Inet4Address, 16,
    )

    private val first = installation(1, 10)
    private val second = installation(2, 11)
    private val request = HostedServiceForwardingRequest(HostedServiceForwardingOwnerId(), 1, 3, 9, listOf(2))
    private val applied = HostedServiceForwardingReceipt(
        request, HostedServiceApplicationState.Applied, HostedServiceCleanupState.None,
    )
    private val withdrawn = HostedServiceForwardingReceipt(
        request, HostedServiceApplicationState.Disabled, HostedServiceCleanupState.Withdrawn,
    )

    private fun active() = HostedPortAttemptState(9, 1).also { it.observe(applied, false) }

    @Test
    fun waitsForBothNativeWithdrawalAndActorReleaseAndRechecksBeforeReplacement() = runTest {
        val old = active()
        val events = mutableListOf<String>()
        val switch = async {
            old.prepareReplacement(first, second, {
                events.add("validate")
                null
            }, {
                assertFalse(old.enabled)
                events.add("retire")
            })
        }
        runCurrent()
        assertEquals(listOf("validate", "retire"), events)
        old.observe(applied, true)
        assertEquals(HostedPortControlState.WithdrawalPending, old.observation().state)
        old.observe(withdrawn, false)
        runCurrent()
        assertFalse(switch.isCompleted)
        old.observe(withdrawn, true)
        assertNull(switch.await())
        assertTrue(old.observation().retirementConfirmed)
        assertEquals(listOf("validate", "retire", "validate"), events)
    }

    @Test
    fun staleInvalidDuplicateAndUnappliedRequestsDoNotRetireTheListener() = runTest {
        val old = active()
        val noRetire = { error("unexpected retirement") }
        for (target in listOf(installation(1, 11), installation(2, 11, 8))) {
            assertEquals("stale_owner", old.prepareReplacement(first, target, { null }, noRetire))
        }
        assertEquals("request_pending", old.prepareReplacement(first, installation(2, 10), { null }, noRetire))
        assertEquals("binding_unconfirmed", old.prepareReplacement(first, second, { "binding_unconfirmed" }, noRetire))
        assertEquals(HostedPortControlState.Applied, old.observation().state)
        val preparing = HostedPortAttemptState(9, 1)
        assertEquals("request_pending", preparing.prepareReplacement(first, second, { null }, noRetire))
        assertTrue(preparing.enabled)
    }

    @Test
    fun concurrentStopOrChangedAuthorityWinsWhileWaiting() = runTest {
        for (issue in listOf("superseded", "preference_changed", "configuration_changed", "binding_unconfirmed")) {
            val old = active()
            var changed: String? = null
            val switch = async { old.prepareReplacement(first, second, { changed }, {}) }
            runCurrent()
            changed = issue
            old.observe(withdrawn, true)
            assertEquals(issue, switch.await())
        }
    }

    @Test
    fun timeoutAndCancellationLeaveOnlyCleanupRunning() = runTest {
        for (cancel in listOf(true, false)) {
            val old = active()
            var checks = 0
            val switch = async {
                old.prepareReplacement(first, second, { checks++; null }, {}, timeoutMs = 100)
            }
            runCurrent()
            if (cancel) switch.cancelAndJoin() else assertEquals("request_pending", switch.await())
            assertFalse(old.settled)
            assertFalse(old.enabled)
            old.observe(withdrawn, true)
            assertTrue(old.awaitRetirement(1))
            runCurrent()
            assertEquals(1, checks)
        }
    }
}
