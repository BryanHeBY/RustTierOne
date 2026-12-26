package org.rusttier.android

import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class HostedPortRelayRetirementTest {
    @get:Rule
    val folder = TemporaryFolder()

    @Test
    fun rejectsWildcardAddressesAndAliasedInterfaceIndicesBeforeAllocating() {
        val local = InetAddress.getByName("10.0.0.1") as Inet4Address
        val any = InetAddress.getByName("0.0.0.0") as Inet4Address
        fun prepare(ip: Inet4Address, entry: Inet4Address, index: Int = 2) = HostedPortRelay.prepare(
            ip, entry, index, 1, setOf(local), PortSourceSubnets.AllAuthorized, emptyList(),
            { true }, { _, _ -> error("unexpected TCP") }, { _, _ -> error("unexpected UDP") },
        )
        assertNull(prepare(any, local))
        assertNull(prepare(local, any))
        assertNull(prepare(local, local, 1))
    }

    @Test
    fun privateRangeCannotClaimAnOldEntranceOrLocalTargetPort() {
        val local = InetAddress.getByName("10.0.0.1") as Inet4Address
        val rules = listOf(
            checkNotNull(PortMappingDraft.validate(MappedTransport.TCP, "49152-49153", "8100-8101", "127.0.0.1")),
            checkNotNull(PortMappingDraft.validate(MappedTransport.TCP, "49155", "49158", local.hostAddress)),
        )
        val reserved = HostedPortRelay.reservedPorts(local, rules)
        assertFalse(relayRangeAvailable(49151, 2, reserved))
        assertFalse(relayRangeAvailable(49153, 1, reserved))
        assertFalse(relayRangeAvailable(49155, 1, reserved))
        assertFalse(relayRangeAvailable(49158, 1, reserved))
        assertTrue(relayRangeAvailable(49156, 2, reserved))
    }

    // Empty rules run the real receiver without opening Android sockets.
    private fun relay(current: () -> Boolean): HostedPortRelay {
        val local = InetAddress.getByAddress(byteArrayOf(10, 0, 0, 1)) as Inet4Address
        return checkNotNull(HostedPortRelay.prepare(
            local, local, 2, 1, emptySet(), PortSourceSubnets.AllAuthorized, emptyList(),
            current, { _, _ -> error("unexpected TCP") }, { _, _ -> error("unexpected UDP") },
        ))
    }

    @Test
    fun cancellationCannotReleaseTheReservationWhileAWorkerStillOwnsADescriptor() = runBlocking {
        val owner = Thread.currentThread()
        val acquired = CountDownLatch(1)
        val finish = CountDownLatch(1)
        folder.newFile().inputStream().use { file ->
            val gate = HostedDescriptorGate(file, onClose = { it.close() })
            val relay = relay {
                if (Thread.currentThread() === owner) true else {
                    // Hold the same kind of lease as receive() during a blocking poll.
                    gate.use {
                        acquired.countDown()
                        finish.await(10, TimeUnit.SECONDS)
                    }
                    false
                }
            }
            try {
                assertTrue(relay.activate())
                assertTrue(acquired.await(5, TimeUnit.SECONDS))
                gate.requestClose()
                relay.retire()
                assertTrue(file.fd.valid())
                assertFalse(relay.tryRelease { error("actor released during poll") })
                finish.countDown()
                withTimeout(5_000) {
                    while (!relay.tryRelease { true }) delay(1)
                }
                assertFalse(file.fd.valid())
            } finally {
                finish.countDown()
                relay.close()
            }
        }
    }

    @Test
    fun unusedRelayCanSettleImmediatelyOnceTheActorIsReady() {
        relay { true }.use { relay ->
            relay.retire()
            assertFalse(relay.tryRelease { false })
            assertTrue(relay.tryRelease { true })
        }
    }
}
