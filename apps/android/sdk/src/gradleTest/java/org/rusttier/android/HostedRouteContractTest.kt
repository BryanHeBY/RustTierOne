package org.rusttier.android

import java.net.Inet4Address
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HostedRouteContractTest {
    private fun prefix(value: String): HostedPrefix = checkNotNull(HostedPrefix.parse(value))

    @Test
    fun prefixCidrNumericAddressOverlapsAndExcluding() {
        val v4 = prefix("10.244.4.10/16")
        assertEquals("10.244.4.10/16", v4.cidr())
        assertEquals("10.244.4.10", v4.address().hostAddress)
        assertEquals(v4.address(), HostedPrefix.numericAddress("10.244.4.10"))
        assertNull(HostedPrefix.numericAddress("example.com"))

        val mapped = prefix("::ffff:192.0.2.1/120")
        assertEquals("::ffff:192.0.2.1/120", mapped.cidr())

        val v6 = prefix("fd00:1234::1/48")
        assertTrue(v4.overlaps(prefix("10.244.99.0/24")))
        assertFalse(v4.overlaps(prefix("192.168.1.0/24")))
        assertFalse(v4.overlaps(v6))
        assertTrue(v6.overlaps(prefix("fd00:1234:0:abcd::/64")))
        assertFalse(v6.overlaps(prefix("fd00:1234:abcd::/64")))

        assertEquals(listOf(prefix("10.244.0.0/16")), v4.excluding(prefix("192.168.1.0/24")))
        assertTrue(v4.excluding(prefix("10.0.0.0/8")).isEmpty())
        assertTrue(v4.excluding(prefix("10.244.0.0/16")).isEmpty())

        val remainder = prefix("10.0.0.0/24").excluding(listOf(prefix("10.0.0.0/26"), prefix("10.0.0.128/26")))
        assertEquals(setOf(prefix("10.0.0.64/26"), prefix("10.0.0.192/26")), remainder.toSet())
    }

    @Test
    fun forPhysicalLanPlansSplitRoutesAndConnectedExclusionsOnly() {
        val plan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/16"),
                routes = listOf("10.244.0.0/16"),
                dnsRequested = false,
            ),
        )
        assertEquals(plan, plan.forPhysicalLan(HostedPhysicalLan()))

        val unrelated = plan.forPhysicalLan(
            HostedPhysicalLan(
                routes = setOf(prefix("192.168.1.0/24")),
                addresses = setOf(prefix("192.168.1.5/24")),
            ),
        )
        assertNotNull(unrelated)
        assertEquals(setOf(prefix("10.244.0.0/16")), unrelated!!.routes)
        assertTrue(unrelated.additionalLocalExclusions.isEmpty())

        val subPrefix = plan.forPhysicalLan(
            HostedPhysicalLan(
                routes = setOf(prefix("10.244.99.0/24")),
                addresses = setOf(prefix("10.244.99.5/24")),
            ),
        )
        assertNotNull(subPrefix)
        assertEquals(setOf(prefix("10.244.99.0/24")), subPrefix!!.additionalLocalExclusions)
        assertFalse(prefix("10.244.99.0/24") in subPrefix.routes)
        assertTrue(subPrefix.routes.isNotEmpty())
        assertTrue(subPrefix.routes.none { it.overlaps(prefix("10.244.99.0/24")) })

        val equalPlan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/24"),
                routes = listOf("10.244.4.0/24"),
                dnsRequested = false,
            ),
        )
        val equalPhysical = equalPlan.forPhysicalLan(
            HostedPhysicalLan(
                routes = setOf(prefix("10.244.4.0/24")),
                addresses = setOf(prefix("10.244.4.5/24")),
            ),
        )
        assertNotNull(equalPhysical)
        assertTrue(equalPhysical!!.routes.isEmpty())
        assertEquals(setOf(prefix("10.244.4.0/24")), equalPhysical.additionalLocalExclusions)

        // Broader physical super-prefix under LongestPrefixPreferLocalOnTie must not add an exclusion.
        val superPrefix = plan.forPhysicalLan(
            HostedPhysicalLan(
                routes = setOf(prefix("10.0.0.0/8")),
                addresses = setOf(prefix("10.1.2.3/8")),
            ),
        )
        assertNotNull(superPrefix)
        assertEquals(setOf(prefix("10.244.0.0/16")), superPrefix!!.routes)
        assertTrue(superPrefix.additionalLocalExclusions.isEmpty())

        // Non-connected managed route split keeps additionalLocalExclusions empty.
        val managedPlan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/16"),
                routes = listOf("10.10.0.0/16"),
                dnsRequested = false,
            ),
        )
        val managedSplit = managedPlan.forPhysicalLan(
            HostedPhysicalLan(
                routes = setOf(prefix("10.10.4.0/24")),
                addresses = setOf(prefix("10.10.4.5/24")),
            ),
        )
        assertNotNull(managedSplit)
        assertTrue(managedSplit!!.additionalLocalExclusions.isEmpty())
        assertTrue(managedSplit.routes.none { it.overlaps(prefix("10.10.4.0/24")) })

        // Default /0 routes in physical LAN are ignored cleanly.
        val defaultIgnored = plan.forPhysicalLan(HostedPhysicalLan(routes = setOf(prefix("0.0.0.0/0"))))
        assertNotNull(defaultIgnored)
        assertEquals(setOf(prefix("10.244.0.0/16")), defaultIgnored!!.routes)
        assertTrue(defaultIgnored.additionalLocalExclusions.isEmpty())

        // Duplicate physical IP conflicts and returns null.
        assertNull(plan.forPhysicalLan(HostedPhysicalLan(addresses = setOf(prefix("10.244.4.10/24")))))
    }

    @Test
    fun routeAdmissionChecksPhysicalLanExclusionsConflictsAndConsent() {
        val key = HostedRouteKey(token = 1L, selection = 2L, physicalNetwork = 3L)
        val plan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/16"),
                routes = listOf("10.244.0.0/16"),
                dnsRequested = false,
            ),
        )
        val lan = HostedPhysicalLan(
            routes = setOf(prefix("10.244.99.0/24")),
            addresses = setOf(prefix("10.244.99.5/24")),
        )
        val effective = checkNotNull(plan.forPhysicalLan(lan))

        val okEvidence = HostedInstalledEvidence(
            key = key,
            consentGranted = true,
            ownedVpn = true,
            mtu = 1400,
            addresses = setOf(prefix("10.244.4.10/16")),
            routes = effective.routes,
            excludedRoutes = setOf(prefix("10.244.99.0/24")),
            physicalLan = lan,
        )
        assertEquals(HostedRouteVerdict.Installed, HostedRouteAdmission.check(key, plan, okEvidence))

        val missingExclusion = okEvidence.copy(excludedRoutes = emptySet())
        assertEquals(HostedRouteVerdict.InstallFailed, HostedRouteAdmission.check(key, plan, missingExclusion))

        val conflictingLan = okEvidence.copy(
            physicalLan = HostedPhysicalLan(addresses = setOf(prefix("10.244.4.10/24"))),
        )
        assertEquals(HostedRouteVerdict.InstallFailed, HostedRouteAdmission.check(key, plan, conflictingLan))

        val denied = okEvidence.copy(consentGranted = false)
        assertEquals(HostedRouteVerdict.PermissionDenied, HostedRouteAdmission.check(key, plan, denied))
    }

    @Test
    fun publicLaneSlotLifecycleWorksAcrossApiBoundary() {
        val slot = HostedPortActorLaneSlot<HostedServiceForwardingLane>()
        var fenced = 0
        var closed = 0
        val lane = object : HostedServiceForwardingLane {
            override fun dispatch(): HostedServiceForwardingWrite = HostedServiceForwardingWrite.Empty
            override fun reply(packet: ByteArray): HostedServiceForwardingReply = HostedServiceForwardingReply.Unclaimed
            override fun close() { closed++ }
        }
        val replyScope = HostedPortReplyScope(
            local = InetAddress.getByName("10.244.4.10") as Inet4Address,
            tcp = setOf(31022),
            udp = emptySet(),
        )
        val plan = HostedPortActorLaneSlot.Plan<HostedServiceForwardingLane>(
            current = { true },
            open = { lane },
            skip = { false },
            fence = { fenced++ },
            replyScope = replyScope,
        )
        assertTrue(slot.stage(plan))
        assertTrue(slot.arm(plan))
        assertEquals(lane, slot.reconcile())
        assertTrue(slot.retire(plan))
        assertEquals(1, fenced)
        assertNull(slot.reconcile())
        assertEquals(1, closed)
        assertTrue(slot.settled(plan))
    }
}
