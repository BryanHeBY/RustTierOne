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
    fun peerManagementRequiresBothExactNonzeroIds() {
        val network = "11223344AAEECCBB"
        assertTrue(validPeerTarget("ABCDEF0123", network))
        assertTrue(validPeerTarget("abcdef0123", network))
        assertFalse(validPeerTarget("0000000000", network))
        assertFalse(validPeerTarget("12345", network))
        assertFalse(validPeerTarget("abcdef0123", "0000000000000000"))
        assertFalse(validPeerTarget("abcdef0123", "11223344AAEECCB!"))
    }

    @Test
    fun signedAndInstalledHostChecksRespectPrefixAndPrivateScope() {
        fun checkHost(ip: String, width: Int, expected: Boolean) {
            val address = HostedPrefix.numericAddress(ip) as Inet4Address
            val signed = HostedSignedNetwork(1u, 1u, listOf("$ip/$width"), emptyList())
            assertEquals(expected, address.isServiceHost(width, privateOnly = true))
            assertEquals(expected, signed.hasServiceHost(address, privateOnly = true))
            assertEquals(expected, signed.hasServiceHost(address, privateOnly = false))
            assertFalse(signed.copy(assigned = emptyList()).hasServiceHost(address, privateOnly = false))
        }
        checkHost("10.244.4.0", 16, true)
        checkHost("10.244.4.255", 16, true)
        checkHost("10.244.4.127", 25, false)
        checkHost("10.244.4.128", 25, false)
        checkHost("10.244.4.0", 31, true)
        checkHost("10.244.4.255", 32, true)
        checkHost("10.244.4.1", 0, false)
        checkHost("10.244.4.1", 33, false)
        val carrier = HostedPrefix.numericAddress("100.64.0.1") as Inet4Address
        assertFalse(carrier.isServiceHost(10, privateOnly = true))
        assertTrue(carrier.isServiceHost(10, privateOnly = false))
    }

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
        // 10.244.99.0/24 is already in lan.routes, so additionalLocalExclusions stays empty.
        assertTrue(subPrefix!!.additionalLocalExclusions.isEmpty())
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
        assertTrue(equalPhysical.additionalLocalExclusions.isEmpty())

        // Broader physical super-prefix under LongestPrefixPreferLocalOnTie keeps 10.244.0.0/16.
        val superPrefix = plan.forPhysicalLan(
            HostedPhysicalLan(
                routes = setOf(prefix("10.0.0.0/8")),
                addresses = setOf(prefix("10.1.2.3/8")),
            ),
        )
        assertNotNull(superPrefix)
        assertEquals(setOf(prefix("10.244.0.0/16")), superPrefix!!.routes)
        assertTrue(superPrefix.additionalLocalExclusions.isEmpty())

        // Under PreferLocal, a broader physical super-prefix requires excluding the connected /16.
        val preferLocalSuper = plan.forPhysicalLan(
            HostedPhysicalLan(
                routes = setOf(prefix("10.0.0.0/8")),
                addresses = setOf(prefix("10.1.2.3/8")),
            ),
            preference = RustTierAndroidRoutePlanner.Preference.PreferLocal,
        )
        assertNotNull(preferLocalSuper)
        assertTrue(preferLocalSuper!!.routes.isEmpty())
        assertEquals(setOf(prefix("10.244.0.0/16")), preferLocalSuper.additionalLocalExclusions)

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
    fun preservesLocalPhysicalHostIpsWhenOfferedLongerPrefixes() {
        val v4Plan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/16"),
                routes = listOf("10.32.2.0/25"),
                dnsRequested = false,
            ),
        )
        val v4Lan = HostedPhysicalLan(
            routes = setOf(prefix("10.32.2.0/24")),
            addresses = setOf(prefix("10.32.2.7/24")),
        )
        val v4Effective = checkNotNull(v4Plan.forPhysicalLan(v4Lan))
        assertEquals(setOf(prefix("10.32.2.7/32")), v4Effective.additionalLocalExclusions)
        assertTrue(v4Effective.routes.any { it.contains(checkNotNull(HostedPrefix.numericAddress("10.32.2.6"))) })
        assertTrue(v4Effective.routes.any { it.contains(checkNotNull(HostedPrefix.numericAddress("10.32.2.8"))) })
        assertTrue(v4Effective.routes.none { it.contains(checkNotNull(HostedPrefix.numericAddress("10.32.2.7"))) })

        val v4HostOnlyPlan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/16"),
                routes = listOf("10.32.2.7/32"),
                dnsRequested = false,
            ),
        )
        val v4HostOnly = checkNotNull(v4HostOnlyPlan.forPhysicalLan(v4Lan))
        assertTrue(v4HostOnly.routes.isEmpty())
        assertEquals(setOf(prefix("10.32.2.7/32")), v4HostOnly.additionalLocalExclusions)

        val v6Plan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("fd00:244::10/64"),
                routes = listOf("fd00:32::/80", "fd00:32::7/128"),
                dnsRequested = false,
            ),
        )
        val v6Lan = HostedPhysicalLan(
            routes = setOf(prefix("fd00:32::/64")),
            addresses = setOf(prefix("fd00:32::7/64")),
        )
        val v6Effective = checkNotNull(v6Plan.forPhysicalLan(v6Lan))
        assertEquals(setOf(prefix("fd00:32::7/128")), v6Effective.additionalLocalExclusions)
        assertTrue(v6Effective.routes.none { it.contains(checkNotNull(HostedPrefix.numericAddress("fd00:32::7"))) })
        assertTrue(v6Effective.routes.any { it.contains(checkNotNull(HostedPrefix.numericAddress("fd00:32::8"))) })

        // When the physical LAN prefix already beats the offered route, /32 is not redundantly added.
        val shieldedPlan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/16"),
                routes = listOf("10.32.0.0/16"),
                dnsRequested = false,
            ),
        )
        val shielded = checkNotNull(shieldedPlan.forPhysicalLan(v4Lan))
        assertTrue(shielded.additionalLocalExclusions.isEmpty())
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
    fun routesMatchEnforcesAllSharedTunAndExclusionInvariants() {
        val key = HostedRouteKey(token = 1L, selection = 2L, physicalNetwork = 3L)
        val plan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/16"),
                routes = listOf("10.244.0.0/16"),
                dnsRequested = false,
            ),
        )
        val wifiLan = HostedPhysicalLan(
            routes = setOf(prefix("192.168.1.0/24")),
            addresses = setOf(prefix("192.168.1.5/24")),
        )
        val effective = checkNotNull(plan.forPhysicalLan(wifiLan))
        assertTrue(effective.additionalLocalExclusions.isEmpty())

        // Shared TUN carrying 0.0.0.0/0 passes when Wi-Fi LAN is excluded, fails when missing.
        val sharedTunRoutes = effective.routes + prefix("0.0.0.0/0")
        assertTrue(
            HostedRouteAdmission.routesMatch(
                effectivePlan = effective,
                physicalLanRoutes = wifiLan.routes,
                installedRoutes = sharedTunRoutes,
                excludedRoutes = setOf(prefix("192.168.1.0/24")),
            ),
        )
        assertFalse(
            HostedRouteAdmission.routesMatch(
                effectivePlan = effective,
                physicalLanRoutes = wifiLan.routes,
                installedRoutes = sharedTunRoutes,
                excludedRoutes = emptySet(),
            ),
        )
        assertEquals(
            HostedRouteVerdict.InstallFailed,
            HostedRouteAdmission.check(
                key,
                plan,
                HostedInstalledEvidence(
                    key = key,
                    consentGranted = true,
                    ownedVpn = true,
                    mtu = 1400,
                    addresses = setOf(prefix("10.244.4.10/16")),
                    routes = sharedTunRoutes,
                    excludedRoutes = emptySet(),
                    physicalLan = wifiLan,
                ),
            ),
        )

        // Abnormal RTN_THROW shadowing an effective RT route must fail.
        assertFalse(
            HostedRouteAdmission.routesMatch(
                effectivePlan = effective,
                physicalLanRoutes = wifiLan.routes,
                installedRoutes = effective.routes,
                excludedRoutes = setOf(prefix("192.168.1.0/24"), prefix("10.244.4.0/24")),
            ),
        )
        assertFalse(
            HostedRouteAdmission.routesMatch(
                effectivePlan = effective,
                physicalLanRoutes = wifiLan.routes,
                installedRoutes = effective.routes,
                excludedRoutes = setOf(prefix("192.168.1.0/24"), prefix("10.244.0.0/16")),
            ),
        )

        // Extra unicast route overriding a required exclusion (LAN or /32 host exclusion) must fail.
        val longerPlan = checkNotNull(
            HostedRoutePlan.parse(
                mtu = 1400,
                addresses = listOf("10.244.4.10/16"),
                routes = listOf("10.32.2.0/25"),
                dnsRequested = false,
            ),
        )
        val longerLan = HostedPhysicalLan(
            routes = setOf(prefix("10.32.2.0/24")),
            addresses = setOf(prefix("10.32.2.7/24")),
        )
        val longerEffective = checkNotNull(longerPlan.forPhysicalLan(longerLan))
        val longerExclusions = longerLan.routes + longerEffective.additionalLocalExclusions

        // Valid longer RT routes that are part of effectivePlan.routes pass, along with 0.0.0.0/0.
        assertTrue(
            HostedRouteAdmission.routesMatch(
                effectivePlan = longerEffective,
                physicalLanRoutes = longerLan.routes,
                installedRoutes = longerEffective.routes + prefix("0.0.0.0/0"),
                excludedRoutes = longerExclusions,
            ),
        )
        // Extra /25 overriding 10.32.2.0/24 fails.
        assertFalse(
            HostedRouteAdmission.routesMatch(
                effectivePlan = longerEffective,
                physicalLanRoutes = longerLan.routes,
                installedRoutes = longerEffective.routes + prefix("10.32.2.128/25"),
                excludedRoutes = longerExclusions,
            ),
        )
        // Extra /32 overriding additionalLocalExclusions fails.
        assertFalse(
            HostedRouteAdmission.routesMatch(
                effectivePlan = longerEffective,
                physicalLanRoutes = longerLan.routes,
                installedRoutes = longerEffective.routes + prefix("10.32.2.7/32"),
                excludedRoutes = longerExclusions,
            ),
        )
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
