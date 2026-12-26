package org.rusttier.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PortForwardingModelsTest {
    @Test
    fun editDeleteAndInsertRejectChangedSnapshots() {
        val rules = (1..3).map { PortForwardRule(PortForwardProtocol.Tcp, 31000 + it, null, "127.0.0.1", 8080) }
        val config = PortForwardConfig(rules = rules, etag = "a", connectionGeneration = 3L)
        val edit = PortRuleEdit(config, 1)
        val replacement = rules[1].copy(label = "B")
        assertEquals(replacement, edit.applyTo(config, replacement)?.rules?.get(1))
        for (changed in listOf(
            config.copy(rules = rules.drop(1)), config.copy(rules = rules.reversed()),
            config.copy(etag = "b"), config.copy(connectionGeneration = 4L),
            config.copy(ownerNetwork = "new"),
        )) {
            assertNull(edit.applyTo(changed, replacement))
            assertNull(edit.applyTo(changed, null))
            assertNull(PortRuleEdit(config, null).applyTo(changed, replacement))
        }
    }

    @Test
    fun validatesRangesArbitraryTargetsAndOverlaps() {
        val (tcpRule, tcpErr) = PortForwardValidation.validateRule(
            protocol = PortForwardProtocol.Both,
            listenText = "31022-31024",
            targetAddressText = "10.10.4.20",
            targetPortText = "22000",
            labelText = "  ssh  ",
            enabled = true,
            existingRules = emptyList(),
        )
        assertNull(tcpErr)
        assertNotNull(tcpRule)
        assertEquals(31022, tcpRule!!.listenPort)
        assertEquals(31024, tcpRule.listenPortEnd)
        assertEquals(22002, tcpRule.targetPortEnd)
        assertEquals("ssh", tcpRule.label)
        assertFalse(PortForwardValidation.isLoopbackTarget(tcpRule.targetAddress))

        val (overlapRule, overlapErr) = PortForwardValidation.validateRule(
            protocol = PortForwardProtocol.Udp,
            listenText = "31024",
            targetAddressText = "127.0.0.1",
            targetPortText = "5353",
            labelText = "",
            enabled = true,
            existingRules = listOf(tcpRule),
        )
        assertNull(overlapRule)
        assertEquals(PortForwardValidationError.OverlappingRule, overlapErr)

        for (bad in listOf("0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255", "fe80::1")) {
            val (_, err) = PortForwardValidation.validateRule(
                protocol = PortForwardProtocol.Tcp,
                listenText = "40000",
                targetAddressText = bad,
                targetPortText = "80",
                labelText = "",
                enabled = true,
                existingRules = emptyList(),
            )
            assertEquals("expected invalid target for $bad", PortForwardValidationError.InvalidTargetAddress, err)
        }

        val (debugRule, debugErr) = PortForwardValidation.validateRule(
            protocol = PortForwardProtocol.Tcp,
            listenText = "31555",
            targetAddressText = "::1",
            targetPortText = "5555",
            labelText = "",
            enabled = true,
            existingRules = emptyList(),
        )
        assertNull(debugErr)
        assertTrue(PortForwardValidation.touchesSensitiveDebugPort(debugRule!!))
        assertTrue(PortForwardValidation.isLoopbackTarget(debugRule.targetAddress))
    }

    @Test
    fun canonicalizesAndRejectsBadAllowedSources() {
        val (parsed, err) = PortForwardValidation.parseAllowedSources("10.244.4.99/24, 2001:db8:1::99/48, 10.244.4.0/24")
        assertNull(err)
        assertEquals(listOf("10.244.4.0/24", "2001:db8:1:0:0:0:0:0/48"), parsed)

        assertEquals(emptyList<String>(), PortForwardValidation.parseAllowedSources("  ").first)
        assertEquals(
            PortForwardValidationError.InvalidSourceCidr,
            PortForwardValidation.parseAllowedSources("10.244.4.0/33").second,
        )
        assertEquals(
            PortForwardValidationError.InvalidSourceCidr,
            PortForwardValidation.parseAllowedSources("not-a-cidr").second,
        )
    }

    @Test
    fun enforcesHostedCapabilitiesDebugPortBlockIpv4OnlyAndSelfLoop() {
        val hosted = PortForwardCapabilities(
            forbidsDebugPorts = true,
            supportsIpv6Sources = false,
            requiresRulesToEnable = true,
            supportsEntranceSelection = true,
            hostedScopeNotice = true,
        )

        val (_, debugErr) = PortForwardValidation.validateRule(
            protocol = PortForwardProtocol.Tcp,
            listenText = "31555",
            targetAddressText = "127.0.0.1",
            targetPortText = "5555",
            labelText = "adb",
            enabled = true,
            existingRules = emptyList(),
            capabilities = hosted,
        )
        assertEquals(PortForwardValidationError.DebugPortForbidden, debugErr)

        val (_, loopErr) = PortForwardValidation.validateRule(
            protocol = PortForwardProtocol.Both,
            listenText = "31022",
            targetAddressText = "10.244.4.10",
            targetPortText = "31022",
            labelText = "",
            enabled = true,
            existingRules = emptyList(),
            capabilities = hosted,
            entranceAddress = "10.244.4.10",
        )
        assertEquals(PortForwardValidationError.SelfLoopTarget, loopErr)

        val existing = (0 until 16).map { i ->
            PortForwardRule(PortForwardProtocol.Both, 20000 + i, null, "127.0.0.1", 20000 + i)
        }
        val (_, capErr) = PortForwardValidation.validateRule(
            protocol = PortForwardProtocol.Tcp,
            listenText = "21000",
            targetAddressText = "127.0.0.1",
            targetPortText = "21000",
            labelText = "",
            enabled = true,
            existingRules = existing,
            capabilities = hosted,
        )
        assertEquals(PortForwardValidationError.TooManyRules, capErr)

        assertEquals(
            PortForwardValidationError.InvalidIpv4SourceCidr,
            PortForwardValidation.parseAllowedSources("fd18::/64", hosted).second,
        )
        assertEquals(
            listOf("10.244.4.0/24"),
            PortForwardValidation.parseAllowedSources("10.244.4.9/24", hosted).first,
        )
    }
}
