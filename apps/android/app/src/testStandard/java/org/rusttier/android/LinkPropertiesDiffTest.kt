package org.rusttier.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkPropertiesDiffTest {
    private val base = LinkPropertiesFingerprint(
        interfaceName = "wlan0",
        addresses = listOf("192.168.1.10/24", "fd00::10/64"),
        gatewayRoutes = listOf("0.0.0.0/0->192.168.1.1"),
        mtu = 1500,
    )

    @Test
    fun refreshesWhenNoPreviousFingerprintExists() {
        assertTrue(shouldRefreshForLinkProperties(null, base))
    }

    @Test
    fun ignoresUnchangedFingerprint() {
        val copy = base.copy(
            addresses = listOf("192.168.1.10/24", "fd00::10/64"),
            gatewayRoutes = listOf("0.0.0.0/0->192.168.1.1"),
        )
        assertFalse(shouldRefreshForLinkProperties(base, copy))
    }

    @Test
    fun refreshesOnInterfaceAddressRouteOrMtuChange() {
        assertTrue(shouldRefreshForLinkProperties(base, base.copy(interfaceName = "rmnet0")))
        assertTrue(shouldRefreshForLinkProperties(base, base.copy(addresses = listOf("192.168.1.11/24"))))
        assertTrue(shouldRefreshForLinkProperties(base, base.copy(gatewayRoutes = listOf("0.0.0.0/0->192.168.1.254"))))
        assertTrue(shouldRefreshForLinkProperties(base, base.copy(mtu = 1400)))
    }
}
