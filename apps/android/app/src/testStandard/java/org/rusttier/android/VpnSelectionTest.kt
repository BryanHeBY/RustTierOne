package org.rusttier.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.rusttier.android.ui.ConnectionState

class VpnSelectionTest {
    private val ids = setOf("aabbccddeeff0001")

    @Test
    fun dispatchFailuresNeverPublishPendingSelectionAndRetryIsPossible() {
        val previous = ConnectionState(selectionGeneration = 6)
        val failure = dispatchVpnSelection(previous, ids, 7, "not started") { throw SecurityException() }
        assertEquals("ERROR", failure.status)
        assertEquals("not started", failure.error)
        assertEquals(6L, failure.selectionGeneration)
        assertTrue(failure.selectedProfiles.isEmpty())
        assertFalse(failure.acceptsVpnStart(7, ids))
        val retry = dispatchVpnSelection(failure, ids, 7, "not started") { true }
        assertTrue(retry.acceptsVpnStart(7, ids))
        assertEquals("CONNECTING", retry.status)
        assertFalse(retry.interfaceReady)
        assertFalse(retry.acceptsVpnStart(6, ids))
        assertFalse(retry.acceptsVpnStart(7, emptySet()))
        val failedStop = dispatchVpnSelection(retry, emptySet(), 8, "not stopped") { false }
        assertEquals(ids, failedStop.selectedProfiles)
        assertEquals(7L, failedStop.selectionGeneration)
        assertEquals("not stopped", failedStop.error)
    }

    @Test
    fun revokedOrRejectedSelectionForgetsPendingAndInstalledAddresses() {
        val original = ConnectionState(
            nodeId = "node",
            selectionGeneration = 1,
            selectedProfiles = ids,
            status = "OK",
            addresses = listOf("10.0.0.1/24"),
            interfaceReady = true,
        )
        val failed = original.failedVpnStart(2, "revoked")
        assertEquals("ERROR", failed.status)
        assertEquals("revoked", failed.error)
        assertFalse(failed.interfaceReady)
        assertTrue(failed.selectedProfiles.isEmpty())
        assertTrue(failed.addresses.isEmpty())
        assertFalse(failed.acceptsVpnStart(1, ids))
    }

    @Test
    fun readinessRequiresAuthorizationAndInstalledAddresses() {
        val profile = ConnectionState(status = "OK", interfaceReady = true, addresses = listOf("10.0.0.2/24"))
        fun ready(value: ConnectionState, tunnelReady: Boolean = true): Boolean {
            val verified = ConnectionState(
                interfaceReady = tunnelReady, profiles = mapOf(ids.single() to value),
            ).withVerifiedVpnInterface()
            assertEquals(verified.interfaceReady, verified.profiles.getValue(ids.single()).interfaceReady)
            return verified.interfaceReady
        }
        assertTrue(ready(profile))
        assertFalse(ready(profile, tunnelReady = false))
        assertFalse(ready(profile.copy(status = "REQUESTING_CONFIGURATION")))
        assertFalse(ready(profile.copy(addresses = emptyList())))
        assertFalse(ready(profile.copy(interfaceReady = false)))
    }
}
