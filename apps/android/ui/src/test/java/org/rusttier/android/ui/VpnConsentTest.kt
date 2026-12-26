package org.rusttier.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnConsentTest {
    private val profile = Profile("aabbccddeeff0001", "test")
    private val profiles = listOf(profile)
    private val connection = ConnectionState(selectionGeneration = 7)
    private fun request() = VpnConsentRequest(setOf(profile.id), connection, profiles)

    @Test
    fun cancellationFailureAndRecreationNeverConsumeANewerRequest() {
        val old = request()
        val retry = request()
        val gate = VpnConsentGate()
        assertTrue(gate.begin(old))
        assertFalse(gate.begin(retry))
        assertTrue(gate.consume(old))
        assertNull(gate.pending)
        assertTrue(gate.begin(retry))
        assertFalse(gate.consume(old))
        assertTrue(gate.consume(retry))
        assertFalse(gate.consume(retry))
        val recreated = VpnConsentGate()
        assertFalse(recreated.consume(old))
        assertTrue(recreated.begin(request()))
        assertFalse(recreated.consume(retry))
    }

    @Test
    fun authorizationRequiresSameGenerationSelectionAndProfileFlags() {
        val request = request()
        assertTrue(request.matches(connection, profiles))
        assertFalse(request.matches(connection.copy(selectionGeneration = 8), profiles))
        assertFalse(request.matches(connection.copy(selectedProfiles = setOf(profile.id)), profiles))
        assertFalse(request.matches(connection.copy(status = "DISCONNECTING"), profiles))
        assertFalse(request.matches(connection, emptyList()))
        assertFalse(request.matches(connection, listOf(profile.copy(dns = true))))
        assertFalse(request.matches(connection, listOf(profile.copy(revision = "readded"))))
    }

    @Test
    fun aSuccessfulResultRequiresAnotherPermissionCheckBeforeDispatch() {
        val request = request()
        val denied = R.string.rusttier_consent_denied
        val changed = R.string.rusttier_consent_changed
        var verifications = 0
        assertEquals(denied, request.denialReason(false, connection, profiles) { verifications++; true })
        assertEquals(changed, request.denialReason(true, connection, emptyList()) { verifications++; true })
        assertEquals(0, verifications)
        assertEquals(denied, request.denialReason(true, connection, profiles) { false })
        assertEquals(denied, request.denialReason(true, connection, profiles) { throw SecurityException() })
        assertNull(request.denialReason(true, connection, profiles) { true })
    }

    @Test
    fun consentAndAuthorizationDoNotImplyInstalledAddresses() {
        val waiting = ConnectionState(status = "REQUESTING_CONFIGURATION", online = true)
        assertEquals(R.string.rusttier_connecting, statusLabel(waiting))
        val authorized = waiting.copy(status = "OK")
        assertEquals(R.string.rusttier_authorized, statusLabel(authorized))
        val installed = authorized.copy(interfaceReady = true, addresses = listOf("10.1.1.1/24"))
        assertEquals(R.string.rusttier_connected, statusLabel(installed))
    }
}
