// Exercise snapshot expiry and independent host capability combinations without a device.
package org.rusttier.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PeerObservationTest {
    private val peer = Peer("1122334455", null, "Moon", true, 11, emptyList(), emptyList())
    private val networks = listOf(ConnectionState("1122334455667788", status = "OK"))

    @Test
    fun absentDataIsNotAConfirmedEmptyListAndOldSamplesExpire() {
        val initial = ConnectionState()
        assertEquals(PeerObservationStatus.Disconnected, initial.peerObservationAt(5).status)
        val loading = initial.copy(selectedProfiles = setOf("1122334455667788"))
        assertEquals(PeerObservationStatus.Loading, loading.peerObservationAt(5).status)
        assertEquals(PeerObservationStatus.Unsupported, loading.peerObservationAt(5, supported = false).status)
        assertEquals(PeerObservationStatus.Empty, loading.copy(peersObserved = true).peerObservationAt(5).status)
        val observed = PeerObservation.success(listOf(peer), nowMillis = 100)
        assertEquals(PeerObservationStatus.Observed, observed.status)
        assertTrue(observed.at(101).current)
        assertFalse(observed.at(99).current)
        val expired = observed.at(100 + PeerObservation.STALE_AFTER_MS)
        assertEquals(PeerObservationStatus.Stale, expired.status)
        assertEquals(100L, expired.updatedAtMillis)
        assertFalse(expired.current)
        assertFalse(observed.copy(status = PeerObservationStatus.Failed).current)
    }

    @Test
    fun normalTestsAndFixedMoonTestsAreIndependent() {
        val observed = PeerObservation.success(listOf(peer), 100)
        val pathsOnly = RustTierHostCapabilities(supportsMoonSpeedTest = false, supportsPeerIpRequest = false)
        val moonOnly = RustTierHostCapabilities(supportsMoonSpeedTest = true, supportsPeerSpeedTest = false)
        assertEquals(PeerSpeedAvailability.Available, peer.speedAvailability(pathsOnly, observed, networks))
        assertEquals(PeerSpeedAvailability.Unsupported, peer.speedAvailability(moonOnly, observed, networks))
        assertEquals(PeerSpeedAvailability.Unsupported,
            peer.speedAvailability(pathsOnly, observed.copy(supportsSpeedTest = false), networks))
        assertEquals(PeerSpeedAvailability.NoNetwork, peer.speedAvailability(pathsOnly, observed, emptyList()))
        assertEquals(PeerSpeedAvailability.Planet,
            peer.copy(role = "PLANET").speedAvailability(pathsOnly, observed, networks))
        assertEquals(PeerSpeedAvailability.NotCurrent, peer.speedAvailability(pathsOnly, observed.at(50), networks))
    }
}
