// Exercise the production status projection on sequences of native snapshots.
package org.rusttier.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class NetworkConnectionStatusTest {
    private val first = "aabbccddee000001"
    private val second = "aabbccddee000002"

    private fun profile(id: String = first, status: String = "OK", online: Boolean = false) =
        ConnectionState(profileId = id, status = status, interfaceReady = true, online = online)

    private fun snapshot(vararg profiles: ConnectionState): ConnectionState {
        val byId = profiles.associateBy { checkNotNull(it.profileId) }
        return profiles.first().copy(selectedProfiles = byId.keys, profiles = byId)
    }

    @Test
    fun initialTunnelReadinessWaitsUntilFirstConnectionThenReportsRealDisconnect() {
        val initial = snapshot(profile(status = "REQUESTING_CONFIGURATION")).withConnectionHistory(ConnectionState())
        val ready = snapshot(profile()).withConnectionHistory(initial)
        val connected = snapshot(profile(online = true)).withConnectionHistory(ready)
        val offline = snapshot(profile()).withConnectionHistory(connected)

        assertEquals(R.string.connecting, statusLabel(initial))
        assertEquals(R.string.connecting, statusLabel(ready))
        assertEquals(R.string.connecting, statusLabel(ready.profiles.getValue(first)))
        assertEquals(R.string.connected, statusLabel(connected))
        assertEquals(R.string.overlay_offline, statusLabel(offline))
        assertEquals(R.string.overlay_offline, statusLabel(offline.profiles.getValue(first)))
    }

    @Test
    fun recentlySelectedProfileDoesNotInheritAnotherProfilesConnectionHistory() {
        val connected = snapshot(profile(online = true)).withConnectionHistory(ConnectionState())
        val mixed = snapshot(profile(), profile(second)).withConnectionHistory(connected)
        assertEquals(R.string.overlay_offline, statusLabel(mixed.profiles.getValue(first)))
        assertEquals(R.string.connecting, statusLabel(mixed.profiles.getValue(second)))

        val deselected = snapshot(profile(second)).withConnectionHistory(mixed)
        val reenabled = snapshot(profile(), profile(second)).withConnectionHistory(deselected)
        assertEquals(R.string.connecting, statusLabel(reenabled.profiles.getValue(first)))
    }

    @Test
    fun aPriorSameIdSnapshotCannotOverwriteReenable() {
        val old = snapshot(profile(online = true)).copy(selectionGeneration = 10)
        val desired = snapshot(profile(status = "CONNECTING")).copy(selectionGeneration = 12)
        assertFalse(desired.acceptsSnapshot(old))
        assertTrue(desired.acceptsSnapshot(old.copy(selectionGeneration = 12)))
        assertFalse(desired.acceptsSnapshot(snapshot(profile(id = second)).copy(selectionGeneration = 12)))
    }

    @Test
    fun actionableFailuresRemainVisibleDuringFirstConnection() {
        for ((state, label) in listOf(
            "ACCESS_DENIED" to R.string.access_denied,
            "NOT_FOUND" to R.string.network_not_found,
            "AUTHENTICATION_REQUIRED" to R.string.authentication_required,
            "ERROR" to R.string.connection_error,
        )) {
            val failed = snapshot(profile(status = state)).withConnectionHistory(ConnectionState())
            assertEquals(label, statusLabel(failed))
        }
    }
}
