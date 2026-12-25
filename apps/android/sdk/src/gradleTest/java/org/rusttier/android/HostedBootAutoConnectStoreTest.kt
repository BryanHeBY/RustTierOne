package org.rusttier.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class HostedBootAutoConnectStoreTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val networkId = "aabbccddee001122"

    @Test
    fun persistsV1RecordAndSupportsRecordToggleDisableClear() {
        val dir = tempFolder.newFolder("boot")
        val store = HostedBootAutoConnectStore.inStorage(dir)
        val initial = store.load()
        assertEquals(0L, initial.revision)
        assertFalse(initial.enabled)
        assertNull(initial.target)
        assertNull(initial.issue)

        assertEquals(HostedBootAutoConnectStore.WriteResult.InvalidTarget, store.setEnabled(initial, true))

        val recorded = (store.recordConfirmedTarget(initial, networkId.uppercase(), 12L, "sha256:abc123")
            as HostedBootAutoConnectStore.WriteResult.Saved).snapshot
        assertFalse(recorded.enabled)
        assertEquals(networkId, recorded.target?.networkId)
        assertEquals(12L, recorded.target?.confirmedRouteRevision)
        assertEquals("sha256:abc123", recorded.target?.confirmedRouteDigest)

        val enabled = (store.setEnabled(recorded, true) as HostedBootAutoConnectStore.WriteResult.Saved).snapshot
        assertTrue(enabled.enabled)
        assertEquals(enabled, HostedBootAutoConnectStore.inStorage(dir).load())

        val raw = File(dir, "rusttier-boot-autoconnect").readText()
        assertTrue(raw.startsWith("v1\t2\ton\t$networkId\t12\tsha256:abc123\n"))

        val stale = store.disable(recorded)
        assertEquals(HostedBootAutoConnectStore.WriteResult.Changed(enabled), stale)

        val disabled = (store.disable(enabled) as HostedBootAutoConnectStore.WriteResult.Saved).snapshot
        assertFalse(disabled.enabled)
        assertEquals(enabled.target, disabled.target)

        val cleared = (store.clearTarget(disabled) as HostedBootAutoConnectStore.WriteResult.Saved).snapshot
        assertFalse(cleared.enabled)
        assertNull(cleared.target)
    }

    @Test
    fun corruptAndUnreadableFilesFailClosed() {
        val dir = tempFolder.newFolder("boot-corrupt")
        val file = File(dir, "rusttier-boot-autoconnect")
        val store = HostedBootAutoConnectStore.inStorage(dir)
        for (bad in listOf(
            "v2\t1\ton\t$networkId\t1\tdigest\n",
            "v1\t1\ton\t\t0\t\n",
            "v1\t1\ton\t0000000000000000\t1\tdigest\n",
            "v1\t1\ton\t$networkId\t0\tdigest\n",
            "v1\t1\ton\t$networkId\t1\tbad digest\n",
            "v1\t1\ton\t$networkId\t1\tdigest",
        )) {
            file.writeText(bad)
            val snap = store.load()
            assertFalse(snap.enabled)
            assertNull(snap.target)
            assertEquals(HostedBootAutoConnectStore.Issue.Corrupt, snap.issue)
        }
        val missingParent = HostedBootAutoConnectStore.inStorage(File(dir, "does-not-exist")).load()
        assertFalse(missingParent.enabled)
        assertEquals(HostedBootAutoConnectStore.Issue.Unavailable, missingParent.issue)
    }
}
