package org.rusttier.android.perapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageUidAuditTest {
    private val selected = PerAppPolicy(PerAppMode.Allow, setOf("app.a"))

    @Test
    fun missingReverseLookupWrongOwnerOrFailureCannotAuthorize() {
        for (owners in listOf(null, emptySet(), setOf("app.b"))) {
            val result = PackageUidAudit.inspect(selected, { 10001 }, { owners })
            assertEquals(setOf("app.a"), result.unresolved)
            assertThrows(IllegalStateException::class.java) { result.requireVerified() }
        }
        assertFalse(PackageUidAudit.inspect(selected, { -1 }, { selected.packages }).verified)
        assertFalse(PackageUidAudit.inspect(selected, { null }, { selected.packages }).verified)
        assertFalse(PackageUidAudit.inspect(selected, { 10001 }, { error("IPC failed") }).verified)
        assertFalse(PackageUidAudit.inspect(selected, { throw SecurityException() }, { selected.packages }).verified)
    }

    @Test
    fun sharedUidRequiresSelectingAllOwnersAndConsistentLookups() {
        val both = setOf("app.a", "app.b")
        val partial = PackageUidAudit.inspect(selected, { 10123 }, { both })
        assertFalse(partial.verified)
        assertEquals(setOf("app.b"), partial.additionalOwners)
        val full = selected.copy(packages = both)
        val audit = PackageUidAudit.inspect(full, { 10123 }, { both })
        assertTrue(audit.verified)
        assertEquals(both, audit.shared)
        val stale = PackageUidAudit.inspect(full, { if (it == "app.a") 10123 else 10234 }, { both })
        assertFalse(stale.verified)
    }

    @Test
    fun detectsUidChangeReuseAndEventsForAnotherOwner() {
        val original = PackageUidAudit.inspect(selected, { 10001 }, { selected.packages })
        val replaced = PackageUidAudit.inspect(selected, { 10002 }, { selected.packages })
        assertNotEquals(original, replaced)
        assertTrue(original.affectedBy("app.a", 10002))
        assertTrue(original.affectedBy("app.b", 10001))
        assertTrue(original.affectedBy(null, 10001))
        assertFalse(original.affectedBy("app.b", 10002))
        assertFalse(PackageUidAudit.inspect(selected, { 10001 }, { setOf("app.b") }).verified)
    }
}
