package org.rusttier.android.perapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PerAppPolicyTest {
    @Test
    fun emptySelectionNormalizesToAllWhilePreservingOptions() {
        val policy = PerAppPolicy.fromUiSelection(
            selectionMode = PerAppSelectionMode.Bypass,
            packages = emptySet(),
            includeRoot = true,
            allUsers = false,
        )
        assertEquals(PerAppMode.All, policy.mode)
        assertTrue(policy.packages.isEmpty())
        assertTrue(policy.includeRoot)
        assertFalse(policy.allUsers)
    }

    @Test
    fun jsonRoundTripSortsDeduplicatesAndUsesDefaults() {
        val policy = PerAppPolicy.fromUiSelection(
            PerAppSelectionMode.Proxy,
            setOf("com.example.b", "com.example.a", "com.example.b"),
        )
        val json = policy.toJson()
        assertEquals("allow", json.getString("mode"))
        assertFalse(json.getBoolean("includeRoot"))
        assertTrue(json.getBoolean("allUsers"))
        val restored = PerAppPolicy.fromJson(json)
        assertEquals(listOf("com.example.a", "com.example.b"), restored.packages.toList())
        assertEquals(PerAppSelectionMode.Proxy, restored.toUiSelectionMode())
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsInvalidPackageNames() {
        PerAppPolicy(PerAppMode.Exclude, setOf("bad/package")).normalized()
    }
}
