package org.rusttier.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.rusttier.android.perapp.PerAppMode
import org.rusttier.android.perapp.PerAppPolicy

class PerAppDaemonMappingTest {
    @Test
    fun mapsDaemonStatusPayloadAndRequestJson() {
        val raw = JSONObject(
            """
            {
              "mode": "allow",
              "packages": ["com.example.alpha", "com.example.beta"],
              "includeRoot": false,
              "allUsers": true,
              "active": {
                "enforced": true,
                "table": 250,
                "priority": 9500,
                "resolvedPackages": 1,
                "unresolvedPackages": ["com.example.beta"],
                "sharedUidPackages": ["com.android.shared"],
                "ruleCount": 2,
                "lastError": null
              }
            }
            """.trimIndent(),
        )
        val mapped = DaemonMappers.mapPerAppStatus(raw)
        assertTrue(mapped.supported)
        assertTrue(mapped.enforced)
        assertTrue(mapped.liveAppliesImmediately)
        assertEquals(PerAppMode.Allow, mapped.policy.mode)
        assertEquals(setOf("com.example.alpha", "com.example.beta"), mapped.policy.packages)
        assertFalse(mapped.policy.includeRoot)
        assertTrue(mapped.policy.allUsers)
        assertEquals(1, mapped.resolvedPackages)
        assertEquals(listOf("com.example.beta"), mapped.unresolvedPackages)
        assertEquals(listOf("com.android.shared"), mapped.sharedUidPackages)
        assertEquals(2, mapped.ruleCount)
        assertEquals(null, mapped.lastError)

        val encoded = PerAppPolicy(PerAppMode.Exclude, setOf("com.example.z", "com.example.a")).toJson()
        assertEquals("exclude", encoded.getString("mode"))
        assertEquals("com.example.a", encoded.getJSONArray("packages").getString(0))
        assertEquals("com.example.z", encoded.getJSONArray("packages").getString(1))
    }
}
