package org.rusttier.android.perapp

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AtomicPerAppStoreTest {
    @Test
    fun savesAndLoadsAtomicallyWithoutLeavingTempFile() {
        val dir = Files.createTempDirectory("rt-perapp-store").toFile()
        try {
            val file = dir.resolve("per_app_routing.json")
            val store = AtomicPerAppStore(file)
            assertEquals(PerAppPolicy(), store.load())

            val policy = PerAppPolicy(
                mode = PerAppMode.Exclude,
                packages = setOf("com.example.two", "com.example.one"),
                includeRoot = false,
                allUsers = true,
            )
            store.save(policy)
            assertTrue(file.isFile)
            assertFalse(dir.resolve("per_app_routing.json.tmp").exists())
            assertEquals(policy.normalized(), store.load())
        } finally {
            dir.deleteRecursively()
        }
    }
}
