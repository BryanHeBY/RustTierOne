package org.rusttier.android.perapp

import java.io.IOException
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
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

    @Test
    fun distinguishesMissingInvalidAndInaccessibleWithoutRewritingThem() {
        val dir = Files.createTempDirectory("perapp").toFile()
        try {
            val file = dir.resolve(AtomicPerAppStore.DEFAULT_FILE_NAME)
            val store = AtomicPerAppStore(file)
            assertEquals(PolicyRead.Missing, store.read())
            file.mkdir()
            assertEquals(PolicyRead.Unavailable, store.read())
            assertThrows(IOException::class.java) { store.load() }
            assertThrows(IOException::class.java) { store.save(PerAppPolicy()) }
            assertThrows(IllegalStateException::class.java) { store.resetCorruptPolicy() }
            file.delete()
            val all = """{"mode":"all","packages":[]}"""
            for (invalid in listOf(
                "", "{}", "{", "[]", "$all extra", "$all$all",
                """{"mode":"all","mode":"all","packages":[]}""",
                """{"mode":"all","packages":[],"version":2}""",
                """{"mode":"all","packages":[],"allUsers":"true"}""",
                """{"mode":"bad","packages":[]}""",
                """{"mode":"all","packages":["com.test"]}""",
                """{"mode":"allow","packages":[]}""",
                """{"mode":"exclude"}""",
                """{"mode":"allow","packages":"com.test"}""",
                """{"mode":"exclude","packages":[false]}""",
                """{"mode":"allow","packages":["com.test",null]}""",
                """{"mode":"allow","packages":["com.test","com..test"]}""",
                """{"mode":"allow","packages":["com.test","com.bad/test"]}""",
                """{"mode":"allow","packages":[${List(4097) { org.json.JSONObject.quote("com.test") }.joinToString()}]}""",
                "x".repeat(2 * 1024 * 1024 + 1),
            )) {
                file.writeText(invalid)
                assertEquals(PolicyRead.Corrupt, store.read())
                assertThrows(IOException::class.java) { store.load() }
                assertThrows(IOException::class.java) { store.save(PerAppPolicy()) }
                assertTrue(invalid == file.readText())
            }
            store.resetCorruptPolicy()
            assertEquals(PolicyRead.Valid(PerAppPolicy()), store.read())
            assertThrows(IllegalStateException::class.java) { store.resetCorruptPolicy() }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun originalUnversionedFormatReadsWithoutMigration() {
        val dir = Files.createTempDirectory("perapp").toFile()
        try {
            val file = dir.resolve(AtomicPerAppStore.DEFAULT_FILE_NAME)
            val text = """{"mode":"allow","packages":["android","com.test"],"includeRoot":false,"allUsers":true}"""
            file.writeText(text)
            assertEquals(PerAppPolicy(PerAppMode.Allow, setOf("android", "com.test")), AtomicPerAppStore(file).load())
            assertEquals(text, file.readText())
        } finally {
            dir.deleteRecursively()
        }
    }
}
