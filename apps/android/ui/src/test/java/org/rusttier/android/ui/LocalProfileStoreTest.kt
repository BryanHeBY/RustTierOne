package org.rusttier.android.ui

import android.content.SharedPreferences
import java.lang.reflect.Proxy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalProfileStoreTest {
    private val profile = Profile("aabbccddeeff0001", "Home")
    private val other = Profile("aabbccddeeff0002", "Office")
    private var encoded = "[]"

    // Separate store instances share only the persisted bytes, never their StateFlows.
    private inline fun <reified T> stub(crossinline call: (Any, String, Array<out Any?>?) -> Any?): T =
        Proxy.newProxyInstance(javaClass.classLoader, arrayOf(T::class.java)) { proxy, method, args ->
            call(proxy, method.name, args)
        } as T

    private fun store(): LocalProfileStore {
        var pending: String? = null
        val editor = stub<SharedPreferences.Editor> { proxy, method, args ->
            when (method) {
                "putString" -> proxy.also {
                    assertEquals("profiles", args!![0])
                    pending = args[1] as String
                }
                "apply" -> null.also { encoded = checkNotNull(pending) }
                else -> error(method)
            }
        }
        return LocalProfileStore(stub<SharedPreferences> { _, method, args ->
            when (method) {
                "getString" -> encoded.also { assertEquals("profiles", args!![0]) }
                "edit" -> editor
                else -> error(method)
            }
        })
    }

    @Test
    fun staleRemovalCannotDisconnectOrDeleteAnIdenticalReaddedProfile() {
        val ui = store()
        ui.save(profile)
        val confirmed = ui.entries.value.single()
        val host = store()
        assertTrue(host.remove(confirmed))
        host.save(confirmed)
        val replacement = host.entries.value.single()
        assertEquals(confirmed.copy(revision = null), replacement.copy(revision = null))
        assertNotEquals(confirmed.revision, replacement.revision)
        assertFalse(ui.remove(confirmed) { error("must not disconnect the replacement") })
        assertEquals(replacement, ui.find(profile.id))
        assertEquals(replacement, store().find(profile.id))
    }

    @Test
    fun wrongOrMissingRevisionAndFailedDispatchLeaveTheLatestEntryIntact() {
        val ui = store()
        ui.save(profile)
        val original = ui.entries.value.single()
        val host = store()
        host.save(original.copy(dns = true))
        val current = host.entries.value.single()
        assertFalse(ui.remove(original))
        assertFalse(ui.remove(current.copy(revision = null)))
        assertFalse(ui.remove(current.copy(title = "stale")))
        assertFalse(ui.remove(current) { false })
        assertEquals(current, store().entries.value.single())
        assertTrue(ui.remove(current))
        assertFalse(host.remove(current))
    }

    @Test
    fun reentrantReplacementDuringDispatchCannotBeRemoved() {
        val ui = store()
        ui.save(profile)
        val original = ui.entries.value.single()
        assertFalse(ui.remove(original) {
            store().save(original.copy(title = "Replacement"))
            true
        })
        assertEquals("Replacement", store().find(profile.id)?.title)
    }

    @Test
    fun immediateCollectorCannotReaddBetweenFinalCheckAndCommit() = runBlocking {
        val ui = store()
        ui.save(profile)
        val confirmed = ui.entries.value.single()
        val observer = launch(Dispatchers.Unconfined) {
            ui.entries.first { entries -> entries.any { it.id == other.id } }
            ui.save(confirmed)
        }
        assertTrue(ui.remove(confirmed) {
            store().save(other)
            true
        })
        assertTrue(observer.isCompleted)
        val persisted = store()
        assertNotNull(persisted.find(other.id))
        val replacement = checkNotNull(persisted.find(profile.id))
        assertNotEquals(confirmed.revision, replacement.revision)
        assertEquals(replacement, ui.find(profile.id))
    }

    @Test
    fun vetoPublishesTheCurrentEntryAfterReentrantReplacement() {
        val ui = store()
        ui.save(profile)
        val confirmed = ui.entries.value.single()
        assertFalse(ui.remove(confirmed) {
            store().save(confirmed)
            false
        })
        assertNotEquals(confirmed, ui.find(profile.id))
        assertEquals(store().find(profile.id), ui.find(profile.id))
    }

    @Test
    fun legacyEntrySurvivesUnrelatedEditsAndRevisionStaysLocal() {
        encoded = JSONArray().put(profile.json()).toString()
        val ui = store()
        val confirmed = ui.entries.value.single()
        assertNotNull(confirmed.revision)
        assertFalse(confirmed.json().has("revision"))
        val host = store()
        host.save(other)
        assertEquals(confirmed, host.find(profile.id))
        assertTrue(ui.remove(confirmed))
        assertEquals(other.id, store().entries.value.single().id)
        host.save(profile)
        assertFalse(ui.remove(confirmed))
        assertEquals(setOf(other.id, profile.id), store().entries.value.map(Profile::id).toSet())
    }
}
