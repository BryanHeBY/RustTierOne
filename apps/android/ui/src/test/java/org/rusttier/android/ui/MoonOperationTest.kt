package org.rusttier.android.ui

import android.content.SharedPreferences
import java.lang.reflect.Proxy
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MoonOperationTest {
    private val world = "0000001234567890"
    private val root = "1234567890"
    private val endpoint = MoonEndpointRow(root, "udp://192.0.2.1:9993")
    private val moon = MoonEntry(
        world, waiting = false, revision = 10, roots = listOf(MoonRoot(root, listOf(endpoint.url))),
    )
    private val data = mutableMapOf<String, String>()
    private val sent = mutableListOf<JSONObject>()
    private var timer: Runnable? = null
    private var accepted = true

    private inline fun <reified T> stub(crossinline call: (Any, String, Array<out Any?>?) -> Any?): T =
        Proxy.newProxyInstance(javaClass.classLoader, arrayOf(T::class.java)) { proxy, method, args ->
            call(proxy, method.name, args)
        } as T

    private fun store(): LocalMoonStore {
        val editor = stub<SharedPreferences.Editor> { proxy, name, args ->
            when (name) {
                "putString" -> proxy.also { data[args!![0] as String] = args[1] as String }
                "apply" -> null
                else -> error(name)
            }
        }
        val preferences = stub<SharedPreferences> { _, name, args ->
            when (name) {
                "getString" -> data[args!![0]] ?: args[1]
                "edit" -> editor
                else -> error(name)
            }
        }
        return LocalMoonStore(
            preferences, { true }, { _, _, _, _, _ -> }, { _, _ -> }, { _, _, _ -> },
            { _, _, json -> sent += JSONObject(json); accepted }, { 500L },
            scheduleTimeout = { task -> timer = task; { timer = null } },
        )
    }

    private fun snapshot(entries: List<MoonEntry>, results: JSONObject = JSONObject()) =
        JSONObject().put("entries", JSONArray(entries.map(MoonEntry::json))).put("results", results).toString()

    @Test
    fun removalNeedsBothItsOwnReceiptAndAbsenceAndCanResumeAfterRestart() {
        val original = store()
        original.receive(snapshot(listOf(moon)))
        original.prefer(world, endpoint)
        original.remove(world)
        val first = requireNotNull(original.operationId(world))
        val resumed = store()
        assertTrue(resumed.view.value.single().removing)
        assertEquals(endpoint, resumed.view.value.single().preferred)
        assertFalse(resumed.receive(snapshot(listOf(moon), JSONObject().put(first, JSONObject.NULL))))
        assertNotNull(resumed.view.value.single().error)
        resumed.receive(snapshot(emptyList()))
        val retried = store()
        assertNotNull(retried.view.value.single().error)
        retried.retry(world)
        val second = requireNotNull(retried.operationId(world))
        assertFalse(retried.receive(snapshot(emptyList(), JSONObject().put(first, JSONObject.NULL))))
        assertTrue(retried.view.value.single().removing)
        assertTrue(retried.receive(snapshot(emptyList(), JSONObject().put(second, JSONObject.NULL))))
        assertTrue(store().view.value.isEmpty())
        assertEquals("[]", store().preferencesJson())
    }

    @Test
    fun daemonPollCannotAcknowledgeAnEditOrEraseFailure() {
        val store = store()
        store.applyDaemonSnapshot(listOf(moon), emptyMap())
        store.remove(world)
        val failed = requireNotNull(store.operationId(world))
        store.rejectEdit(failed)
        store.applyDaemonSnapshot(emptyList(), emptyMap())
        assertNotNull(store.view.value.single().error)
        store.retry(world)
        store.applyDaemonSnapshot(emptyList(), emptyMap(), failed)
        assertTrue(store.view.value.single().removing)
        store.applyDaemonSnapshot(emptyList(), emptyMap(), store.operationId(world))
        assertTrue(store.view.value.isEmpty())
    }

    @Test
    fun refreshOfUnchangedSnapshotTimesOutAndLateReceiptCannotFinishRetry() {
        val store = store()
        store.receive(snapshot(listOf(moon)))
        assertTrue(store.refresh())
        val first = sent.single().getString("requestId")
        store.receive(snapshot(listOf(moon)))
        assertTrue(store.refreshing.value)
        requireNotNull(timer).run()
        assertFalse(store.refreshing.value)
        assertEquals("timeout", store.probes.value.getValue(world).errorStage)
        assertTrue(store.probe(world, endpoint))
        val row = JSONObject().put("root", root).put("endpoint", endpoint.url)
            .put("outcome", "verified").put("elapsedMs", 4)
        val receipt = JSONObject().put("id", world).put("revision", 10)
            .put("results", JSONArray().put(row)).put("requestId", first)
        store.receiveProbe(receipt.toString())
        assertTrue(store.probes.value.getValue(world).running)
        store.receiveProbe(receipt.put("requestId", sent.last().getString("requestId")).toString())
        assertEquals(4L, store.probes.value.getValue(world).rows.single().elapsedMs)
        assertNull(timer)
        store.receive(snapshot(listOf(moon.copy(revision = 11))))
        assertTrue(store.probes.value.isEmpty())
        accepted = false
        assertFalse(store.probe(world, endpoint))
        assertEquals("submission", store.probes.value.getValue(world).errorStage)
        assertNull(timer)
    }

    @Test
    fun invalidatedTargetOrRemovedWorldCannotReceiveLateMeasurements() {
        val store = store()
        store.receive(snapshot(listOf(moon)))
        assertFalse(store.probe(world, endpoint.copy(root = "aaaaaaaaaa")))
        assertTrue(store.probe(world))
        store.remove(world)
        assertNull(timer)
        assertTrue(store.probes.value.isEmpty())
        assertFalse(store.probe(world))
    }
}
