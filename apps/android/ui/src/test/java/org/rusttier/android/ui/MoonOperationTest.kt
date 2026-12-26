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
    private val batches = mutableListOf<String>()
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
            preferences, { true }, { json, _, _, _, _ -> batches += json }, { json, _ -> batches += json }, { _, _, _ -> },
            { _, _, json -> sent += JSONObject(json); accepted }, { 500L },
            scheduleTimeout = { task -> timer = task; { timer = null } },
        )
    }

    private fun snapshot(entries: List<MoonEntry>, results: JSONObject = JSONObject()) =
        JSONObject().put("entries", JSONArray(entries.map(MoonEntry::json))).put("results", results).toString()

    @Test
    fun retryReplacesOnlyTheSelectedFailureAndNeverReplaysAnotherWorld() {
        val other = "000000aabbccddee"
        val original = store()
        original.add(world, root, "Test", null)
        original.remove(other)
        val old = requireNotNull(original.operationId(world))
        val removal = requireNotNull(original.operationId(other))
        val results = JSONObject().put(old, "busy").put(removal, "rejected")
        original.receive(snapshot(emptyList(), results))
        assertEquals("[]", original.pendingJson())
        val resumed = store()
        resumed.markInterruptedEdits()
        assertEquals(MoonEditFailure.Busy, resumed.view.value.single { it.id == world }.editFailure)
        assertFalse(resumed.retry(world, removal))
        assertTrue(resumed.retry(world, old))
        val fresh = requireNotNull(resumed.operationId(world))
        assertFalse(resumed.retry(world, old))
        val batch = JSONArray(batches.last())
        assertEquals(1, batch.length())
        assertEquals(fresh, batch.getJSONObject(0).getString("token"))
        assertEquals(root, batch.getJSONObject(0).getString("seed"))
        resumed.rejectEdit(old, MoonEditFailure.Cancelled)
        assertTrue(resumed.isPending(fresh))
        val updated = moon.copy(seed = root, name = "Test")
        assertTrue(resumed.receive(snapshot(listOf(updated), JSONObject().put(fresh, JSONObject.NULL))))
        assertFalse(resumed.receive(snapshot(emptyList(), JSONObject().put(old, JSONObject.NULL))))
        assertEquals(updated, resumed.view.value.single { it.id == world })
        val pending = store().view.value.single { it.id == other }
        assertTrue(pending.removing)
        assertEquals(removal, pending.editToken)
        assertEquals(MoonEditFailure.Rejected, pending.editFailure)
    }

    @Test
    fun hostedReadbackMustConfirmTheRequestedEditAndCannotCompleteAnotherAttempt() {
        val live = store()
        live.add(world, root, "New", null)
        val initial = requireNotNull(live.operationId(world))
        assertFalse(live.confirmEdit(initial, JSONArray().put(moon.json()).toString()))
        assertEquals(MoonEditFailure.Unconfirmed, live.view.value.single().editFailure)
        assertTrue(live.retry(world))
        val updated = JSONArray().put(moon.copy(seed = root, name = "New").json()).toString()
        assertFalse(live.confirmEdit(initial, updated))
        assertTrue(live.confirmEdit(requireNotNull(live.operationId(world)), updated))
        assertNull(live.operationId(world))
        live.remove(world)
        assertFalse(live.confirmEdit(requireNotNull(live.operationId(world)), "[null]"))
        assertTrue(live.view.value.single().removing)
        assertTrue(live.retry(world))
        assertTrue(live.confirmEdit(requireNotNull(live.operationId(world)), "[]"))
        assertTrue(live.view.value.isEmpty())
    }

    @Test
    fun submittedEditsHaveOneDeadlineAndOfflineEditsSurviveRestart() {
        val original = store()
        original.add(world, root, "offline", null)
        val token = requireNotNull(original.operationId(world))
        assertNull(timer)
        val live = store()
        assertTrue(live.isPending(token))
        val batch = live.pendingJson()
        val updates = mutableListOf<String>()
        assertEquals(batch, live.markBatchSubmitted(batch) { updates += live.pendingJson() })
        val timeout = requireNotNull(timer)
        assertTrue(live.markSubmitted(token))
        assertTrue(timer === timeout)
        assertEquals(MoonEditFailure.Unconfirmed, store().view.value.single().editFailure)
        timeout.run()
        assertNull(timer)
        assertFalse(live.markSubmitted(token))
        assertEquals("[]", live.markBatchSubmitted(batch))
        live.rejectEdit(token, MoonEditFailure.Busy)
        live.receive(snapshot(listOf(moon), JSONObject().put(token, JSONObject.NULL)))
        assertEquals(MoonEditFailure.Timeout, store().view.value.single().editFailure)
        assertTrue(live.retry(world))
        timeout.run()
        assertNull(live.view.value.single().editFailure)
        assertEquals(listOf("[]"), updates)
    }

    @Test
    fun eachFailureIsDurableAndOnlyAnExplicitRetryCanReplaceIt() {
        val live = store()
        live.receive(snapshot(listOf(moon)))
        live.remove(world)
        for (reason in MoonEditFailure.entries) {
            val token = requireNotNull(live.operationId(world))
            assertTrue(live.markSubmitted(token))
            live.rejectEdit(token, reason)
            live.markInterruptedEdits(MoonEditFailure.Revoked)
            live.applyDaemonSnapshot(emptyList(), emptyMap(), token)
            val row = store().view.value.single()
            assertTrue(row.removing)
            assertEquals(moon.revision, row.revision)
            assertEquals(reason, row.editFailure)
            assertEquals(reason.code, row.error)
            assertTrue(live.retry(world, token))
        }
    }

    @Test
    fun failedReadbackDoesNotInventRemovalOrExposeNativeDetails() {
        val live = store()
        live.receive(snapshot(listOf(moon)))
        live.remove(world)
        val failed = requireNotNull(live.operationId(world))
        val failure = JSONObject().put("results", JSONObject().put(failed, "revoked"))
        assertFalse(live.receive(failure.toString()))
        assertEquals(MoonEditFailure.Revoked, live.view.value.single().editFailure)
        assertTrue(live.retry(world))
        val second = requireNotNull(live.operationId(world))
        live.receive(snapshot(listOf(moon), JSONObject().put(second, "raw error: sensitive")))
        assertFalse(data.values.any { "sensitive" in it })
        assertEquals(MoonEditFailure.Unconfirmed, store().view.value.single().editFailure)
        assertTrue(live.retry(world))
        val last = requireNotNull(live.operationId(world))
        val partial = JSONObject().put("results", JSONObject().put(last, JSONObject.NULL))
            .put("entries", JSONArray().put(JSONObject()))
        assertFalse(live.receive(partial.toString()))
        assertEquals(moon.revision, live.view.value.single().revision)
        assertEquals(MoonEditFailure.Unconfirmed, live.view.value.single().editFailure)
        data["failures"] = JSONArray().put(JSONObject().put("token", last)).toString()
        assertEquals(MoonEditFailure.Unconfirmed, store().view.value.single().editFailure)
    }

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
