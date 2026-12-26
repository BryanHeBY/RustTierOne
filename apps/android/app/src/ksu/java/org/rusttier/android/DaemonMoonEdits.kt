package org.rusttier.android

import java.net.SocketTimeoutException
import java.util.concurrent.CancellationException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import org.rusttier.android.ui.MoonEditFailure
import org.rusttier.android.ui.MoonEndpointRow
import org.rusttier.android.ui.MoonEntry
import org.rusttier.android.ui.moonId

internal sealed interface MoonEditReceipt {
    data class Confirmed(val moons: List<MoonEntry>, val choices: Map<String, MoonEndpointRow>) : MoonEditReceipt
    data class Failed(val reason: MoonEditFailure) : MoonEditReceipt
}

/** Submit and retire on main. Only the current edit may use the serial socket worker. */
internal class DaemonMoonEdits(
    private val worker: Executor,
    private val main: Executor,
    private val current: () -> DaemonPolicies.Connection,
    private val nanoTime: () -> Long = System::nanoTime,
    private val request: (DaemonConnectionConfig, String, String, String?) -> DaemonHttpResponse,
) {
    private class Edit(
        val session: DaemonPolicies.Connection,
        val token: String,
        val started: Long,
        val publish: (MoonEditReceipt) -> Unit,
    )

    private val pending = ConcurrentHashMap<String, Edit>()

    fun submit(id: String, token: String, body: String?, publish: (MoonEditReceipt) -> Unit) {
        if (pending[id]?.token == token) return
        val edit = Edit(current(), token, nanoTime(), publish)
        pending[id] = edit
        try {
            worker.execute {
                if (pending[id] !== edit) return@execute
                val receipt = executeEdit(id, edit, body)
                main.execute { finish(id, edit, receipt) }
            }
        } catch (_: RejectedExecutionException) {
            finish(id, edit, MoonEditReceipt.Failed(MoonEditFailure.Busy))
        }
    }

    fun revokeStale() {
        for ((id, edit) in pending) {
            if (current() !== edit.session) finish(id, edit, MoonEditReceipt.Failed(MoonEditFailure.Revoked))
        }
    }

    private fun finish(id: String, edit: Edit, receipt: MoonEditReceipt) {
        if (!pending.remove(id, edit)) return
        edit.publish(if (current() === edit.session) receipt else MoonEditReceipt.Failed(MoonEditFailure.Revoked))
    }

    private fun executeEdit(id: String, edit: Edit, body: String?): MoonEditReceipt {
        if (current() !== edit.session) return MoonEditReceipt.Failed(MoonEditFailure.Revoked)
        // Do not issue a write that waited in the queue past LocalMoonStore's timeout.
        if (nanoTime() - edit.started >= TimeUnit.SECONDS.toNanos(30)) return MoonEditReceipt.Failed(MoonEditFailure.Timeout)
        val config = edit.session.config
        val response = try {
            if (body == null) request(config, "DELETE", "/moon/$id", null)
            else request(config, "POST", "/moon/managed", body)
        } catch (error: Exception) {
            return MoonEditReceipt.Failed(when (error) {
                is SocketTimeoutException, is TimeoutException -> MoonEditFailure.Timeout
                is InterruptedException, is CancellationException -> MoonEditFailure.Cancelled
                is SecurityException -> MoonEditFailure.Rejected
                else -> MoonEditFailure.Unconfirmed
            })
        }
        if (response.statusCode !in 200..299) {
            return MoonEditReceipt.Failed(when (response.statusCode) {
                408, 504 -> MoonEditFailure.Timeout
                429, 503 -> MoonEditFailure.Busy
                499 -> MoonEditFailure.Cancelled
                in 400..499 -> MoonEditFailure.Rejected
                else -> MoonEditFailure.Unconfirmed
            })
        }
        if (current() !== edit.session) return MoonEditReceipt.Failed(MoonEditFailure.Revoked)
        if (pending[id] !== edit) return MoonEditReceipt.Failed(MoonEditFailure.Cancelled)

        // A successful write is not proof of the final state. In particular, the
        // tolerant poll mapper must never silently skip a row to prove absence.
        return try {
            val ack = JSONObject(response.body)
            check(if (body == null) ack.opt("result") == true else ack.opt("id") == id)
            val readback = request(config, "GET", "/moon/managed", null)
            check(readback.statusCode == 200)
            val parser = JSONTokener(readback.body)
            val rows = parser.nextValue() as JSONArray
            check(parser.nextClean() == '\u0000')
            val ids = HashSet<String>()
            for (index in 0 until rows.length()) {
                val world = rows.getJSONObject(index).opt("id") as String
                check(moonId(world) == world && ids.add(world))
            }
            val (moons, choices) = DaemonMappers.mapManagedMoons(rows)
            val target = moons.find { it.id == id }
            if (body == null) {
                check(target == null)
            } else {
                checkNotNull(target)
                val expected = JSONObject(body)
                if (expected.has("seed")) check(target.seed == expected.getString("seed"))
                if (expected.has("name")) check(target.name == expected.getString("name").trim())
                if (expected.has("definition")) check(target.revision != null && !target.waiting)
            }
            MoonEditReceipt.Confirmed(moons, choices)
        } catch (_: Exception) {
            MoonEditReceipt.Failed(MoonEditFailure.Unconfirmed)
        }
    }
}
