package org.rusttier.android

import java.util.concurrent.Executor
import org.json.JSONArray
import org.json.JSONObject
import org.rusttier.android.ui.Profile

/** Keep at most one active poll and the newest requested follow-up. */
internal class CoalescingPoll(private val executor: Executor) {
    private var running = false
    private var next: (() -> Unit)? = null

    fun submit(task: () -> Unit) {
        synchronized(this) {
            if (running) {
                next = task
                return
            }
            running = true
        }
        dispatch(task)
    }

    private fun dispatch(task: () -> Unit) {
        executor.execute {
            try {
                task()
            } finally {
                val followUp = synchronized(this) {
                    val pending = next
                    next = null
                    if (pending == null) running = false
                    pending
                }
                if (followUp != null) dispatch(followUp)
            }
        }
    }
}

/** All reads and writes here run on the same serial action executor. */
internal class NetworkMutations(
    private val request: (String, String, String?) -> DaemonHttpResponse,
) {
    private fun checked(method: String, path: String, body: String? = null): DaemonHttpResponse {
        val response = request(method, path, body)
        check(response.statusCode in 200..299 || method == "DELETE" && response.statusCode == 404) {
            "$method $path returned HTTP ${response.statusCode}"
        }
        return response
    }

    fun remove(id: String, removeLabel: (String) -> Unit) {
        require(Profile.validId(id))
        checked("DELETE", "/network/$id")
        removeLabel(id)
    }

    fun configure(target: Set<String>, isCurrent: () -> Boolean) {
        require(target.all(Profile::validId))
        if (!isCurrent()) return
        val rows = JSONArray(checked("GET", "/network").body)
        val known = LinkedHashMap<String, Boolean>()
        for (index in 0 until rows.length()) {
            val row = rows.getJSONObject(index)
            val id = row.getString("id").lowercase()
            require(Profile.validId(id))
            known[id] = row.getBoolean("enabled")
        }
        for (id in known.keys + target) {
            if (!isCurrent()) return
            val want = id in target
            if (id !in known) {
                checked("POST", "/network/$id", "{}")
            } else if (known[id] != want) {
                checked("PUT", "/network/$id/enabled", JSONObject().put("enabled", want).toString())
            }
        }
    }
}
