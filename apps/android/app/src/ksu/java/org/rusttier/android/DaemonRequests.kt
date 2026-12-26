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

private val profileRevisionPattern = Regex("[0-9a-f]{32}")

internal fun daemonProfileRevision(value: Any?): String? =
    (value as? String)?.takeIf(profileRevisionPattern::matches)

/** All reads and writes here run on the same serial action executor. */
internal class NetworkMutations(
    private val request: (String, String, String?, Map<String, String>) -> DaemonHttpResponse,
) {
    private fun checked(
        method: String,
        path: String,
        body: String? = null,
        headers: Map<String, String> = emptyMap(),
    ): DaemonHttpResponse {
        val response = request(method, path, body, headers)
        check(response.statusCode in 200..299) {
            "$method $path returned HTTP ${response.statusCode}"
        }
        return response
    }

    fun remove(profile: Profile, isCurrent: () -> Boolean, removeLabel: (String) -> Unit) {
        require(Profile.validId(profile.id))
        val revision = requireNotNull(daemonProfileRevision(profile.revision))
        check(isCurrent())
        // Old daemons may ignore If-Match on the legacy unconditional DELETE path.
        checked("DELETE", "/network/${profile.id}/profile", headers = mapOf("If-Match" to "\"$revision\""))
        check(isCurrent())
        removeLabel(profile.id)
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
