package org.rusttier.android

import org.json.JSONObject

/** Stable, safe-to-persist reasons. Never display a native exception or arbitrary JSON as a reason. */
enum class HostedMoonFailure(val code: String) {
    Busy("busy"), Timeout("timeout"), Rejected("rejected"), Cancelled("cancelled"),
    Revoked("revoked"), Unconfirmed("unconfirmed"),
}

sealed interface HostedMoonEditResult {
    /** The edit completed. Read the current Moons before clearing the pending local edit. */
    data object Applied : HostedMoonEditResult
    /** The entries array from the matching read, never an empty substitute for a failed read. */
    class Readback internal constructor(val entriesJson: String) : HostedMoonEditResult
    /** Cancellation and timeout do not prove that a dispatched edit rolled back. */
    data class Failed(val reason: HostedMoonFailure) : HostedMoonEditResult
}

sealed interface HostedMoonAdmission {
    /** No token was issued. There will be no native callback for this submission. */
    data class Refused(val reason: HostedMoonFailure) : HostedMoonAdmission

    class Accepted internal constructor(
        private val scope: HostedManagement.Ready,
        val token: Long,
        private val kind: String,
        private val world: String?,
    ) : HostedMoonAdmission {
        val epoch: Long get() = scope.epoch
        private var completed = false

        /**
         * Feed publishManagement from the original session and scope. Serialize
         * delivery with submission, since a notification may already be queued
         * when submission returns. Unrelated and duplicate replies return null.
         */
        @Synchronized
        fun terminal(origin: HostedManagement.Ready, encoded: String): HostedMoonEditResult? {
            if (completed || origin.owner !== scope.owner || origin.epoch != epoch) return null
            val reply = runCatching { JSONObject(encoded) }.getOrNull() ?: return null
            if (reply.opt("epoch") != epoch.toString() || reply.opt("token") != token.toString()) return null
            val state = reply.opt("state")
            // Epoch retirement carries only epoch, token and state. Timeout
            // and cancellation carry kind but need not echo the world.
            if (!(state == "retired" && !reply.has("kind")) && reply.opt("kind") != kind) return null
            if (reply.has("world") && reply.opt("world") != world) return null
            completed = true
            if (state == "applied" && world != null && reply.has("world") && reply.isNull("error")) {
                return HostedMoonEditResult.Applied
            }
            if (state == "moons" && kind == "moons" && reply.isNull("error")) {
                val entries = reply.optJSONArray("entries")
                val seen = mutableSetOf<String>()
                if (entries != null && (0 until entries.length()).all { index ->
                    val id = entries.optJSONObject(index)?.opt("id") as? String
                    id != null && id.length == 16 && id.all { it in '0'..'9' || it in 'a'..'f' } &&
                        id.any { it != '0' } && seen.add(id)
                }) return HostedMoonEditResult.Readback(entries.toString())
            }
            val reason = when (state) {
                "retired" -> HostedMoonFailure.Revoked
                "unsupported" -> HostedMoonFailure.Rejected
                else -> {
                    val code = if (state == "error") reply.opt("error") else state
                    HostedMoonFailure.entries.firstOrNull { it.code == code } ?: HostedMoonFailure.Unconfirmed
                }
            }
            return HostedMoonEditResult.Failed(reason)
        }
    }
}

/** Private JNI management ABI. Older libraries use zero for every refusal. */
internal const val MANAGEMENT_REVOKED = -2L

internal fun moonAdmission(scope: HostedManagement.Ready, request: JSONObject, code: Long): HostedMoonAdmission {
    if (code > 0) {
        return HostedMoonAdmission.Accepted(scope, code, request.getString("kind"), request.opt("world") as? String)
    }
    return HostedMoonAdmission.Refused(when (code) {
        -1L -> HostedMoonFailure.Busy
        MANAGEMENT_REVOKED -> HostedMoonFailure.Revoked
        -3L -> HostedMoonFailure.Rejected
        else -> HostedMoonFailure.Unconfirmed
    })
}
