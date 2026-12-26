package org.rusttier.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HostedMoonAdmissionTest {
    private val scope = HostedManagement.Ready(3L, Any())
    private val world = "1122334455667788"

    private fun command(kind: String) = JSONObject().put("kind", kind).apply {
        if (kind != "moons") put("world", world)
    }

    private fun accepted(kind: String = "apply") =
        moonAdmission(scope, command(kind), 7L) as HostedMoonAdmission.Accepted

    private fun reply(kind: String, state: String) =
        command(kind).put("epoch", "3").put("token", "7").put("state", state)

    @Test
    fun onlyPositiveTokensAreAcceptedAndLegacyZeroRemainsUnconfirmed() {
        for ((code, reason) in listOf(
            -1L to HostedMoonFailure.Busy,
            -2L to HostedMoonFailure.Revoked,
            -3L to HostedMoonFailure.Rejected,
            0L to HostedMoonFailure.Unconfirmed,
            -99L to HostedMoonFailure.Unconfirmed,
        )) {
            assertEquals(HostedMoonAdmission.Refused(reason), moonAdmission(scope, command("apply"), code))
        }
        assertEquals(7L, accepted().token)
        assertEquals(3L, accepted().epoch)
    }

    @Test
    fun onlyTheOriginalSessionAndMatchingEditCanConsumeATerminalOnce() {
        val request = accepted("deorbit")
        val ok = reply("deorbit", "applied").put("error", JSONObject.NULL).toString()
        assertNull(request.terminal(HostedManagement.Ready(3L, Any()), ok))
        assertNull(request.terminal(HostedManagement.Ready(4L, scope.owner), ok))
        assertNull(request.terminal(scope, "{"))
        for ((field, wrong) in listOf(
            "epoch" to "2", "token" to "6", "kind" to "apply", "world" to "1111111111111111",
        )) {
            assertNull(request.terminal(scope, JSONObject(ok).put(field, wrong).toString()))
        }
        assertEquals(HostedMoonEditResult.Applied, request.terminal(scope, ok))
        assertNull(request.terminal(scope, ok))
        assertNull(request.terminal(scope, reply("deorbit", "cancelled").toString()))
    }

    @Test
    fun fallbackReceiptsDoNotNeedWorldAndRetirementDoesNotNeedKind() {
        for ((state, reason) in listOf(
            "cancelled" to HostedMoonFailure.Cancelled,
            "timeout" to HostedMoonFailure.Timeout,
            "retired" to HostedMoonFailure.Revoked,
            "unsupported" to HostedMoonFailure.Rejected,
            "unavailable" to HostedMoonFailure.Unconfirmed,
            "unknown" to HostedMoonFailure.Unconfirmed,
            "applied" to HostedMoonFailure.Unconfirmed,
        )) {
            val raw = reply("apply", state).apply {
                remove("world")
                if (state == "retired") remove("kind")
            }
            assertEquals(HostedMoonEditResult.Failed(reason), accepted().terminal(scope, raw.toString()))
        }
    }

    @Test
    fun rawFailureTextCannotEscapeTheReasonWhitelist() {
        for (reason in HostedMoonFailure.entries) {
            val raw = reply("apply", "error").put("error", reason.code)
            assertEquals(HostedMoonEditResult.Failed(reason), accepted().terminal(scope, raw.toString()))
        }
        for (state in listOf("applied", "error")) {
            val raw = reply("apply", state).put("error", "private detail from earlier runtimes")
            assertEquals(HostedMoonEditResult.Failed(HostedMoonFailure.Unconfirmed), accepted().terminal(scope, raw.toString()))
        }
    }

    @Test
    fun malformedReadbackCannotConfirmRemoval() {
        fun read(entries: JSONArray?): HostedMoonEditResult? {
            val raw = reply("moons", "moons").put("entries", entries)
            return accepted("moons").terminal(scope, raw.toString())
        }
        val row = JSONObject().put("id", world).put("name", "lab")
        for (bad in listOf(null, JSONArray().put(1), JSONArray().put(JSONObject()), JSONArray().put(row).put(row))) {
            assertEquals(HostedMoonEditResult.Failed(HostedMoonFailure.Unconfirmed), read(bad))
        }
        for (valid in listOf(JSONArray(), JSONArray().put(row))) {
            val result = read(valid) as HostedMoonEditResult.Readback
            assertEquals(valid.toString(), result.entriesJson)
        }
    }
}
