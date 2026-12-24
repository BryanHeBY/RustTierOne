// A bounded, local record of Android speed-test callbacks. Never export request JSON.
package org.rusttier.android

import org.json.JSONArray
import org.json.JSONObject

internal const val MAX_SPEED_DIAGNOSTIC_EVENTS = 192

internal data class HostedMoonSpeedDiagnostics(
    private val transport: String,
    private val directionDurationMs: Int,
    private val startedMs: Long,
    private val events: List<JSONObject> = emptyList(),
    private val droppedEvents: Int = 0,
    private val terminal: JSONObject? = null,
) {
    fun observe(value: JSONObject, now: Long): HostedMoonSpeedDiagnostics {
        if (terminal != null) return this
        val kind = value.optString("kind")
        val event = JSONObject().put("kind", kind).put("atMs", elapsed(now))
        when (kind) {
            "diagnostic" -> {
                val stage = value.optString("stage")
                if (stage !in routeStages) return this
                event.put("stage", stage)
            }
            "progress" -> {
                val phase = value.optString("phase")
                if (phase !in phases) return this
                event.put("phase", phase)
                copyNumbers(value, event, sampleFields)
                val source = value.optString("sampleSource")
                if (source == "local-unique-received" || source == "local-submitted") {
                    event.put("sampleSource", source)
                }
            }
            else -> return this
        }
        return copy(
            events = (events + event).takeLast(MAX_SPEED_DIAGNOSTIC_EVENTS),
            droppedEvents = droppedEvents + if (events.size == MAX_SPEED_DIAGNOSTIC_EVENTS) 1 else 0,
        )
    }

    fun finish(value: JSONObject, now: Long): HostedMoonSpeedDiagnostics {
        if (terminal != null) return this
        val error = value.optString("error")
        val outcome = when {
            error.isEmpty() -> "complete"
            error in knownErrors -> error
            else -> "failed"
        }
        val report = JSONObject().put("outcome", outcome).put("atMs", elapsed(now))
        copyNumbers(value, report, resultFields)
        return copy(terminal = report)
    }

    fun finishHosted(value: HostedMoonTerminals.Terminal, now: Long): HostedMoonSpeedDiagnostics {
        if (terminal != null) return this
        val report = JSONObject()
            .put("outcome", value.outcome.name)
            .put("atMs", elapsed(now))
            .put("requestId", value.requestId)
            .put("action", value.action.name)
            .put("phase", value.phase)
        value.cancellation?.let { report.put("cancellation", it.name) }
        value.connectError?.let { error ->
            report.put("connectError", JSONObject().put("kind", error.kind)
                .put("rawOsError", error.rawOsError ?: JSONObject.NULL))
        }
        value.probeElapsedMs?.let { report.put("elapsedMs", it) }
        value.upload?.let {
            report.put("uploadBytesReceived", it.receivedBytes).put("uploadDurationMs", it.durationMs)
            it.submittedBytes?.let { count -> report.put("uploadBytesSent", count) }
        }
        value.download?.let {
            report.put("downloadBytesReceived", it.receivedBytes).put("downloadDurationMs", it.durationMs)
            it.submittedBytes?.let { count -> report.put("downloadBytesSent", count) }
        }
        value.roundTripMs?.let { report.put("latencyMs", it) }
        value.jitterMs?.let { report.put("jitterMs", it) }
        return copy(terminal = report)
    }

    fun toJson(): String = json().toString(2)

    fun toHostedJson(requestId: String, action: HostedMoonTerminals.Action): String =
        json().put("requestId", requestId).put("action", action.name).toString(2)

    private fun json(): JSONObject = JSONObject()
        .put("schemaVersion", 1)
        .put("platform", "android")
        .put("transport", transport)
        .put("directionDurationMs", directionDurationMs)
        .put("events", JSONArray(events))
        .put("droppedEvents", droppedEvents)
        .put("terminal", terminal ?: JSONObject.NULL)

    private fun elapsed(now: Long): Long = (now - startedMs).coerceAtLeast(0)

    private companion object {
        val phases = setOf("latency", "download", "upload")
        val routeStages = setOf("validate", "verify-config", "resolve", "verify-endpoint", "tcp-connect", "measure")
        val knownErrors = setOf("invalid", "unauthorized", "busy", "unavailable", "measurement-unconfirmed",
            "timeout", "cancelled", "service", "network-changed")
        val sampleFields = listOf("elapsedMs", "mbps", "latencyMs", "jitterMs", "loadedLatencyMs")
        val resultFields = listOf("uploadMbps", "downloadMbps", "uploadDurationMs", "downloadDurationMs",
            "latencyMs", "jitterMs", "uploadBytesSent", "uploadBytesReceived", "downloadBytesSent",
            "downloadBytesReceived", "confirmedDownloadMbps", "confirmedUploadMbps", "confirmedJitterMs")

        fun copyNumbers(from: JSONObject, to: JSONObject, keys: List<String>) {
            for (key in keys) {
                val value = from.opt(key) as? Number ?: continue
                val number = value.toDouble()
                if (number.isFinite() && number >= 0) to.put(key, value)
            }
        }
    }
}
