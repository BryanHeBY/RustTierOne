// Instantiable controller managing authenticated speed-test support probes and active measurements.
package org.rusttier.android.ui

import android.os.SystemClock
import java.io.File
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONObject

class PeerSpeedSessionController(
    private val onCheckSupport: (requestJson: String) -> Boolean,
    private val onCancelSupport: () -> Unit,
    private val onStartTest: (requestJson: String) -> Boolean,
    private val onCancelTest: () -> Unit,
    private val captureSequence: Boolean = false,
    private val cacheDirProvider: () -> File? = { null },
    private val elapsedRealtimeMs: () -> Long = SystemClock::elapsedRealtime,
    private val wallClockMs: () -> Long = System::currentTimeMillis,
) {
    private data class SupportProbe(val target: SpeedSupportTarget, val token: String)

    private val supportState = MutableStateFlow<Map<SpeedSupportTarget, SpeedSupport>>(emptyMap())
    val support: StateFlow<Map<SpeedSupportTarget, SpeedSupport>> = supportState.asStateFlow()

    private val testState = MutableStateFlow<PeerSpeedState?>(null)
    val state: StateFlow<PeerSpeedState?> = testState.asStateFlow()

    private var pendingSupport: SupportProbe? = null

    fun supports(target: SpeedSupportTarget, moon: Boolean): Boolean =
        supportState.value[target]?.supports(moon) == true

    fun canAttempt(target: SpeedSupportTarget, moon: Boolean): Boolean =
        supportState.value[target]?.canAttempt(moon) == true

    fun checkSupport(target: SpeedSupportTarget, repeat: Boolean = false) {
        if (pendingSupport?.target == target || (!repeat && supports(target, moon = false))) return
        pendingSupport?.let { supportState.value = supportState.value - it.target }
        val probe = SupportProbe(target, UUID.randomUUID().toString())
        pendingSupport = probe
        supportState.value = supportState.value + (target to SpeedSupport.Checking)
        val request = JSONObject()
            .put("peer", target.peer)
            .put("network", target.network)
            .put("token", probe.token)
        if (!onCheckSupport(request.toString())) {
            completeSupport(probe, SpeedSupport.Unconfirmed)
        }
    }

    fun cancelSupport(target: SpeedSupportTarget) {
        if (pendingSupport?.target != target) return
        pendingSupport = null
        supportState.value = supportState.value - target
        onCancelSupport()
    }

    fun startTest(target: String, peer: String, network: String, seconds: Int, moon: MoonSpeedPath?) {
        if (testState.value?.running == true) return
        if (!canAttempt(SpeedSupportTarget(peer, network), moon != null)) return
        val transport = when {
            moon == null -> "peer"
            moon.endpoint.url.startsWith("tcp://", ignoreCase = true) -> "moon-tcp"
            else -> "moon-udp"
        }
        val next = PeerSpeedState(
            target = target,
            token = UUID.randomUUID().toString(),
            diagnostics = SpeedDiagnostics(transport, seconds * 1000, elapsedRealtimeMs()),
        )
        testState.value = next
        val request = JSONObject()
            .put("peer", peer)
            .put("network", network)
            .put("token", next.token)
            .put("seconds", seconds)
        moon?.let {
            request.put(
                "moon",
                JSONObject()
                    .put("world", it.world)
                    .put("root", it.endpoint.root)
                    .put("endpoint", it.endpoint.url)
                    .put("observedAddress", it.observedAddress),
            )
        }
        if (captureSequence && moon != null) {
            val cacheDir = cacheDirProvider()
            if (cacheDir != null) {
                val directory = File(cacheDir, SEQUENCE_DIR)
                if (directory.isDirectory || directory.mkdirs()) {
                    // Keep only the most recent completed traces, never one currently being written.
                    directory.listFiles()
                        ?.filter { it.isFile && it.name.matches(SEQUENCE_NAME) }
                        ?.sortedByDescending { it.lastModified() }
                        ?.drop(2)
                        ?.forEach { it.delete() }
                    request.put("sequence_path", File(directory, "${next.token}.tsv").absolutePath)
                }
            }
        }
        if (!onStartTest(request.toString())) {
            testState.update { current ->
                if (current?.token == next.token && current.running) {
                    current.finish(JSONObject().put("error", "service"), wallClockMs(), elapsedRealtimeMs())
                } else current
            }
        }
    }

    fun cancelTest(target: String) {
        val current = testState.value?.takeIf { it.target == target && it.running } ?: return
        // Freeze the cancelled session before native callbacks can arrive.
        val cancelled = current.finish(JSONObject().put("error", "cancelled"), wallClockMs(), elapsedRealtimeMs())
        if (testState.compareAndSet(current, cancelled)) onCancelTest()
    }

    fun clearTest(target: String? = null) {
        val current = testState.value ?: return
        if (target != null && current.target != target) return
        testState.value = null
        if (current.running) onCancelTest()
    }

    fun sequenceFile(token: String): File? {
        val cacheDir = cacheDirProvider() ?: return null
        return File(cacheDir, "$SEQUENCE_DIR/$token.tsv")
    }

    fun receive(encoded: String) {
        val value = runCatching { JSONObject(encoded) }.getOrNull() ?: return
        if (value.optString("kind") == "support") {
            receiveSupport(value)
            return
        }
        val token = value.optString("token")
        val kind = value.optString("kind")
        val observedAt = elapsedRealtimeMs()
        testState.update { observed ->
            val current = observed?.takeIf { it.running && it.token == token } ?: return@update observed
            when (kind) {
                "progress", "diagnostic" -> current.copy(
                    live = if (kind == "progress") current.live.update(value) else current.live,
                    diagnostics = current.diagnostics?.observe(value, observedAt),
                )
                else -> current.finish(value, wallClockMs(), observedAt)
            }
        }
    }

    fun receiveSupport(value: JSONObject) {
        val probe = pendingSupport?.takeIf { it.token == value.optString("token") } ?: return
        val result = when {
            value.optString("error") == "unauthorized" -> SpeedSupport.Unauthorized
            !value.optBoolean("supported") -> SpeedSupport.Unconfirmed
            value.optBoolean("moonEndpoint") -> SpeedSupport.Moon
            else -> SpeedSupport.Peer
        }
        completeSupport(probe, result)
    }

    fun resetSupport() {
        pendingSupport = null
        supportState.value = emptyMap()
    }

    fun reset() {
        clearTest()
        resetSupport()
    }

    private fun completeSupport(probe: SupportProbe, support: SpeedSupport) {
        pendingSupport = null
        supportState.value = supportState.value + (probe.target to support)
    }

    private companion object {
        const val SEQUENCE_DIR = "speed-sequence"
        val SEQUENCE_NAME = Regex("[a-f0-9-]{36}\\.tsv")
    }
}
