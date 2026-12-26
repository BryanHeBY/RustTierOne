package org.rusttier.android

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONObject
import org.rusttier.android.ui.moonId

/** Only the connected daemon can inspect the complete definition in a JNI-free KSU APK. */
internal class DaemonMoonInspector(
    private val current: () -> DaemonPolicies.Connection,
    private val request: (DaemonConnectionConfig, String, String, String) -> DaemonHttpResponse,
) {
    private var advertised by mutableStateOf<DaemonPolicies.Connection?>(null)

    val available: Boolean get() = advertised === current()

    fun update(session: DaemonPolicies.Connection, capabilities: JSONObject) {
        if (session === current()) {
            advertised = session.takeIf { capabilities.opt("moonFileInspection") == true }
        }
    }

    fun clear() {
        advertised = null
    }

    fun inspect(bytes: ByteArray): String? {
        val session = advertised ?: return null
        if (session !== current() || bytes.size !in 1..16_384) return null
        val body = JSONObject().put("definition", bytes.toHexString()).toString()
        return try {
            val response = request(session.config, "POST", "/moon/inspect", body)
            if (response.statusCode != 200 || session !== current() || advertised !== session) return null
            val id = JSONObject(response.body).opt("id") as? String ?: return null
            id.takeIf { it.length == 16 && moonId(it) == it }
        } catch (_: Exception) {
            null
        }
    }
}
