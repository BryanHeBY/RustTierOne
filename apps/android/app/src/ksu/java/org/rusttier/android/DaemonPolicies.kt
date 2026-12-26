package org.rusttier.android

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.ui.PerAppRuntimeSummary
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardSummary

/** Serialize each endpoint's GETs and PUTs without holding a UI lock during socket I/O. */
internal class DaemonPolicies(
    private val request: (DaemonConnectionConfig, String, String, String?, Map<String, String>) -> DaemonHttpResponse,
) {
    data class Connection(val config: DaemonConnectionConfig, val generation: Long)

    private val appRequests = Any()
    private val portRequests = Any()
    private val apps = MutableStateFlow(PerAppRuntimeSummary(supported = false, liveAppliesImmediately = true))
    private val ports = MutableStateFlow(PortForwardSummary(supported = false))
    val perAppSummary = apps.asStateFlow()
    val portSummary = ports.asStateFlow()

    @Volatile var connection = Connection(DaemonConnectionConfig(), 0)
        private set

    @Synchronized
    fun connect(config: DaemonConnectionConfig): Connection {
        connection = Connection(config, connection.generation + 1)
        ports.value = PortForwardSummary(supported = false)
        apps.value = apps.value.copy(supported = false, enforced = false)
        return connection
    }

    @Synchronized
    fun disconnected(previous: Connection, message: String) {
        if (connection !== previous) return
        connect(previous.config)
        apps.value = apps.value.copy(lastError = apps.value.lastError ?: message, loadFailed = true)
    }

    private fun requireCurrent(expected: Connection) {
        check(expected === connection) { "Daemon connection changed. Reload the settings." }
    }

    fun readApps(session: Connection, supported: Boolean = true): PerAppRuntimeSummary = synchronized(appRequests) {
        requireCurrent(session)
        val previous = apps.value
        val summary = try {
            if (!supported) previous.copy(supported = false, enforced = false)
            else {
                val response = request(session.config, "GET", APP_PATH, null, emptyMap())
                when (response.statusCode) {
                    200 -> DaemonMappers.mapPerAppStatus(JSONObject(response.body))
                    404, 501 -> previous.copy(supported = false, enforced = false)
                    else -> error("GET $APP_PATH returned HTTP ${response.statusCode}")
                }
            }
        } catch (error: Exception) {
            previous.copy(
                enforced = false,
                loadFailed = true,
                lastError = previous.lastError ?: error.message ?: error.javaClass.simpleName,
            )
        }
        synchronized(this) {
            requireCurrent(session)
            apps.value = summary
        }
        summary
    }

    fun saveApps(session: Connection, policy: PerAppPolicy): PerAppRuntimeSummary = synchronized(appRequests) {
        requireCurrent(session)
        check(apps.value.supported && !apps.value.loadFailed) { "Reload the per-app policy before saving" }
        val response = request(session.config, "PUT", APP_PATH, policy.toJson().toString(), emptyMap())
        check(response.statusCode in 200..299) { "PUT $APP_PATH returned HTTP ${response.statusCode}" }
        val updated = DaemonMappers.mapPerAppStatus(JSONObject(response.body))
        requireCurrent(session)
        // The UI independently reads the policy before closing and publishing a successful update.
        updated
    }

    private fun versioned(session: Connection, response: DaemonHttpResponse): PortForwardSummary {
        val tag = response.headers["etag"]
        check(tag != null && tag.matches(STRONG_ETAG)) { "Missing or invalid port forwarding ETag" }
        val summary = DaemonMappers.mapPortForwardingStatus(JSONObject(response.body))
        return summary.copy(config = summary.config.copy(etag = tag, connectionGeneration = session.generation))
    }

    @Synchronized
    private fun publish(session: Connection, summary: PortForwardSummary): PortForwardSummary {
        requireCurrent(session)
        ports.value = summary
        return summary
    }

    fun readPorts(session: Connection, supported: Boolean = true): PortForwardSummary = synchronized(portRequests) {
        requireCurrent(session)
        val summary = try {
            if (!supported) PortForwardSummary(supported = false)
            else {
                val response = request(session.config, "GET", PORT_PATH, null, emptyMap())
                when (response.statusCode) {
                    200 -> versioned(session, response)
                    404, 501 -> PortForwardSummary(supported = false)
                    else -> error("GET $PORT_PATH returned HTTP ${response.statusCode}")
                }
            }
        } catch (error: Exception) {
            ports.value.copy(supported = false, lastError = error.message ?: error.javaClass.simpleName)
        }
        publish(session, summary)
    }

    fun savePorts(session: Connection, draft: PortForwardConfig): PortForwardSummary = synchronized(portRequests) {
        requireCurrent(session)
        val current = ports.value
        val tag = draft.etag
        check(current.supported && draft.connectionGeneration == session.generation &&
            tag != null && tag == current.config.etag
        ) { "Port forwarding changed. Review the new settings before saving." }
        val payload = DaemonMappers.encodePortForwardingConfig(draft).toString()
        val response = request(session.config, "PUT", PORT_PATH, payload, mapOf("If-Match" to tag))
        requireCurrent(session)
        if (response.statusCode == 409 || response.statusCode == 412) readPorts(session)
        if (response.statusCode !in 200..299) {
            val detail = runCatching { JSONObject(response.body).optString("error") }.getOrNull()
            error(detail?.takeIf(String::isNotBlank) ?: "HTTP ${response.statusCode}")
        }
        publish(session, versioned(session, response))
    }

    private companion object {
        const val APP_PATH = "/config/per-app-routing"
        const val PORT_PATH = "/config/port-forwarding"
        val STRONG_ETAG = Regex(""""[^",\s]+"""")
    }
}
