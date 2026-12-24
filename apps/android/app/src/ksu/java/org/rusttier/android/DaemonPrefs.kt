// Persist local Unix-domain daemon endpoint settings and optional network labels.
package org.rusttier.android

import android.content.Context
import org.json.JSONObject

internal data class DaemonConnectionConfig(
    val socketPath: String = DEFAULT_SOCKET_PATH,
    val expectedPeerUid: Int = 0,
    val allowPrivilegedPeer: Boolean = true,
) {
    fun validate(): DaemonConnectionConfig {
        require(validSocketPath(socketPath)) { "Choose an absolute Unix socket path (2..107 UTF-8 bytes)" }
        require(expectedPeerUid >= 0) { "Enter a non-negative expected daemon UID" }
        require(expectedPeerUid != 0 || allowPrivilegedPeer) {
            "Enable allowing root daemon (UID 0) or specify a non-root UID"
        }
        return this
    }

    companion object {
        const val DEFAULT_SOCKET_PATH = "/dev/rusttier-one/rusttier.sock"

        fun validSocketPath(path: String): Boolean =
            path.startsWith("/") && path.encodeToByteArray().size in 2..107 && '\u0000' !in path
    }
}

internal class DaemonPrefs(context: Context) {
    private val connection = context.applicationContext.getSharedPreferences(FILE_CONNECTION, Context.MODE_PRIVATE)
    private val labels = context.applicationContext.getSharedPreferences(FILE_LABELS, Context.MODE_PRIVATE)

    fun load(): DaemonConnectionConfig = DaemonConnectionConfig(
        socketPath = connection.getString(KEY_SOCKET_PATH, DaemonConnectionConfig.DEFAULT_SOCKET_PATH)
            ?: DaemonConnectionConfig.DEFAULT_SOCKET_PATH,
        expectedPeerUid = connection.getInt(KEY_EXPECTED_UID, 0),
        allowPrivilegedPeer = connection.getBoolean(KEY_ALLOW_PRIVILEGED, true),
    )

    fun save(config: DaemonConnectionConfig) {
        val checked = config.validate()
        connection.edit()
            .putString(KEY_SOCKET_PATH, checked.socketPath)
            .putInt(KEY_EXPECTED_UID, checked.expectedPeerUid)
            .putBoolean(KEY_ALLOW_PRIVILEGED, checked.allowPrivilegedPeer)
            .apply()
    }

    fun loadLabels(): Map<String, String> = runCatching {
        val json = JSONObject(labels.getString(KEY_LABELS, "{}") ?: "{}")
        json.keys().asSequence().associateWith { json.optString(it) }
    }.getOrDefault(emptyMap())

    fun saveLabel(networkId: String, label: String) {
        val next = loadLabels().toMutableMap()
        if (label.isBlank()) next.remove(networkId) else next[networkId] = label.take(80)
        labels.edit().putString(KEY_LABELS, JSONObject(next).toString()).apply()
    }

    fun removeLabel(networkId: String) {
        val next = loadLabels().toMutableMap()
        if (next.remove(networkId) != null) {
            labels.edit().putString(KEY_LABELS, JSONObject(next).toString()).apply()
        }
    }

    companion object {
        private const val FILE_CONNECTION = "daemon-connection"
        private const val FILE_LABELS = "daemon-network-labels"
        private const val KEY_SOCKET_PATH = "socket-path"
        private const val KEY_EXPECTED_UID = "expected-peer-uid"
        private const val KEY_ALLOW_PRIVILEGED = "allow-privileged-peer"
        private const val KEY_LABELS = "labels"
    }
}
