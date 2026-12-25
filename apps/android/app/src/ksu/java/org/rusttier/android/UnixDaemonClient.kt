// Unprivileged Android LocalSocket client with strict peer UID verification.
package org.rusttier.android

import android.net.LocalSocket
import android.net.LocalSocketAddress
import java.io.BufferedInputStream
import java.io.IOException

internal data class DaemonHttpResponse(
    val statusCode: Int,
    val body: String,
    val peerUid: Int,
    val headers: Map<String, String> = emptyMap(),
)

internal object UnixDaemonClient {
    fun request(
        config: DaemonConnectionConfig,
        method: String,
        path: String,
        body: String? = null,
        timeoutMs: Int = 5_000,
        extraHeaders: Map<String, String> = emptyMap(),
    ): DaemonHttpResponse {
        config.validate()
        LocalSocket().use { socket ->
            socket.connect(LocalSocketAddress(config.socketPath, LocalSocketAddress.Namespace.FILESYSTEM))
            socket.soTimeout = timeoutMs
            val peerUid = socket.peerCredentials.uid
            check(peerUid == config.expectedPeerUid) {
                "Local socket peer UID $peerUid differs from expected UID ${config.expectedPeerUid}"
            }
            HttpWire.writeHttpRequest(socket.outputStream, method, path, body, extraHeaders = extraHeaders)
            val input = BufferedInputStream(socket.inputStream)
            val headers = HttpWire.readHttpResponseHeaders(input)
            val responseBody = HttpWire.readHttpBody(input, headers)
            return DaemonHttpResponse(headers.statusCode, responseBody, peerUid, headers.headers)
        }
    }

    fun streamNdjson(
        config: DaemonConnectionConfig,
        path: String,
        body: String,
        timeoutMs: Int = 60_000,
        onSocketOpened: (LocalSocket) -> Boolean,
        onLine: (String) -> Boolean,
    ) {
        config.validate()
        LocalSocket().use { socket ->
            if (!onSocketOpened(socket)) return
            socket.connect(LocalSocketAddress(config.socketPath, LocalSocketAddress.Namespace.FILESYSTEM))
            socket.soTimeout = timeoutMs
            val peerUid = socket.peerCredentials.uid
            check(peerUid == config.expectedPeerUid) {
                "Local socket peer UID $peerUid differs from expected UID ${config.expectedPeerUid}"
            }
            HttpWire.writeHttpRequest(
                socket.outputStream,
                method = "POST",
                path = path,
                body = body,
                accept = "application/x-ndjson",
            )
            val input = BufferedInputStream(socket.inputStream)
            val headers = HttpWire.readHttpResponseHeaders(input)
            if (headers.statusCode !in 200..299) {
                throw IOException("Daemon returned HTTP ${headers.statusCode}")
            }
            HttpWire.readNdjsonStream(input, headers, onLine = onLine)
        }
    }
}
