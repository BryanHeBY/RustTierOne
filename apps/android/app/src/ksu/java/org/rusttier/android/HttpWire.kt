// Minimal bounded HTTP/1.1 framing over a pre-connected Unix stream socket.
package org.rusttier.android

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

internal data class HttpResponseHeaders(
    val statusCode: Int,
    val headers: Map<String, String>,
) {
    fun isChunked(): Boolean =
        headers["transfer-encoding"]?.split(',')?.any { it.trim().equals("chunked", ignoreCase = true) } == true

    fun contentLength(): Int? = headers["content-length"]?.trim()?.toIntOrNull()?.takeIf { it >= 0 }
}

internal object HttpWire {
    const val MAX_HEADER_BYTES = 16 * 1024
    const val MAX_BODY_BYTES = 2 * 1024 * 1024
    const val MAX_STREAM_BYTES = 128 * 1024
    const val MAX_FRAME_BYTES = 8 * 1024

    fun writeHttpRequest(
        output: OutputStream,
        method: String,
        path: String,
        body: String? = null,
        accept: String = "application/json",
        extraHeaders: Map<String, String> = emptyMap(),
    ) {
        val bodyBytes = body?.encodeToByteArray() ?: ByteArray(0)
        val header = buildString {
            append(method).append(' ').append(path).append(" HTTP/1.1\r\n")
            append("Host: localhost\r\n")
            append("Connection: close\r\n")
            append("Accept: ").append(accept).append("\r\n")
            for ((name, value) in extraHeaders) {
                require(name.none { it == '\r' || it == '\n' || it == ':' } && value.none { it == '\r' || it == '\n' }) {
                    "Invalid HTTP header"
                }
                append(name).append(": ").append(value).append("\r\n")
            }
            if (body != null) {
                append("Content-Type: application/json\r\n")
                append("Content-Length: ").append(bodyBytes.size).append("\r\n")
            } else if (method == "POST" || method == "PUT" || method == "PATCH") {
                append("Content-Length: 0\r\n")
            }
            append("\r\n")
        }
        output.write(header.encodeToByteArray())
        if (bodyBytes.isNotEmpty()) output.write(bodyBytes)
        output.flush()
    }

    fun readHttpResponseHeaders(input: BufferedInputStream): HttpResponseHeaders {
        val buffer = ByteArrayOutputStream()
        var matched = 0
        while (true) {
            val next = input.read()
            if (next < 0) throw IOException("Daemon closed the socket before sending HTTP headers")
            buffer.write(next)
            if (buffer.size() > MAX_HEADER_BYTES) throw IOException("Daemon HTTP headers exceeded size limit")
            matched = when (matched) {
                0 -> if (next == '\r'.code) 1 else 0
                1 -> if (next == '\n'.code) 2 else if (next == '\r'.code) 1 else 0
                2 -> if (next == '\r'.code) 3 else 0
                3 -> if (next == '\n'.code) 4 else if (next == '\r'.code) 1 else 0
                else -> 0
            }
            if (matched == 4) break
        }
        val text = decodeUtf8Strict(buffer.toByteArray()).removeSuffix("\r\n\r\n")
        val lines = text.split("\r\n")
        val statusLine = lines.firstOrNull() ?: throw IOException("Missing HTTP status line")
        val parts = statusLine.split(' ', limit = 3)
        if (parts.size < 2 || !parts[0].startsWith("HTTP/1.")) {
            throw IOException("Invalid HTTP status line")
        }
        val statusCode = parts[1].toIntOrNull() ?: throw IOException("Invalid HTTP status code")
        val headers = LinkedHashMap<String, String>()
        for (line in lines.drop(1)) {
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val key = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            headers[key] = headers[key]?.let { "$it, $value" } ?: value
        }
        return HttpResponseHeaders(statusCode, headers)
    }

    fun readHttpBody(
        input: BufferedInputStream,
        response: HttpResponseHeaders,
        maxBytes: Int = MAX_BODY_BYTES,
    ): String {
        val output = ByteArrayOutputStream()
        when {
            response.isChunked() -> readChunkedBody(input, maxBytes) { chunk, length ->
                output.write(chunk, 0, length)
            }
            response.contentLength() != null -> {
                val expected = checkNotNull(response.contentLength())
                if (expected > maxBytes) throw IOException("Daemon HTTP response exceeded size limit")
                val scratch = ByteArray(minOf(8192, expected.coerceAtLeast(1)))
                var remaining = expected
                while (remaining > 0) {
                    val read = input.read(scratch, 0, minOf(scratch.size, remaining))
                    if (read < 0) throw IOException("Truncated daemon HTTP response body")
                    output.write(scratch, 0, read)
                    remaining -= read
                }
            }
            else -> {
                val scratch = ByteArray(8192)
                while (true) {
                    val read = input.read(scratch)
                    if (read < 0) break
                    if (output.size() + read > maxBytes) throw IOException("Daemon HTTP response exceeded size limit")
                    output.write(scratch, 0, read)
                }
            }
        }
        return decodeUtf8Strict(output.toByteArray())
    }

    fun readNdjsonStream(
        input: BufferedInputStream,
        response: HttpResponseHeaders,
        maxBytes: Int = MAX_STREAM_BYTES,
        maxFrameBytes: Int = MAX_FRAME_BYTES,
        onLine: (String) -> Boolean,
    ) {
        val lineBuffer = ByteArrayOutputStream()
        var total = 0
        var stopped = false

        fun feed(bytes: ByteArray, length: Int) {
            total += length
            if (total > maxBytes) throw IOException("Daemon stream exceeded size limit")
            for (index in 0 until length) {
                val b = bytes[index]
                if (b == '\n'.code.toByte()) {
                    val line = decodeUtf8Strict(lineBuffer.toByteArray())
                    lineBuffer.reset()
                    if (line.isNotEmpty() && !onLine(line)) {
                        stopped = true
                        return
                    }
                } else {
                    if (lineBuffer.size() >= maxFrameBytes) throw IOException("Daemon stream frame exceeded size limit")
                    lineBuffer.write(b.toInt())
                }
            }
        }

        if (response.isChunked()) {
            readChunkedBody(input, maxBytes) { chunk, length ->
                if (!stopped) feed(chunk, length)
            }
        } else {
            val expected = response.contentLength()
            if (expected != null && expected > maxBytes) throw IOException("Daemon stream exceeded size limit")
            var remaining = expected
            val scratch = ByteArray(4096)
            while (!stopped && (remaining == null || remaining > 0)) {
                val toRead = if (remaining != null) minOf(scratch.size, remaining) else scratch.size
                val read = input.read(scratch, 0, toRead)
                if (read < 0) break
                feed(scratch, read)
                if (remaining != null) remaining -= read
            }
        }
        if (!stopped && lineBuffer.size() > 0) {
            onLine(decodeUtf8Strict(lineBuffer.toByteArray()))
        }
    }

    private fun readChunkedBody(
        input: BufferedInputStream,
        maxBytes: Int,
        sink: (ByteArray, Int) -> Unit,
    ) {
        var total = 0
        val scratch = ByteArray(8192)
        while (true) {
            val sizeLine = readCrLfLine(input, 128).substringBefore(';').trim()
            val chunkSize = sizeLine.toIntOrNull(16)
                ?: throw IOException("Invalid HTTP chunk size")
            if (chunkSize < 0) throw IOException("Negative HTTP chunk size")
            if (chunkSize == 0) {
                // Consume optional trailer headers until the terminating blank line.
                while (readCrLfLine(input, MAX_HEADER_BYTES).isNotEmpty()) { /* ignore trailers */ }
                return
            }
            if (total + chunkSize > maxBytes) throw IOException("Daemon chunked response exceeded size limit")
            var remaining = chunkSize
            while (remaining > 0) {
                val read = input.read(scratch, 0, minOf(scratch.size, remaining))
                if (read < 0) throw IOException("Truncated HTTP chunk")
                sink(scratch, read)
                total += read
                remaining -= read
            }
            val cr = input.read()
            val lf = input.read()
            if (cr != '\r'.code || lf != '\n'.code) throw IOException("Missing CRLF after HTTP chunk")
        }
    }

    private fun readCrLfLine(input: BufferedInputStream, maxBytes: Int): String {
        val buffer = ByteArrayOutputStream()
        while (true) {
            val next = input.read()
            if (next < 0) throw IOException("Unexpected EOF while reading HTTP line")
            if (next == '\n'.code) {
                val raw = buffer.toByteArray()
                val end = if (raw.isNotEmpty() && raw.last() == '\r'.code.toByte()) raw.size - 1 else raw.size
                return decodeUtf8Strict(raw.copyOf(end))
            }
            if (buffer.size() >= maxBytes) throw IOException("HTTP line exceeded size limit")
            buffer.write(next)
        }
    }

    private fun decodeUtf8Strict(bytes: ByteArray): String =
        StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
}
