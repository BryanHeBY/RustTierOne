package org.rusttier.android

import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HttpWireTest {
    @Test
    fun writesValidHttpRequestWithOptionalBodyAndAcceptHeader() {
        val out = ByteArrayOutputStream()
        HttpWire.writeHttpRequest(out, "POST", "/peer/0123456789/measurement", """{"mode":"both"}""", "application/x-ndjson")
        val text = out.toString("UTF-8")
        assertTrue(text.startsWith("POST /peer/0123456789/measurement HTTP/1.1\r\n"))
        assertTrue(text.contains("Accept: application/x-ndjson\r\n"))
        assertTrue(text.contains("Content-Type: application/json\r\n"))
        assertTrue(text.contains("Content-Length: 15\r\n"))
        assertTrue(text.endsWith("\r\n\r\n{\"mode\":\"both\"}"))
    }

    @Test
    fun writesExtraHeadersAndRejectsInvalidHeaderCharacters() {
        val out = ByteArrayOutputStream()
        HttpWire.writeHttpRequest(
            out,
            "PUT",
            "/config/port-forwarding",
            "{}",
            extraHeaders = mapOf("If-Match" to "\"abc123\""),
        )
        val text = out.toString("UTF-8")
        assertTrue(text.contains("If-Match: \"abc123\"\r\n"))

        assertTrue(
            runCatching {
                HttpWire.writeHttpRequest(
                    ByteArrayOutputStream(),
                    "GET",
                    "/status",
                    extraHeaders = mapOf("X-Bad:Name" to "ok"),
                )
            }.isFailure,
        )
        assertTrue(
            runCatching {
                HttpWire.writeHttpRequest(
                    ByteArrayOutputStream(),
                    "GET",
                    "/status",
                    extraHeaders = mapOf("If-Match" to "abc\r\nInjected: 1"),
                )
            }.isFailure,
        )
    }

    @Test
    fun parsesContentLengthAndChunkedResponses() {
        val fixed = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"
        val fixedIn = BufferedInputStream(ByteArrayInputStream(fixed.encodeToByteArray()))
        val fixedHeaders = HttpWire.readHttpResponseHeaders(fixedIn)
        assertEquals(200, fixedHeaders.statusCode)
        assertEquals("{\"ok\":true}", HttpWire.readHttpBody(fixedIn, fixedHeaders))

        val chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        val chunkedIn = BufferedInputStream(ByteArrayInputStream(chunked.encodeToByteArray()))
        val chunkedHeaders = HttpWire.readHttpResponseHeaders(chunkedIn)
        assertTrue(chunkedHeaders.isChunked())
        assertEquals("hello world", HttpWire.readHttpBody(chunkedIn, chunkedHeaders))
    }

    @Test
    fun streamsChunkedNdjsonLinesAndStopsOnTerminalCallback() {
        val payload = "{\"event\":\"progress\"}\n{\"event\":\"result\"}\n{\"event\":\"ignored\"}\n"
        val chunk1 = payload.substring(0, 12)
        val chunk2 = payload.substring(12)
        val wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
            "${chunk1.length.toString(16)}\r\n$chunk1\r\n" +
            "${chunk2.length.toString(16)}\r\n$chunk2\r\n0\r\n\r\n"
        val input = BufferedInputStream(ByteArrayInputStream(wire.encodeToByteArray()))
        val headers = HttpWire.readHttpResponseHeaders(input)
        val seen = mutableListOf<String>()
        HttpWire.readNdjsonStream(input, headers) { line ->
            seen.add(line)
            !line.contains("\"result\"")
        }
        assertEquals(listOf("{\"event\":\"progress\"}", "{\"event\":\"result\"}"), seen)
    }

    @Test(expected = IOException::class)
    fun rejectsOversizedContentLengthBody() {
        val raw = "HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n"
        val input = BufferedInputStream(ByteArrayInputStream(raw.encodeToByteArray()))
        val headers = HttpWire.readHttpResponseHeaders(input)
        HttpWire.readHttpBody(input, headers, maxBytes = 1024)
    }

    @Test(expected = IOException::class)
    fun rejectsOversizedNdjsonFrame() {
        val raw = "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n" + "a".repeat(20)
        val input = BufferedInputStream(ByteArrayInputStream(raw.encodeToByteArray()))
        val headers = HttpWire.readHttpResponseHeaders(input)
        HttpWire.readNdjsonStream(input, headers, maxBytes = 100, maxFrameBytes = 8) { true }
    }
}
