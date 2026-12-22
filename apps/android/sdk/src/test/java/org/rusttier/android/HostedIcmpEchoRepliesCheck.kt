package org.rusttier.android

import java.net.Inet4Address
import java.net.InetAddress

private fun address(a: Int, b: Int) = byteArrayOf(172.toByte(), 28, a.toByte(), b.toByte())
private val localEcho = address(4, 0)
private val directEcho = address(3, 0)
private val routedEcho = address(6, 9)

private fun icmp(
    source: ByteArray,
    destination: ByteArray,
    type: Int,
    sequence: Int = 1,
    payload: Byte = 42,
    protocol: Byte = 1,
    fragmented: Boolean = false,
): ByteArray {
    val data = ByteArray(31)
    fun put(at: Int, number: Int) {
        data[at] = (number ushr 8).toByte()
        data[at + 1] = number.toByte()
    }
    fun checksum(start: Int, end: Int): Int {
        var sum = 0
        for (i in start until end step 2) {
            sum += ((data[i].toInt() and 255) shl 8) + (if (i + 1 < end) data[i + 1].toInt() and 255 else 0)
        }
        while (sum > 65535) sum = (sum shr 16) + (sum and 65535)
        return sum.inv() and 65535
    }
    data[0] = 0x45
    put(2, data.size)
    if (fragmented) put(6, 0x2000)
    data[8] = 64
    data[9] = protocol
    source.copyInto(data, 12)
    destination.copyInto(data, 16)
    data[20] = type.toByte()
    put(24, 310)
    put(26, sequence)
    data[28] = payload
    data[29] = 43
    data[30] = 44
    put(10, checksum(0, 20))
    put(22, checksum(20, data.size))
    return data
}

fun main() {
    val address = InetAddress.getByAddress(localEcho) as Inet4Address
    var now = 100L
    fun tracker() = HostedIcmpEchoReplies(setOf(address)) { now }
    val replies = tracker()

    // Direct and routed sources may share an identifier and sequence.
    for (peer in listOf(directEcho, routedEcho)) replies.requestDelivered(icmp(peer, localEcho, 8))
    check(!replies.consumeReply(icmp(localEcho, directEcho, 0, sequence = 2)))
    check(!replies.consumeReply(icmp(localEcho, directEcho, 0, payload = 40)))
    check(!replies.consumeReply(icmp(localEcho, directEcho, 0, protocol = 17)))
    check(!replies.consumeReply(icmp(localEcho, directEcho, 0, fragmented = true)))
    for (peer in listOf(directEcho, routedEcho)) {
        check(replies.consumeReply(icmp(localEcho, peer, 0)))
        check(!replies.consumeReply(icmp(localEcho, peer, 0)))
    }
    println("PASS distinct authorized direct and routed requests, exact payload, protocol, sequence and one-shot response")

    val bad = icmp(directEcho, localEcho, 8).also { it[30] = 15 }
    replies.requestDelivered(bad)
    replies.requestDelivered(icmp(directEcho, localEcho, 8, fragmented = true))
    replies.requestDelivered(icmp(directEcho, address(4, 1), 8))
    check(!replies.consumeReply(icmp(localEcho, directEcho, 0)))
    check(!replies.consumeReply(icmp(address(4, 1), directEcho, 0)))
    println("PASS malformed, fragmented and nonlocal requests cannot authorize a reply")

    replies.requestDelivered(icmp(directEcho, localEcho, 8))
    check(!tracker().consumeReply(icmp(localEcho, directEcho, 0)))
    now += 5_000
    check(!replies.consumeReply(icmp(localEcho, directEcho, 0)))
    println("PASS a replacement actor and an expired entry cannot authorize an old reply")

    for (sequence in 1..257) replies.requestDelivered(icmp(directEcho, localEcho, 8, sequence))
    check(!replies.consumeReply(icmp(localEcho, directEcho, 0)))
    check(replies.consumeReply(icmp(localEcho, directEcho, 0, 257)))
    println("PASS the outstanding requests are bounded")
}
