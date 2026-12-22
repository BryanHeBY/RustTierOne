package org.rusttier.android

import java.net.Inet4Address

/** Keep replies from the SDK's reserved TUN listener ports out of the ordinary host path. */
class HostedPortReplyScope internal constructor(
    private val local: Inet4Address,
    tcp: Set<Int>,
    udp: Set<Int>,
) {
    private val tcp = tcp.toSet()
    private val udp = udp.toSet()
    private val localBytes = local.address

    init {
        require(!local.isAnyLocalAddress && !local.isLoopbackAddress)
        require(this.tcp.isNotEmpty() || this.udp.isNotEmpty())
        require((this.tcp + this.udp).all { it in 1..65535 && it !in setOf(5037, 5554, 5555) })
    }

    fun protects(packet: ByteArray): Boolean {
        if (packet.size < 20 || (packet[0].toInt() and 0xf0) != 0x40) return false
        val ports = when (packet[9].toInt() and 0xff) {
            6 -> tcp
            17 -> udp
            else -> return false
        }
        if (ports.isEmpty() ||
            !localBytes.indices.all { packet[12 + it] == localBytes[it] }
        ) return false
        val header = (packet[0].toInt() and 0x0f) * 4
        // An initial fragment still has a source port. Leave clearly unrelated
        // ports to ordinary egress. A continuation has no port and cannot
        // safely fall through from this relay protocol and local address.
        if (header < 20 || header > packet.size - 2 || packet.u16(6) and 0x1fff != 0) return true
        val sourcePort = packet.u16(header)
        return sourcePort == 0 || sourcePort in ports
    }

    private fun ByteArray.u16(offset: Int): Int =
        ((this[offset].toInt() and 0xff) shl 8) or (this[offset + 1].toInt() and 0xff)

    override fun equals(other: Any?): Boolean = other is HostedPortReplyScope &&
        local == other.local && tcp == other.tcp && udp == other.udp

    override fun hashCode(): Int = listOf(local, tcp, udp).hashCode()
}
