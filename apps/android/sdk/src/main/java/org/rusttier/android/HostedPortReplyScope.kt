package org.rusttier.android

import java.net.Inet4Address
import java.util.BitSet

/** Keep replies from the SDK's reserved TUN listener ports out of the ordinary host path. */
class HostedPortReplyScope internal constructor(
    private val local: Inet4Address,
    tcp: Set<Int>,
    udp: Set<Int>,
) {
    private val tcp = tcp.toSet()
    private val udp = udp.toSet()
    private val address = local.address.addressWord(0)

    init {
        require(!local.isAnyLocalAddress && !local.isLoopbackAddress)
        require(this.tcp.isNotEmpty() || this.udp.isNotEmpty())
        require((this.tcp + this.udp).all { it in 1..65535 && it !in setOf(5037, 5554, 5555) })
    }

    fun protects(packet: ByteArray): Boolean {
        if (!packet.ipv4() || packet.addressWord(12) != address) return false
        val ports = when (packet[9].toInt()) {
            6 -> tcp
            17 -> udp
            else -> return false
        }
        return ports.isNotEmpty() && packet.matchesPort { it in ports }
    }

    /** Actor-confined, retained until this TUN ends. Reopening a listener
     * adds a bit, not another packet classifier. Never age out old claims. */
    internal class History {
        private class Ports {
            val tcp = BitSet()
            val udp = BitSet()
        }
        private val byAddress = mutableMapOf<Int, Ports>()

        fun remember(scope: HostedPortReplyScope) {
            val ports = byAddress.getOrPut(scope.address) { Ports() }
            scope.tcp.forEach { ports.tcp.set(it) }
            scope.udp.forEach { ports.udp.set(it) }
        }

        fun protects(packet: ByteArray): Boolean {
            if (byAddress.isEmpty() || !packet.ipv4()) return false
            val address = byAddress[packet.addressWord(12)] ?: return false
            val ports = when (packet[9].toInt()) {
                6 -> address.tcp
                17 -> address.udp
                else -> return false
            }
            return !ports.isEmpty && packet.matchesPort { ports[it] }
        }
    }

    override fun equals(other: Any?): Boolean = other is HostedPortReplyScope &&
        local == other.local && tcp == other.tcp && udp == other.udp

    override fun hashCode(): Int = listOf(local, tcp, udp).hashCode()
}

private fun ByteArray.ipv4() = size >= 20 && (this[0].toInt() and 0xf0) == 0x40

private fun ByteArray.u16(offset: Int): Int =
    ((this[offset].toInt() and 0xff) shl 8) or (this[offset + 1].toInt() and 0xff)

private fun ByteArray.addressWord(offset: Int) = (u16(offset) shl 16) or u16(offset + 2)

private inline fun ByteArray.matchesPort(contains: (Int) -> Boolean): Boolean {
    val header = (this[0].toInt() and 0x0f) * 4
    // A non-initial fragment has no port. Ambiguous replies stay claimed
    // under the matching local address and protocol, even after retirement.
    if (header < 20 || header > size - 2 || u16(6) and 0x1fff != 0) return true
    val sourcePort = u16(header)
    return sourcePort == 0 || contains(sourcePort)
}
