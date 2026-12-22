package org.rusttier.android

import java.net.Inet4Address

/** A restriction on sources that the installed RustTier network already authorizes. */
class PortSourceSubnets private constructor(private val prefixes: List<Prefix>) {
    val text: String get() = prefixes.joinToString(", ") { it.text }

    internal fun nativeTerms(): LongArray =
        prefixes.flatMap { listOf(it.network, it.length.toLong()) }.toLongArray()

    internal fun permits(address: java.net.InetAddress): Boolean {
        if (address !is Inet4Address) return false
        if (prefixes.isEmpty()) return true
        val ip = address.address.fold(0L) { n, byte -> (n shl 8) or (byte.toLong() and 255) }
        return prefixes.any { prefix ->
            val mask = if (prefix.length == 0) 0L else (0xffffffffL shl (32 - prefix.length)) and 0xffffffffL
            (ip and mask) == prefix.network
        }
    }

    override fun equals(other: Any?): Boolean = other is PortSourceSubnets && prefixes == other.prefixes
    override fun hashCode(): Int = prefixes.hashCode()

    private data class Prefix(val network: Long, val length: Int) {
        val text: String get() = (3 downTo 0).joinToString(".") { ((network shr (it * 8)) and 255).toString() } + "/" + length
    }

    companion object {
        val AllAuthorized = PortSourceSubnets(emptyList())

        /** Blank has a distinct successful result. A malformed token rejects the whole list. */
        fun parse(input: String): PortSourceSubnets? {
            if (input.isBlank()) return AllAuthorized
            val parts = input.split(',')
            if (parts.size > 32) return null
            val parsed = parts.map { token ->
                val cidr = token.trim().split('/')
                if (cidr.size != 2 || ':' in cidr[0]) return null
                val address = HostedPrefix.numericAddress(cidr[0]) as? Inet4Address ?: return null
                val length = cidr[1].takeIf { it.length in 1..2 && it.all { digit -> digit in '0'..'9' } }
                    ?.toIntOrNull()?.takeIf { it in 0..32 } ?: return null
                val ip = address.address.fold(0L) { n, b -> (n shl 8) or (b.toLong() and 255) }
                val mask = if (length == 0) 0L else (0xffffffffL shl (32 - length)) and 0xffffffffL
                Prefix(ip and mask, length)
            }.distinct().sortedWith(compareBy({ it.network }, { it.length }))
            return PortSourceSubnets(parsed)
        }
    }
}
