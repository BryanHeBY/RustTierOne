package org.rusttier.android

import java.net.InetAddress

/** No numeric parsing here can consult a system resolver. */
@ConsistentCopyVisibility
data class HostedPrefix private constructor(
    private val octets: List<Int>,
    val length: Int,
) {
    val supportedPrivate: Boolean
        get() = when (octets.size) {
            4 -> when (octets[0]) {
                10 -> length >= 8
                100 -> length >= 10 && octets[1] in 64..127
                172 -> length >= 12 && octets[1] in 16..31
                192 -> length >= 16 && octets[1] == 168
                else -> false
            }
            16 -> length >= 7 && (octets[0] and 0xfe) == 0xfc
            else -> false
        }

    fun network(): HostedPrefix = HostedPrefix(
        octets.mapIndexed { index, byte ->
            when (val remaining = length - index * 8) {
                in 8..128 -> byte
                in 1..7 -> byte and (0xff shl (8 - remaining))
                else -> 0
            }
        },
        length,
    )

    fun address(): InetAddress = InetAddress.getByAddress(octets.map(Int::toByte).toByteArray())

    fun cidr(): String {
        val addr = address()
        val host = if (octets.size == 16 && addr.address.size == 4) {
            "::ffff:${addr.hostAddress}"
        } else {
            addr.hostAddress
        }
        return "$host/$length"
    }

    fun contains(address: InetAddress): Boolean =
        fromAddress(address.address, length)?.network() == network()

    fun overlaps(other: HostedPrefix): Boolean =
        octets.size == other.octets.size &&
            if (length <= other.length) contains(other.address()) else other.contains(address())

    fun excluding(other: HostedPrefix): List<HostedPrefix> {
        val base = network()
        val cut = other.network()
        if (!base.overlaps(cut)) return listOf(base)
        if (cut.length <= base.length) return emptyList()
        return (base.length until cut.length).map { bit ->
            val bytes = cut.address().address
            bytes[bit / 8] = (bytes[bit / 8].toInt() xor (0x80 ushr (bit % 8))).toByte()
            checkNotNull(fromAddress(bytes, bit + 1)).network()
        }
    }

    fun excluding(others: Iterable<HostedPrefix>): List<HostedPrefix> =
        others.fold(listOf(network())) { remaining, other ->
            remaining.flatMap { it.excluding(other) }
        }

    companion object {
        fun numericAddress(value: String): InetAddress? {
            if (value.length !in 2..45) return null
            val bytes = if (':' in value) ipv6(value) else ipv4(value)
            return bytes?.let { InetAddress.getByAddress(it.map(Int::toByte).toByteArray()) }
        }

        fun parse(value: String): HostedPrefix? {
            val parts = value.split('/')
            if (parts.size != 2 || !parts[1].all { it in '0'..'9' }) return null
            val length = parts[1].toIntOrNull() ?: return null
            val ip = parts[0].takeIf { it.length in 2..45 } ?: return null
            val data = if (':' in ip) ipv6(ip) else ipv4(ip)
            if (data == null || length !in 0..(data.size * 8)) return null
            return HostedPrefix(data, length)
        }

        fun fromAddress(bytes: ByteArray, length: Int): HostedPrefix? {
            if ((bytes.size != 4 && bytes.size != 16) || length !in 0..(bytes.size * 8)) return null
            return HostedPrefix(bytes.map { it.toInt() and 0xff }, length)
        }

        private fun ipv4(value: String): List<Int>? {
            val items = value.split('.')
            if (items.size != 4) return null
            return items.map {
                if (it.isEmpty() || it.length > 3 || !it.all { ch -> ch in '0'..'9' } ||
                    (it.length > 1 && it[0] == '0')
                ) return null
                it.toIntOrNull()?.takeIf { byte -> byte in 0..255 } ?: return null
            }
        }

        private fun ipv6(input: String): List<Int>? {
            var value = input
            // IPv4-in-IPv6 syntax is only a tail and never invokes resolution.
            if ('.' in value) {
                val boundary = value.lastIndexOf(':')
                val tail = ipv4(value.substring(boundary + 1)) ?: return null
                val hi = (tail[0] shl 8) or tail[1]
                val lo = (tail[2] shl 8) or tail[3]
                value = value.substring(0, boundary + 1) + hi.toString(16) + ":" + lo.toString(16)
            }
            val gap = value.indexOf("::")
            if (gap >= 0 && gap != value.lastIndexOf("::")) return null
            fun groups(section: String): List<Int>? {
                if (section.isEmpty()) return emptyList()
                return section.split(':').map { word ->
                    if (word.length !in 1..4 ||
                        !word.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
                    ) return null
                    word.toIntOrNull(16) ?: return null
                }
            }
            val words = if (gap < 0) {
                groups(value)?.takeIf { it.size == 8 } ?: return null
            } else {
                val before = groups(value.substring(0, gap)) ?: return null
                val after = groups(value.substring(gap + 2)) ?: return null
                if (before.size + after.size >= 8) return null
                before + List(8 - before.size - after.size) { 0 } + after
            }
            return words.flatMap { listOf(it ushr 8, it and 0xff) }
        }
    }
}

data class HostedRouteKey(
    val token: Long,
    val selection: Long,
    val physicalNetwork: Long,
) {
    init {
        require(token > 0 && selection > 0 && physicalNetwork > 0)
    }
}

data class HostedPhysicalLan(
    val routes: Set<HostedPrefix> = emptySet(),
    val addresses: Set<HostedPrefix> = emptySet(),
) {
    val isEmpty: Boolean get() = routes.isEmpty() && addresses.isEmpty()
}

@ConsistentCopyVisibility
data class HostedRoutePlan private constructor(
    val mtu: Int,
    val addresses: Set<HostedPrefix>,
    val routes: Set<HostedPrefix>,
    val additionalLocalExclusions: Set<HostedPrefix> = emptySet(),
) {
    fun forPhysicalLan(
        lan: HostedPhysicalLan,
        preference: RustTierAndroidRoutePlanner.Preference =
            RustTierAndroidRoutePlanner.Preference.LongestPrefixPreferLocalOnTie,
    ): HostedRoutePlan? {
        if (lan.isEmpty) return this
        val physicalRoutes = lan.routes.map(HostedPrefix::network).filter { it.length > 0 }.toSet()
        val planned = RustTierAndroidRoutePlanner.plan(
            assignedAddresses = addresses.map(HostedPrefix::cidr),
            admittedRoutes = routes.map(HostedPrefix::cidr),
            physicalPreferredRoutes = physicalRoutes.map(HostedPrefix::cidr),
            physicalAddresses = lan.addresses.map(HostedPrefix::cidr),
            preference = preference,
        ) as? RustTierAndroidRoutePlanner.Result.Planned ?: return null
        val plannedRoutes = planned.vpnRoutes.mapNotNull { prefix ->
            HostedPrefix.fromAddress(prefix.address.address, prefix.length)?.network()
        }.toSet()
        val plannedExclusions = planned.physicalExclusions.mapNotNull { prefix ->
            HostedPrefix.fromAddress(prefix.address.address, prefix.length)?.network()
        }.toSet()
        return HostedRoutePlan(
            mtu = mtu,
            addresses = addresses,
            routes = plannedRoutes,
            additionalLocalExclusions = additionalLocalExclusions + (plannedExclusions - physicalRoutes),
        )
    }

    companion object {
        fun parse(mtu: Int, addresses: List<String>, routes: List<String>, dnsRequested: Boolean): HostedRoutePlan? {
            if (dnsRequested || mtu !in 40..65535 || addresses.size !in 1..1024 ||
                routes.size !in 1..1024
            ) return null
            val parsedAddresses = addresses.map { HostedPrefix.parse(it)?.takeIf { a -> a.supportedPrivate } ?: return null }
            val parsedRoutes = routes.map {
                HostedPrefix.parse(it)?.takeIf { r -> r.supportedPrivate && r == r.network() } ?: return null
            }
            return HostedRoutePlan(mtu, parsedAddresses.toSet(), parsedRoutes.toSet())
        }
    }
}

internal enum class HostedRouteVerdict(val code: Int) {
    Installed(1), PermissionDenied(2), InstallFailed(3),
}

internal data class HostedInstalledEvidence(
    val key: HostedRouteKey,
    val consentGranted: Boolean,
    val ownedVpn: Boolean,
    val mtu: Int,
    val addresses: Set<HostedPrefix>,
    val routes: Set<HostedPrefix>,
    val excludedRoutes: Set<HostedPrefix> = emptySet(),
    val physicalLan: HostedPhysicalLan = HostedPhysicalLan(),
)

object HostedRouteAdmission {
    fun routesMatch(
        effectivePlan: HostedRoutePlan,
        physicalLanRoutes: Set<HostedPrefix>,
        installedRoutes: Set<HostedPrefix>,
        excludedRoutes: Set<HostedPrefix>,
    ): Boolean {
        val installed = installedRoutes.mapTo(HashSet(), HostedPrefix::network)
        val excluded = excludedRoutes.mapTo(HashSet(), HostedPrefix::network)
        val requiredExclusions = physicalLanRoutes
            .asSequence()
            .map(HostedPrefix::network)
            .filter { it.length > 0 }
            .toSet() + effectivePlan.additionalLocalExclusions.map(HostedPrefix::network)

        if (!installed.containsAll(effectivePlan.routes)) return false
        if (!excluded.containsAll(requiredExclusions)) return false

        if (effectivePlan.routes.any { route ->
                excluded.any { exclusion -> exclusion.length >= route.length && exclusion.overlaps(route) }
            }
        ) return false

        if (requiredExclusions.any { exclusion ->
                installed.any { route ->
                    route !in effectivePlan.routes &&
                        route.length >= exclusion.length &&
                        route.overlaps(exclusion)
                }
            }
        ) return false

        return true
    }

    internal fun check(key: HostedRouteKey, plan: HostedRoutePlan, evidence: HostedInstalledEvidence?): HostedRouteVerdict {
        if (evidence != null && !evidence.consentGranted) return HostedRouteVerdict.PermissionDenied
        val effective = evidence?.let { plan.forPhysicalLan(it.physicalLan) }
        if (evidence == null || effective == null || evidence.key != key || !evidence.ownedVpn ||
            evidence.mtu != effective.mtu ||
            !evidence.addresses.containsAll(effective.addresses) ||
            !routesMatch(effective, evidence.physicalLan.routes, evidence.routes, evidence.excludedRoutes)
        ) return HostedRouteVerdict.InstallFailed
        // The outer TUN is allowed to carry other owners' routes. Only the
        // exact private entries in this offer are acknowledged for RustTier.
        return HostedRouteVerdict.Installed
    }
}

/**
 * Java packet callback executes under the native final-write fence. Guard all
 * SDK entry points from accidental same-thread reentry into that gate.
 */
internal object HostedFinalWrite {
    private val inside = ThreadLocal<Boolean>()

    fun requireOutside() {
        check(inside.get() != true) { "Hosted packet writer must not reenter RustTier" }
    }

    fun <T> guarded(write: () -> T): T {
        requireOutside()
        inside.set(true)
        try {
            return write()
        } finally {
            inside.remove()
        }
    }
}
