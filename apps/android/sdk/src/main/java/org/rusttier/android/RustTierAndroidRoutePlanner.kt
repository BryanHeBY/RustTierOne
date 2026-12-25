package org.rusttier.android

import java.net.InetAddress

/** Plans route installation for an Android VPN whose signed routes were already admitted. */
object RustTierAndroidRoutePlanner {
    enum class Preference {
        /** Keep all directly connected physical LAN prefixes reachable outside the VPN. */
        PreferLocal,

        /** Pick the longest prefix and prefer the physical LAN when prefixes are equal. */
        LongestPrefixPreferLocalOnTie,
    }

    data class Prefix(val address: InetAddress, val length: Int)

    enum class ConflictReason {
        DuplicatePhysicalAddress,
        RustTierAddressInHostTransport,
        HostTransportAddressOnPhysicalLan,
    }

    data class AddressConflict(val address: Prefix, val reason: ConflictReason)

    data class RouteDecision(
        val offered: Prefix,
        val installed: List<Prefix>,
        val physicalRoutesWithPrecedence: List<Prefix>,
        val hostTransportRoutesWithPrecedence: List<Prefix>,
    )

    sealed interface Result {
        data class Planned(
            val addresses: List<Prefix>,
            val vpnRoutes: List<Prefix>,
            val physicalExclusions: List<Prefix>,
            val decisions: List<RouteDecision>,
            val connectedRoutesRequireExclusions: Boolean,
        ) : Result

        data class Conflict(val addresses: List<AddressConflict>) : Result
    }

    /**
     * Use numeric CIDRs from the signed offer and the currently selected physical network.
     * Physical addresses are the interface's assigned addresses, distinct from the physical routes selected by the host.
     * Host transport addresses reserve the host's own ranges inside the same VPN.
     *
     * Apply the returned routes and exclusions on the same Builder, then verify its live
     * route coverage for the same network and offer before acknowledging installation.
     * A plan only describes routing and carries no authority to admit routes or deliver packets.
     */
    @JvmStatic
    @JvmOverloads
    fun plan(
        assignedAddresses: Collection<String>,
        admittedRoutes: Collection<String>,
        physicalPreferredRoutes: Collection<String>,
        physicalAddresses: Collection<String>,
        hostTransportAddresses: Collection<String> = emptyList(),
        preference: Preference = Preference.LongestPrefixPreferLocalOnTie,
    ): Result {
        val assigned = parsePrefixes(assignedAddresses)
        val host = parsePrefixes(hostTransportAddresses)
        val local = networks(parsePrefixes(physicalPreferredRoutes))
        require(local.none { it.length == 0 }) { "A preferred physical route cannot be a default route" }
        val physicalPrefixes = parsePrefixes(physicalAddresses)
        val physical = physicalPrefixes.mapTo(linkedSetOf(), HostedPrefix::address)
        val physicalHosts = physicalPrefixes.map { prefix ->
            val bytes = prefix.address().address
            checkNotNull(HostedPrefix.fromAddress(bytes, bytes.size * 8))
        }.distinct()
        val hostNetworks = networks(host)
        val offered = networks(parsePrefixes(admittedRoutes))

        val conflicts = buildList {
            for (prefix in assigned) {
                val address = prefix.address()
                when {
                    address in physical -> add(AddressConflict(prefix.value(), ConflictReason.DuplicatePhysicalAddress))
                    hostNetworks.any { it.contains(address) } ->
                        add(AddressConflict(prefix.value(), ConflictReason.RustTierAddressInHostTransport))
                }
            }
            for (prefix in host) {
                val address = prefix.address()
                when {
                    address in physical -> add(AddressConflict(prefix.value(), ConflictReason.DuplicatePhysicalAddress))
                    local.any { it.contains(address) } ->
                        add(AddressConflict(prefix.value(), ConflictReason.HostTransportAddressOnPhysicalLan))
                }
            }
        }
        if (conflicts.isNotEmpty()) return Result.Conflict(conflicts.distinct())

        val connected = networks(assigned + host)
        val localHosts = physicalHosts.filter { hostPrefix ->
            (connected + offered).any { vpn ->
                vpn.overlaps(hostPrefix) &&
                    local.none { it.overlaps(hostPrefix) && it.overlaps(vpn) && physicalWins(it, vpn, preference) }
            }
        }
        val preferredLocal = (local + localHosts).distinct()
        val neededConnectedExclusions = connected.flatMap { vpn ->
            preferredLocal.filter { it.overlaps(vpn) && physicalWins(it, vpn, preference) }
                .map { if (it.length >= vpn.length) it else vpn }
        }
        val exclusions = (preferredLocal + neededConnectedExclusions).distinct()
        val decisions = offered.map { route ->
            val physicalWinners = exclusions.filter { it.overlaps(route) && physicalWins(it, route, preference) }
            val hostWinners = hostNetworks.filter { it.overlaps(route) }
            val installed = route.excluding(physicalWinners + hostWinners)
            RouteDecision(route.value(), installed.map { it.value() },
                physicalWinners.map { it.value() }, hostWinners.map { it.value() })
        }
        return Result.Planned(
            assigned.map { it.value() },
            decisions.flatMap(RouteDecision::installed).distinct(),
            exclusions.map { it.value() },
            decisions,
            neededConnectedExclusions.isNotEmpty(),
        )
    }

    private fun parsePrefixes(values: Collection<String>): List<HostedPrefix> = values.map { text ->
        val prefix = requireNotNull(HostedPrefix.parse(text)) { "Expected a numeric IP prefix" }
        require(':' !in text || prefix.address().address.size == 16) { "IPv4-mapped IPv6 prefixes are ambiguous" }
        prefix
    }.distinct()

    private fun networks(prefixes: List<HostedPrefix>) = prefixes.map(HostedPrefix::network).distinct()

    private fun physicalWins(physical: HostedPrefix, vpn: HostedPrefix, preference: Preference): Boolean =
        preference == Preference.PreferLocal || physical.length >= vpn.length

    private fun HostedPrefix.value() = Prefix(address(), length)
}
