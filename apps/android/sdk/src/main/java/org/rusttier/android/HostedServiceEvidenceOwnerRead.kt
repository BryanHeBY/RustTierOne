package org.rusttier.android

import java.util.concurrent.atomic.AtomicBoolean

/**
 * Compatibility fence for the read-only JNI group on one confirmed hosted owner.
 * A missing member of the group disables the entire view for this installation.
 */
internal class HostedServiceEvidenceOwnerRead(private val isCurrent: () -> Boolean) {
    private val missingNativeQuery = AtomicBoolean()

    fun ownerCurrent(): Boolean = runCatching(isCurrent).getOrDefault(false)

    fun scope(query: () -> Int): HostedServiceScope {
        val observed = read(query)
        if (!ownerCurrent()) return HostedServiceScope.Unverified
        return when (observed) {
            1 -> HostedServiceScope.Current
            2 -> HostedServiceScope.DebugSafetyUnconfirmed
            null -> HostedServiceScope.Unavailable
            else -> HostedServiceScope.Unverified
        }
    }

    /** The network mapping owns its relay. Both native codes confirm the same live TUN. */
    fun networkMappingScope(query: () -> Int): HostedServiceScope = when (val checked = scope(query)) {
        HostedServiceScope.DebugSafetyUnconfirmed -> HostedServiceScope.Current
        else -> checked
    }

    fun <T> read(query: () -> T): T? {
        if (missingNativeQuery.get() || !ownerCurrent()) return null
        val value = runCatching(query).getOrElse { failure ->
            if (failure is UnsatisfiedLinkError) missingNativeQuery.set(true)
            return null
        }
        return value.takeIf { !missingNativeQuery.get() && ownerCurrent() }
    }
}
