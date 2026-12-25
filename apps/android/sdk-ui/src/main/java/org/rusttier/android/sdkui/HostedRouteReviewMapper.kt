// Maps RustTierAndroidRoutePlanner results into :ui's RouteReviewState for native dialog rendering.
package org.rusttier.android.sdkui

import org.rusttier.android.RustTierAndroidRoutePlanner
import org.rusttier.android.ui.RouteReviewRoute
import org.rusttier.android.ui.RouteReviewState

object HostedRouteReviewMapper {
    fun fromPlan(
        networkId: String,
        result: RustTierAndroidRoutePlanner.Result,
        networkName: String? = null,
        revision: Long? = null,
        managedViaByDestination: Map<String, String> = emptyMap(),
        warnings: List<String> = emptyList(),
        error: String? = null,
        busy: Boolean = false,
    ): RouteReviewState = when (result) {
        is RustTierAndroidRoutePlanner.Result.Planned -> RouteReviewState(
            networkId = networkId,
            networkName = networkName,
            revision = revision,
            addresses = result.addresses.map(::formatPrefix),
            routes = result.decisions.map { decision ->
                val offered = formatPrefix(decision.offered)
                RouteReviewRoute(
                    offeredPrefix = offered,
                    installedPrefixes = decision.installed.map(::formatPrefix),
                    via = managedViaByDestination[offered],
                    physicalOverrides = decision.physicalRoutesWithPrecedence.map(::formatPrefix),
                    hostOverrides = decision.hostTransportRoutesWithPrecedence.map(::formatPrefix),
                )
            },
            physicalExclusions = result.physicalExclusions.map(::formatPrefix),
            warnings = warnings,
            busy = busy,
            error = error,
        )
        is RustTierAndroidRoutePlanner.Result.Conflict -> RouteReviewState(
            networkId = networkId,
            networkName = networkName,
            revision = revision,
            conflicts = result.addresses.map { conflict ->
                "${formatPrefix(conflict.address)} · ${describeConflict(conflict.reason)}"
            },
            warnings = warnings,
            busy = busy,
            error = error,
        )
    }

    private fun formatPrefix(prefix: RustTierAndroidRoutePlanner.Prefix): String =
        "${prefix.address.hostAddress}/${prefix.length}"

    private fun describeConflict(reason: RustTierAndroidRoutePlanner.ConflictReason): String = when (reason) {
        RustTierAndroidRoutePlanner.ConflictReason.DuplicatePhysicalAddress ->
            "duplicates a physical interface address"
        RustTierAndroidRoutePlanner.ConflictReason.RustTierAddressInHostTransport ->
            "overlaps the host transport address range"
        RustTierAndroidRoutePlanner.ConflictReason.HostTransportAddressOnPhysicalLan ->
            "host transport address overlaps the physical LAN"
    }
}
