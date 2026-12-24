// Filter out DNS- or search-domain-only LinkProperties churn before refreshing sockets.
package org.rusttier.android

import android.net.LinkProperties
import android.os.Build

internal data class LinkPropertiesFingerprint(
    val interfaceName: String?,
    val addresses: List<String>,
    val gatewayRoutes: List<String>,
    val mtu: Int,
)

internal fun shouldRefreshForLinkProperties(
    previous: LinkPropertiesFingerprint?,
    next: LinkPropertiesFingerprint,
): Boolean = previous == null || previous != next

internal fun LinkProperties.toFingerprint(): LinkPropertiesFingerprint = LinkPropertiesFingerprint(
    interfaceName = interfaceName,
    addresses = linkAddresses
        .map { "${it.address.hostAddress?.substringBefore('%').orEmpty()}/${it.prefixLength}" }
        .sorted(),
    gatewayRoutes = routes
        .filter { it.gateway != null }
        .map { route ->
            val dst = "${route.destination.address.hostAddress?.substringBefore('%').orEmpty()}/${route.destination.prefixLength}"
            val gw = route.gateway?.hostAddress?.substringBefore('%').orEmpty()
            "$dst->$gw"
        }
        .sorted(),
    mtu = if (Build.VERSION.SDK_INT >= 29) mtu else 0,
)
