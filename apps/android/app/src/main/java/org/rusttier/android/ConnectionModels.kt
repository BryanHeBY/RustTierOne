// Shared connection and peer snapshot models across Android backends.
package org.rusttier.android

internal data class ConnectionState(
    val profileId: String? = null,
    val status: String = "DISCONNECTED",
    val nodeId: String? = null,
    val interfaceReady: Boolean = false,
    val online: Boolean = false,
    val hasConnected: Boolean = false,
    val selectionGeneration: Long = 0,
    val networkName: String? = null,
    val authUrl: String? = null,
    val hostedOidcRequired: Boolean = false,
    val error: String? = null,
    val addresses: List<String> = emptyList(),
    val peersObserved: Boolean = false,
    val peers: List<Peer> = emptyList(),
    val selectedProfiles: Set<String> = emptySet(),
    val profiles: Map<String, ConnectionState> = emptyMap(),
)

// Native readiness and root connectivity arrive independently. Retain the first
// usable state only while the profile stays selected in this VPN session.
internal fun ConnectionState.withConnectionHistory(previous: ConnectionState): ConnectionState {
    val updatedProfiles = profiles.mapValues { (id, profile) ->
        profile.copy(hasConnected = previous.profiles[id]?.hasConnected == true ||
            (profile.status == "OK" && profile.interfaceReady && profile.online))
    }
    return copy(
        hasConnected = updatedProfiles[profileId]?.hasConnected == true,
        profiles = updatedProfiles,
    )
}

internal fun ConnectionState.acceptsSnapshot(snapshot: ConnectionState): Boolean =
    selectionGeneration == snapshot.selectionGeneration && selectedProfiles == snapshot.selectedProfiles

// Called when the queued callback runs on main, not when it is posted:
// the same native session may still be registered during teardown.
internal fun acceptsLiveVpnCallback(sourceId: Long, activeId: Long?, stopping: Boolean): Boolean =
    sourceId == activeId && !stopping

internal data class PeerIp(val networkId: String, val address: String)

internal data class Peer(
    val id: String, val name: String?, val role: String, val direct: Boolean, val latency: Int?,
    val networkIps: List<PeerIp>,
    val speedTestNetworks: List<String>,
)

// Keep unvalidated LAN access available when no usable internet link is present.
internal fun underlayRank(transport: Int, validated: Boolean, captive: Boolean): Int =
    transport + when {
        captive -> -10
        validated -> 10
        else -> 0
    }
