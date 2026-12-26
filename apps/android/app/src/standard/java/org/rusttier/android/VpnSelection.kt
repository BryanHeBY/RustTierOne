package org.rusttier.android

import org.rusttier.android.ui.ConnectionState

/** Publish a selection only once Android accepted its service intent. */
internal fun dispatchVpnSelection(
    previous: ConnectionState,
    ids: Set<String>,
    generation: Long,
    failure: String,
    dispatch: () -> Boolean,
): ConnectionState {
    val accepted = try {
        dispatch()
    } catch (_: Exception) {
        false
    }
    if (!accepted) {
        return previous.copy(
            status = if (previous.selectedProfiles.isEmpty()) "ERROR" else previous.status,
            error = failure,
        )
    }
    if (ids.isEmpty()) {
        return ConnectionState(
            status = "DISCONNECTING",
            nodeId = previous.nodeId,
            selectionGeneration = generation,
        )
    }
    val profiles = ids.associateWith { id ->
        previous.profiles[id] ?: ConnectionState(id, "CONNECTING", nodeId = previous.nodeId)
    }
    val primary = profiles.values.firstOrNull { it.interfaceReady } ?: profiles.values.first()
    return primary.copy(
        nodeId = previous.nodeId,
        selectedProfiles = ids.toSet(),
        selectionGeneration = generation,
        profiles = profiles,
        peersObserved = previous.peersObserved,
        peerObservation = previous.peerObservation,
        peers = previous.peers,
        addresses = profiles.values.flatMap { it.addresses },
    )
}

internal fun ConnectionState.acceptsVpnStart(generation: Long, ids: Set<String>): Boolean =
    generation != 0L && generation == selectionGeneration && ids.isNotEmpty() && ids == selectedProfiles

internal fun ConnectionState.failedVpnStart(generation: Long, message: String) = ConnectionState(
    status = "ERROR",
    nodeId = nodeId,
    selectionGeneration = generation,
    error = message,
)

/** A network may have authorization before its address has been installed. */
internal fun ConnectionState.withVerifiedVpnInterface(): ConnectionState {
    val verified = profiles.mapValues { (_, profile) ->
        profile.copy(
            interfaceReady = interfaceReady && profile.interfaceReady &&
                profile.status == "OK" && profile.addresses.isNotEmpty(),
        )
    }
    return copy(interfaceReady = interfaceReady && verified.values.any { it.interfaceReady }, profiles = verified)
}
