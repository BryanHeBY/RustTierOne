// Peer snapshots have their own lifecycle, independent of TUN and Moon readiness.
package org.rusttier.android.ui

enum class PeerObservationStatus {
    Disconnected, Loading, Unsupported, Failed, Empty, Observed, Stale,
}

/** Only successful reads advance [updatedAtMillis] (Unix time in milliseconds). */
data class PeerObservation(
    val status: PeerObservationStatus,
    val updatedAtMillis: Long? = null,
    val supportsIpRequest: Boolean = true,
    val supportsSpeedTest: Boolean = true,
) {
    val current: Boolean get() = status == PeerObservationStatus.Empty || status == PeerObservationStatus.Observed

    // Standard publishes every 2 s and KSU polls every 1.5 s. Allow several
    // missed samples, but never leave a dead or suspended source looking live.
    fun at(nowMillis: Long): PeerObservation {
        val updated = updatedAtMillis ?: return this
        return if (current && nowMillis - updated !in 0L until STALE_AFTER_MS) {
            copy(status = PeerObservationStatus.Stale)
        } else this
    }

    companion object {
        const val STALE_AFTER_MS = 10_000L

        fun success(peers: List<Peer>, nowMillis: Long = System.currentTimeMillis()) = PeerObservation(
            if (peers.isEmpty()) PeerObservationStatus.Empty else PeerObservationStatus.Observed,
            nowMillis,
        )
    }
}

/** Hosts using the original peersObserved field can keep supplying snapshots
 * without timestamps. A missing snapshot is never a confirmed empty result. */
fun ConnectionState.peerObservationAt(
    nowMillis: Long,
    supported: Boolean = true,
): PeerObservation {
    if (!supported) return PeerObservation(PeerObservationStatus.Unsupported)
    peerObservation?.let { return it.at(nowMillis) }
    val status = when {
        peersObserved && peers.isEmpty() -> PeerObservationStatus.Empty
        peersObserved -> PeerObservationStatus.Observed
        selectedProfiles.isEmpty() && !online -> PeerObservationStatus.Disconnected
        else -> PeerObservationStatus.Loading
    }
    return PeerObservation(status)
}

/** Local capability and network eligibility gate actions before any handshake.
 * A Moon in the peer list uses the ordinary path, not a fixed Moon endpoint. */
enum class PeerSpeedAvailability { Available, Unsupported, NoNetwork, Planet, NotCurrent }

fun Peer.speedAvailability(
    capabilities: RustTierHostCapabilities,
    observation: PeerObservation,
    networks: List<ConnectionState>,
): PeerSpeedAvailability = when {
    role.equals("planet", true) -> PeerSpeedAvailability.Planet
    !capabilities.supportsPeerSpeedTest || !observation.supportsSpeedTest -> PeerSpeedAvailability.Unsupported
    !observation.current -> PeerSpeedAvailability.NotCurrent
    networks.isEmpty() -> PeerSpeedAvailability.NoNetwork
    else -> PeerSpeedAvailability.Available
}
