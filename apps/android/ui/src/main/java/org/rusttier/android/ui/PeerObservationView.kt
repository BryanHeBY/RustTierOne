// Keep observation age and request acknowledgements visible without extra network polling.
package org.rusttier.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
internal fun ConnectionState.observePeerAge(supported: Boolean): PeerObservation {
    val sample = peerObservationAt(System.currentTimeMillis(), supported)
    var expired by remember(sample) { mutableStateOf(false) }
    LaunchedEffect(sample) {
        if (sample.current && sample.updatedAtMillis != null) {
            delay(sample.updatedAtMillis + PeerObservation.STALE_AFTER_MS - System.currentTimeMillis())
            expired = true
        }
    }
    return if (expired) sample.copy(status = PeerObservationStatus.Stale) else sample
}

@Composable
internal fun PeerObservationLabel(sample: PeerObservation) {
    val label = when (sample.status) {
        PeerObservationStatus.Disconnected -> R.string.rusttier_peers_disconnected
        PeerObservationStatus.Loading -> R.string.rusttier_peers_loading
        PeerObservationStatus.Unsupported -> R.string.rusttier_peers_unsupported
        PeerObservationStatus.Failed -> R.string.rusttier_peers_failed
        PeerObservationStatus.Empty -> R.string.rusttier_no_peers
        PeerObservationStatus.Observed -> R.string.rusttier_peers_observed
        PeerObservationStatus.Stale -> R.string.rusttier_peers_stale
    }
    val time = sample.updatedAtMillis?.let {
        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.MEDIUM).format(Date(it))
    }
    val title = stringResource(label)
    Text(
        if (time == null) title else stringResource(R.string.rusttier_peers_updated, title, time),
        color = if (sample.status == PeerObservationStatus.Failed) RustTierTheme.colorScheme.error
            else RustTierTheme.colorScheme.onSurfaceVariant,
        style = MaterialTheme.typography.bodySmall,
    )
}

@Composable
internal fun PeerIpRequests(
    host: RustTierHost,
    peer: Peer,
    active: List<ConnectionState>,
    enabled: Boolean,
) {
    if (!enabled) {
        Text(stringResource(R.string.rusttier_peer_ips_disabled), style = MaterialTheme.typography.bodySmall)
        return
    }
    val scope = rememberCoroutineScope()
    var requesting by remember(peer.id) { mutableStateOf(false) }
    var result by remember(peer.id) { mutableStateOf<Int?>(null) }
    suspend fun request(network: String) {
        if (requesting) return
        requesting = true
        result = null
        val accepted = try {
            host.submitPeerIpRequest(peer.id, network)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            false
        } finally {
            requesting = false
        }
        result = if (accepted) R.string.rusttier_peer_ips_queued else R.string.rusttier_peer_ips_failed
    }
    val single = active.singleOrNull()?.profileId
    LaunchedEffect(peer.id, single) {
        if (peer.networkIps.isEmpty() && single != null) request(single)
    }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        active.forEach { network ->
            network.profileId?.let { id ->
                val name = network.networkName?.takeIf(String::isNotBlank) ?: id
                TextButton(enabled = !requesting, onClick = { scope.launch { request(id) } }) {
                    Text(stringResource(R.string.rusttier_peer_ips_lookup_on, name))
                }
            }
        }
        result?.let {
            Text(
                stringResource(it),
                color = if (it == R.string.rusttier_peer_ips_failed) RustTierTheme.colorScheme.error
                    else RustTierTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
