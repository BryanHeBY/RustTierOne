// Track authenticated speed-test support for the current VPN session.
package org.rusttier.android

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject

internal data class SpeedSupportTarget(val peer: String, val network: String)

internal enum class SpeedSupport {
    Checking, Unconfirmed, Unauthorized, Peer, Moon;

    fun supports(moon: Boolean): Boolean = this == Moon || (!moon && this == Peer)
    fun canAttempt(moon: Boolean): Boolean = supports(moon) || (moon && this == Unconfirmed)
}

internal object PeerSpeedCapabilities {
    private data class Probe(val target: SpeedSupportTarget, val token: String)

    private val state = MutableStateFlow<Map<SpeedSupportTarget, SpeedSupport>>(emptyMap())
    val view = state.asStateFlow()
    private var pending: Probe? = null

    fun supports(target: SpeedSupportTarget, moon: Boolean): Boolean =
        state.value[target]?.supports(moon) == true

    fun canAttempt(target: SpeedSupportTarget, moon: Boolean): Boolean =
        state.value[target]?.canAttempt(moon) == true

    fun check(target: SpeedSupportTarget, repeat: Boolean = false, context: android.content.Context? = null) {
        if (pending?.target == target || (!repeat && supports(target, moon = false))) return
        pending?.let { state.value = state.value - it.target }
        val probe = Probe(target, UUID.randomUUID().toString())
        pending = probe
        state.value = state.value + (target to SpeedSupport.Checking)
        val request = JSONObject().put("peer", target.peer).put("network", target.network).put("token", probe.token)
        if (!AppBackend.checkPeerSpeedSupport(context, request.toString())) {
            complete(probe, SpeedSupport.Unconfirmed)
        }
    }

    fun cancel(target: SpeedSupportTarget) {
        if (pending?.target != target) return
        pending = null
        state.value = state.value - target
        AppBackend.cancelPeerSpeedSupport()
    }

    fun receive(value: JSONObject) {
        val probe = pending?.takeIf { it.token == value.optString("token") } ?: return
        val support = when {
            value.optString("error") == "unauthorized" -> SpeedSupport.Unauthorized
            !value.optBoolean("supported") -> SpeedSupport.Unconfirmed
            value.optBoolean("moonEndpoint") -> SpeedSupport.Moon
            else -> SpeedSupport.Peer
        }
        complete(probe, support)
    }

    fun reset() {
        pending = null
        state.value = emptyMap()
    }

    private fun complete(probe: Probe, support: SpeedSupport) {
        pending = null
        state.value = state.value + (probe.target to support)
    }
}

@Composable
internal fun observeSpeedSupport(target: SpeedSupportTarget?): SpeedSupport? {
    val context = LocalContext.current
    val support by PeerSpeedCapabilities.view.collectAsState()
    DisposableEffect(target) {
        target?.let { PeerSpeedCapabilities.check(it, context = context) }
        onDispose { target?.let(PeerSpeedCapabilities::cancel) }
    }
    return target?.let(support::get)
}

@Composable
internal fun SpeedSupportStatus(
    target: SpeedSupportTarget?, support: SpeedSupport?, moon: Boolean,
    missingNetwork: Int = R.string.peer_speed_no_authorization,
) {
    val context = LocalContext.current
    val resource = when {
        target == null -> missingNetwork
        support == SpeedSupport.Unauthorized -> R.string.peer_speed_no_authorization
        support == SpeedSupport.Checking -> R.string.peer_speed_support_checking
        support?.supports(moon) == true -> R.string.peer_speed_support_confirmed
        support == SpeedSupport.Peer -> R.string.moon_speed_support_missing
        moon && support == SpeedSupport.Unconfirmed -> R.string.moon_speed_check_exact
        support == SpeedSupport.Unconfirmed -> R.string.peer_speed_support_unconfirmed
        else -> R.string.peer_speed_support_unknown
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(resource), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (target != null && support != SpeedSupport.Checking) {
            TextButton(onClick = { PeerSpeedCapabilities.check(target, repeat = true, context = context) }) {
                Text(stringResource(R.string.peer_speed_support_retry))
            }
        }
    }
}
