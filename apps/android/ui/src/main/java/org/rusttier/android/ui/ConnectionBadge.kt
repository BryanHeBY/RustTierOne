// Connection status label and badge backed by RustTierTheme.
package org.rusttier.android.ui

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource

@StringRes
fun statusLabel(
    live: ConnectionState,
    copyStyle: RustTierCopyStyle = RustTierCopyStyle.Vpn,
): Int = when (live.status) {
    "CONNECTING", "REQUESTING_CONFIGURATION" -> R.string.rusttier_connecting
    "DISCONNECTING" -> R.string.rusttier_disconnecting
    "ACCESS_DENIED" -> R.string.rusttier_access_denied
    "NOT_FOUND" -> R.string.rusttier_network_not_found
    "AUTHENTICATION_REQUIRED" -> R.string.rusttier_authentication_required
    "CLIENT_TOO_OLD" -> R.string.rusttier_client_too_old
    "PORT_ERROR", "ERROR" -> when (copyStyle) {
        RustTierCopyStyle.Daemon -> R.string.rusttier_connection_error_daemon
        RustTierCopyStyle.Vpn, RustTierCopyStyle.Hosted -> R.string.rusttier_connection_error_vpn
    }
    "OK" -> when {
        !live.online && !live.hasConnected -> R.string.rusttier_connecting
        !live.interfaceReady -> R.string.rusttier_authorized
        !live.online -> R.string.rusttier_overlay_offline
        else -> R.string.rusttier_connected
    }
    "DISCONNECTED" -> R.string.rusttier_disconnected
    else -> R.string.rusttier_status_unknown
}

@Composable
fun ConnectionBadge(
    state: ConnectionState,
    modifier: Modifier = Modifier,
    copyStyle: RustTierCopyStyle = RustTierCopyStyle.Vpn,
) {
    val labelRes = statusLabel(state, copyStyle)
    val tone = when (labelRes) {
        R.string.rusttier_connected -> StatusTone.Positive
        R.string.rusttier_disconnected -> StatusTone.Neutral
        R.string.rusttier_connection_error_vpn,
        R.string.rusttier_connection_error_daemon,
        R.string.rusttier_access_denied,
        R.string.rusttier_client_too_old,
        R.string.rusttier_network_not_found,
        -> StatusTone.Negative
        else -> StatusTone.Warning
    }
    StatusBadge(label = stringResource(labelRes), tone = tone, modifier = modifier)
}
