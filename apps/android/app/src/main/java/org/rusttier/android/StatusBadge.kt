// Keep role, path and connection colors consistent across the Android pages.
package org.rusttier.android

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource

internal typealias StatusTone = org.rusttier.android.ui.StatusTone

@Composable
internal fun StatusBadge(label: String, tone: StatusTone) {
    org.rusttier.android.ui.StatusBadge(label = label, tone = tone)
}

@Composable
internal fun ConnectionBadge(state: ConnectionState) {
    val tone = when (statusLabel(state)) {
        R.string.connected -> StatusTone.Positive
        R.string.disconnected -> StatusTone.Neutral
        R.string.connection_error, R.string.access_denied, R.string.client_too_old, R.string.network_not_found -> StatusTone.Negative
        else -> StatusTone.Warning
    }
    StatusBadge(stringResource(statusLabel(state)), tone)
}
