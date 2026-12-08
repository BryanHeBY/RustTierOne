// Keep role, path and connection colors consistent across the Android pages.
package org.rusttier.android

import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp

internal val topologyChipShape = RoundedCornerShape(6.dp)
internal val topologyChipPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 8.dp, vertical = 3.dp)

internal enum class StatusTone { Neutral, Positive, Warning, Negative, Planet, Moon }

@Composable
internal fun StatusBadge(label: String, tone: StatusTone) {
    val colors = MaterialTheme.colorScheme
    val dark = colors.surface.luminance() < 0.5f
    val (background, foreground) = when (tone) {
        StatusTone.Neutral -> colors.surfaceVariant to colors.onSurfaceVariant
        StatusTone.Positive -> if (dark) Color(0xFF18382B) to Color(0xFFAFF1C9) else Color(0xFFDDF3E5) to Color(0xFF164831)
        StatusTone.Warning -> if (dark) Color(0xFF453515) to Color(0xFFFFDF9A) else Color(0xFFFFEDC7) to Color(0xFF5C3E00)
        StatusTone.Negative -> colors.errorContainer to colors.onErrorContainer
        StatusTone.Planet -> if (dark) Color(0xFF243755) to Color(0xFFBED7FF) else Color(0xFFDFEBFF) to Color(0xFF224778)
        StatusTone.Moon -> if (dark) Color(0xFF382C4B) to Color(0xFFE7CFFF) else Color(0xFFF0E4FC) to Color(0xFF57356F)
    }
    Surface(shape = topologyChipShape, color = background, contentColor = foreground) {
        Text(label, Modifier.padding(topologyChipPadding), style = MaterialTheme.typography.labelSmall)
    }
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
