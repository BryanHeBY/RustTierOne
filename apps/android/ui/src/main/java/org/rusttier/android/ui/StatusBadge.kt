// Shared semantic status badge powered by RustTierTheme.
package org.rusttier.android.ui

import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

enum class StatusTone { Neutral, Positive, Warning, Negative, Planet, Moon }

@Composable
fun StatusBadge(
    label: String,
    tone: StatusTone,
    modifier: Modifier = Modifier,
) {
    val scheme = RustTierTheme.colorScheme
    val extended = RustTierTheme.colors
    val (background, foreground) = when (tone) {
        StatusTone.Neutral -> scheme.surfaceVariant to scheme.onSurfaceVariant
        StatusTone.Positive -> extended.positiveContainer to extended.onPositiveContainer
        StatusTone.Warning -> extended.warningContainer to extended.onWarningContainer
        StatusTone.Negative -> scheme.errorContainer to scheme.onErrorContainer
        StatusTone.Planet -> extended.planetContainer to extended.onPlanetContainer
        StatusTone.Moon -> extended.moonContainer to extended.onMoonContainer
    }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(6.dp),
        color = background,
        contentColor = foreground,
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            style = MaterialTheme.typography.labelSmall,
        )
    }
}

@Composable
fun PeerNameBadge(
    name: String,
    modifier: Modifier = Modifier,
) {
    val extended = RustTierTheme.colors
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(6.dp),
        color = extended.peerNameChipContainer,
        contentColor = extended.onPeerNameChipContainer,
    ) {
        Text(
            text = name,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            style = MaterialTheme.typography.labelMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
