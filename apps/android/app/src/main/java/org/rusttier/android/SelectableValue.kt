package org.rusttier.android

import android.content.ClipData
import android.content.ClipboardManager
import android.os.Build
import android.widget.Toast
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

// A fresh selection scope per value: selecting one identifier cannot copy adjacent labels or buttons.
@Composable
internal fun SelectableValue(
    text: String, modifier: Modifier = Modifier, color: Color = Color.Unspecified,
    fontFamily: FontFamily? = null, style: TextStyle = LocalTextStyle.current,
    maxLines: Int = Int.MAX_VALUE, overflow: TextOverflow = TextOverflow.Clip,
    textAlign: TextAlign? = null,
) {
    SelectionContainer(modifier) {
        Text(text, color = color, fontFamily = fontFamily, style = style,
            maxLines = maxLines, overflow = overflow, textAlign = textAlign)
    }
}

@Composable
internal fun rememberRawValueCopy(@StringRes label: Int, value: String): () -> Unit {
    val context = LocalContext.current
    val clipboardLabel = stringResource(label)
    val copied = stringResource(R.string.value_copied_to_clipboard)
    return remember(context, clipboardLabel, copied, value) {
        {
            context.getSystemService(ClipboardManager::class.java)
                .setPrimaryClip(ClipData.newPlainText(clipboardLabel, value))
            // Android 13+ already shows its own visible clipboard confirmation.
            if (Build.VERSION.SDK_INT < 33) Toast.makeText(context, copied, Toast.LENGTH_SHORT).show()
        }
    }
}

internal enum class TopologyValueKind { Identifier, NetworkName, Address }

@Composable
internal fun TopologyValueChip(
    value: String, kind: TopologyValueKind, modifier: Modifier = Modifier,
    style: TextStyle = MaterialTheme.typography.bodySmall, singleLine: Boolean = false,
    moreAddresses: Boolean = false, onClick: (() -> Unit)? = null,
) {
    val colors = MaterialTheme.colorScheme
    val (background, foreground) = when (kind) {
        TopologyValueKind.Identifier -> colors.surfaceVariant to colors.onSurfaceVariant
        TopologyValueKind.NetworkName -> colors.primaryContainer to colors.onPrimaryContainer
        TopologyValueKind.Address -> colors.secondaryContainer to colors.onSecondaryContainer
    }
    val content: @Composable () -> Unit = {
        Row(Modifier.padding(topologyChipPadding), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            SelectableValue(value, Modifier.weight(1f, fill = false),
                fontFamily = if (kind == TopologyValueKind.NetworkName) null else FontFamily.Monospace,
                style = style, maxLines = if (singleLine) 1 else Int.MAX_VALUE,
                overflow = if (singleLine) TextOverflow.Ellipsis else TextOverflow.Clip)
            if (moreAddresses) Text("⋯", style = MaterialTheme.typography.bodySmall)
        }
    }
    if (onClick == null) {
        Surface(modifier, shape = topologyChipShape, color = background, contentColor = foreground, content = content)
    } else {
        Surface(onClick, modifier, shape = topologyChipShape, color = background,
            contentColor = foreground, content = content)
    }
}

@Composable
internal fun NetworkIdValue(id: String, style: TextStyle = MaterialTheme.typography.bodySmall) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        TopologyValueChip(id, TopologyValueKind.Identifier, Modifier.weight(1f, fill = false), style = style)
        IconButton(onClick = rememberRawValueCopy(R.string.network_id, id)) {
            Icon(painterResource(R.drawable.ic_copy_value), stringResource(R.string.copy_network_id),
                Modifier.size(18.dp))
        }
    }
}
