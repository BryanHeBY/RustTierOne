package org.rusttier.android

import android.content.ClipData
import android.content.ClipboardManager
import android.os.Build
import android.widget.Toast
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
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

@Composable
internal fun NetworkIdValue(id: String, style: TextStyle = MaterialTheme.typography.bodySmall) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        SelectableValue(id, Modifier.weight(1f, fill = false), fontFamily = FontFamily.Monospace,
            style = style)
        IconButton(onClick = rememberRawValueCopy(R.string.network_id, id)) {
            Icon(painterResource(R.drawable.ic_copy_value), stringResource(R.string.copy_network_id),
                Modifier.size(18.dp))
        }
    }
}
