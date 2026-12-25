// Clipboard helper marking copied identifiers and diagnostics as sensitive on Android.
package org.rusttier.android.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle

internal fun copySensitiveText(context: Context, label: String, text: String) {
    val clip = ClipData.newPlainText(label, text)
    val sensitiveKey = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        ClipDescription.EXTRA_IS_SENSITIVE
    } else {
        "android.content.extra.IS_SENSITIVE"
    }
    clip.description.extras = (clip.description.extras ?: PersistableBundle()).apply {
        putBoolean(sensitiveKey, true)
    }
    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
}
