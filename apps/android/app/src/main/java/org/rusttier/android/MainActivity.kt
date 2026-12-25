// Thin standalone Activity hosting :ui's RustTierAppScreen over the selected flavor backend.
package org.rusttier.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import org.rusttier.android.ui.RustTierAppScreen
import org.rusttier.android.ui.RustTierAppearance
import org.rusttier.android.ui.RustTierTheme

class MainActivity : ComponentActivity() {
    private var visible = false
    private var peerPage = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val host = AppBackend.host(this)
        enableEdgeToEdge()
        setContent {
            var appearance by remember { mutableStateOf(RustTierAppearance.load(this)) }
            val dark = appearance == RustTierAppearance.Dark ||
                (appearance == RustTierAppearance.System && isSystemInDarkTheme())
            LaunchedEffect(dark) {
                val bars = if (dark) SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                else SystemBarStyle.light(android.graphics.Color.TRANSPARENT, 0x8019191B.toInt())
                enableEdgeToEdge(statusBarStyle = bars, navigationBarStyle = bars)
            }
            RustTierTheme(darkTheme = dark) {
                RustTierAppScreen(
                    host = host,
                    title = stringResource(R.string.app_name),
                    appearance = appearance,
                    onAppearanceChange = { choice ->
                        choice.save(this)
                        appearance = choice
                    },
                    onPeerPageChanged = { showPeers ->
                        peerPage = showPeers
                        host.onForegroundChanged(visible, peerPage)
                    },
                    settingsHeader = AppBackend.settingsHeaderProvider(this),
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        visible = true
        AppBackend.host(this).onForegroundChanged(true, peerPage)
    }

    override fun onStop() {
        visible = false
        AppBackend.host(this).onForegroundChanged(false, false)
        super.onStop()
    }
}
