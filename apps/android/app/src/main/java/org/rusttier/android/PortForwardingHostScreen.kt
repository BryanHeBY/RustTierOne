// App-level wrapper wiring AppBackend to :ui's PortForwardingScreen.
package org.rusttier.android

import androidx.activity.compose.BackHandler
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardingScreen

@Composable
internal fun PortForwardingHostScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val summary by AppBackend.portForwardingSummaryFlow(context).collectAsState()
    var loading by remember { mutableStateOf(true) }
    var saving by remember { mutableStateOf(false) }

    val saveFailedText = stringResource(org.rusttier.android.ui.R.string.rusttier_pf_save_failed)

    BackHandler(onBack = onBack)

    LaunchedEffect(Unit) {
        try {
            AppBackend.loadPortForwardingSummary(context)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Live summary flow already carries the error state when available.
        } finally {
            loading = false
        }
    }

    val saveAction: (PortForwardConfig) -> Unit = { next ->
        if (!saving && !loading) {
            saving = true
            scope.launch {
                val result = AppBackend.savePortForwardingConfig(context, next)
                saving = false
                result.onFailure { error ->
                    val detail = error.message?.takeIf(String::isNotBlank)
                    snackbarHostState.showSnackbar(
                        if (detail != null) "$saveFailedText: $detail" else saveFailedText,
                    )
                }
            }
        }
    }

    PortForwardingScreen(
        summary = summary,
        loading = loading,
        saving = saving,
        onSaveConfig = saveAction,
        onBack = onBack,
        snackbarHostState = snackbarHostState,
    )
}
