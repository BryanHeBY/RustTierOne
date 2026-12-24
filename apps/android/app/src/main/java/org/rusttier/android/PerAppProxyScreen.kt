// App-level wrapper wiring AppBackend and InstalledAppsRepository to :ui's PerAppPickerScreen.
package org.rusttier.android

import androidx.activity.compose.BackHandler
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.rusttier.android.perapp.InstalledAppsRepository
import org.rusttier.android.perapp.PerAppPickerState
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.perapp.PerAppSelection
import org.rusttier.android.ui.PerAppPickerNotice
import org.rusttier.android.ui.PerAppPickerScreen
import org.rusttier.android.ui.drawableToImageBitmap
import org.rusttier.android.ui.perAppPolicySummary

internal data class PerAppRuntimeSummary(
    val policy: PerAppPolicy = PerAppPolicy(),
    val supported: Boolean = true,
    val enforced: Boolean = false,
    val liveAppliesImmediately: Boolean = false,
    val resolvedPackages: Int = 0,
    val unresolvedPackages: List<String> = emptyList(),
    val sharedUidPackages: List<String> = emptyList(),
    val ruleCount: Int = 0,
    val lastError: String? = null,
)

@Composable
internal fun perAppSummarySubtitle(summary: PerAppRuntimeSummary): String =
    perAppPolicySummary(policy = summary.policy, supported = summary.supported)

@Composable
internal fun PerAppProxyScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val catalog = remember(context) { InstalledAppsRepository(context.applicationContext) }
    val iconCache = remember { mutableMapOf<String, ImageBitmap?>() }

    var state by remember { mutableStateOf(PerAppPickerState(loading = true)) }
    var summary by remember { mutableStateOf(PerAppRuntimeSummary()) }
    var installedPackages by remember { mutableStateOf<Set<String>>(emptySet()) }
    var saving by remember { mutableStateOf(false) }

    val saveFailedText = stringResource(org.rusttier.android.ui.R.string.rusttier_perapp_save_failed)

    BackHandler(onBack = onBack)

    LaunchedEffect(Unit) {
        try {
            val loadedSummary = AppBackend.loadPerAppSummary(context)
            val apps = catalog.loadApps()
            val census = catalog.installedPackageNames()
            summary = loadedSummary
            installedPackages = census
            val pruned = PerAppSelection.pruneUninstalled(loadedSummary.policy.packages, census)
            state = PerAppPickerState(
                loading = false,
                selectionMode = loadedSummary.policy.toUiSelectionMode(),
                selected = pruned,
                includeRoot = loadedSummary.policy.includeRoot,
                allUsers = loadedSummary.policy.allUsers,
                apps = apps,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            summary = summary.copy(lastError = error.message ?: error.javaClass.simpleName)
            state = state.copy(loading = false)
        }
    }

    val saveAction: () -> Unit = {
        if (!saving && !state.loading) {
            saving = true
            scope.launch {
                val targetPolicy = state.toPolicy()
                val result = AppBackend.savePerAppPolicy(context, targetPolicy)
                saving = false
                result.onSuccess { updated ->
                    summary = updated
                    onBack()
                }.onFailure { error ->
                    val detail = error.message?.takeIf(String::isNotBlank)
                    snackbarHostState.showSnackbar(
                        if (detail != null) "$saveFailedText: $detail" else saveFailedText,
                    )
                }
            }
        }
    }

    PerAppPickerScreen(
        state = state,
        installedPackages = installedPackages,
        onStateChange = { state = it },
        onSave = saveAction,
        onBack = onBack,
        loadIcon = { pkg ->
            if (iconCache.containsKey(pkg)) {
                iconCache[pkg]
            } else {
                val drawable = catalog.loadIcon(pkg)
                val bitmap = drawable?.let {
                    withContext(Dispatchers.Default) {
                        runCatching { drawableToImageBitmap(it) }.getOrNull()
                    }
                }
                iconCache[pkg] = bitmap
                bitmap
            }
        },
        notice = PerAppPickerNotice(
            supported = summary.supported,
            liveAppliesImmediately = summary.liveAppliesImmediately,
            showIncludeRootOption = BuildConfig.RUSTTIER_KSU_DAEMON,
            unresolvedPackages = summary.unresolvedPackages,
            sharedUidPackages = summary.sharedUidPackages,
            lastError = summary.lastError,
        ),
        saving = saving,
        snackbarHostState = snackbarHostState,
    )
}
