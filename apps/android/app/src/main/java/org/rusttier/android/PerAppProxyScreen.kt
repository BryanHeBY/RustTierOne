// Unified Per-App Proxy screen matching meowz-android's UX in RustTier's Material 3 theme.
package org.rusttier.android

import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.rusttier.android.perapp.AppBulkAction
import org.rusttier.android.perapp.InstalledApp
import org.rusttier.android.perapp.InstalledAppsRepository
import org.rusttier.android.perapp.PerAppListCodec
import org.rusttier.android.perapp.PerAppMode
import org.rusttier.android.perapp.PerAppPickerState
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.perapp.PerAppSelection
import org.rusttier.android.perapp.PerAppSelectionMode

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
internal fun perAppSummarySubtitle(summary: PerAppRuntimeSummary): String {
    if (!summary.supported) return stringResource(R.string.perapp_unsupported)
    return when {
        summary.policy.mode == PerAppMode.All || summary.policy.packages.isEmpty() ->
            stringResource(R.string.perapp_summary_all)
        summary.policy.mode == PerAppMode.Allow ->
            pluralStringResource(
                R.plurals.perapp_summary_proxy,
                summary.policy.packages.size,
                summary.policy.packages.size,
            )
        else ->
            pluralStringResource(
                R.plurals.perapp_summary_bypass,
                summary.policy.packages.size,
                summary.policy.packages.size,
            )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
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
    var menuOpen by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }

    val saveFailedText = stringResource(R.string.perapp_save_failed)
    val importedFormat = stringResource(R.string.perapp_imported)
    val importInvalidText = stringResource(R.string.perapp_import_invalid)
    val unsupportedText = stringResource(R.string.perapp_unsupported)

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

    val editing = !state.loading && !saving && summary.supported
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

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.perapp_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            painter = painterResource(R.drawable.ic_back_networks),
                            contentDescription = stringResource(R.string.perapp_back),
                        )
                    }
                },
                actions = {
                    Box {
                        IconButton(
                            onClick = { menuOpen = true },
                            enabled = editing,
                        ) {
                            Icon(
                                painter = painterResource(R.drawable.ic_more_vert),
                                contentDescription = stringResource(R.string.perapp_more_options),
                            )
                        }
                        DropdownMenu(
                            expanded = menuOpen && editing,
                            onDismissRequest = { menuOpen = false },
                        ) {
                            val visible = state.visibleApps
                            val deselect = state.shouldOfferDeselectAll
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        stringResource(
                                            if (deselect) R.string.perapp_deselect_all
                                            else R.string.perapp_select_all,
                                        ),
                                    )
                                },
                                enabled = deselect || state.hasVisibleThirdParty,
                                onClick = {
                                    menuOpen = false
                                    val action = if (deselect) {
                                        AppBulkAction.DeselectVisible
                                    } else {
                                        AppBulkAction.SelectVisibleThirdParty
                                    }
                                    state = state.copy(
                                        selected = PerAppSelection.applyBulkAction(
                                            state.selected,
                                            visible,
                                            action,
                                        ),
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.perapp_invert_visible)) },
                                enabled = visible.isNotEmpty(),
                                onClick = {
                                    menuOpen = false
                                    state = state.copy(
                                        selected = PerAppSelection.applyBulkAction(
                                            state.selected,
                                            visible,
                                            AppBulkAction.InvertVisible,
                                        ),
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        stringResource(
                                            if (state.showSystemApps) R.string.perapp_hide_system
                                            else R.string.perapp_show_system,
                                        ),
                                    )
                                },
                                onClick = {
                                    menuOpen = false
                                    state = state.copy(showSystemApps = !state.showSystemApps)
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.perapp_export)) },
                                onClick = {
                                    menuOpen = false
                                    val encoded = PerAppListCodec.encode(state.selectionMode, state.selected)
                                    val send = Intent(Intent.ACTION_SEND).apply {
                                        type = "text/plain"
                                        putExtra(Intent.EXTRA_TEXT, encoded)
                                    }
                                    context.startActivity(Intent.createChooser(send, null))
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.perapp_import)) },
                                onClick = {
                                    menuOpen = false
                                    val clipboard = context.getSystemService(ClipboardManager::class.java)
                                    val text = clipboard?.primaryClip
                                        ?.takeIf { it.itemCount > 0 }
                                        ?.getItemAt(0)
                                        ?.coerceToText(context)
                                        ?.toString()
                                    val parsed = text?.let(PerAppListCodec::parse)
                                    if (parsed == null) {
                                        scope.launch { snackbarHostState.showSnackbar(importInvalidText) }
                                    } else {
                                        val applied = PerAppSelection.pruneUninstalled(
                                            parsed.packages,
                                            installedPackages,
                                        )
                                        val skipped = parsed.packages.size - applied.size
                                        state = state.copy(
                                            selectionMode = parsed.selectionMode ?: state.selectionMode,
                                            selected = applied,
                                        )
                                        scope.launch {
                                            snackbarHostState.showSnackbar(
                                                String.format(importedFormat, applied.size, skipped),
                                            )
                                        }
                                    }
                                },
                            )
                        }
                    }
                    IconButton(
                        onClick = saveAction,
                        enabled = editing,
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_check),
                            contentDescription = stringResource(R.string.save),
                        )
                    }
                },
            )
        },
    ) { padding ->
        if (state.loading) {
            Box(
                modifier = Modifier.fillMaxSize().padding(padding),
                contentAlignment = Alignment.Center,
            ) {
                CircularProgressIndicator()
            }
            return@Scaffold
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(top = padding.calculateTopPadding()),
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (!summary.supported) {
                    Text(
                        text = unsupportedText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    val modes = PerAppSelectionMode.entries
                    modes.forEachIndexed { index, mode ->
                        SegmentedButton(
                            selected = state.selectionMode == mode,
                            enabled = editing,
                            onClick = { state = state.copy(selectionMode = mode) },
                            shape = SegmentedButtonDefaults.itemShape(index, modes.size),
                        ) {
                            Text(
                                stringResource(
                                    when (mode) {
                                        PerAppSelectionMode.Proxy -> R.string.perapp_mode_proxy
                                        PerAppSelectionMode.Bypass -> R.string.perapp_mode_bypass
                                    },
                                ),
                            )
                        }
                    }
                }

                val hint = if (state.selected.isEmpty()) {
                    stringResource(R.string.perapp_disabled_hint)
                } else {
                    val applyHint = if (summary.liveAppliesImmediately) {
                        stringResource(R.string.perapp_live_apply)
                    } else {
                        stringResource(R.string.perapp_restart_required)
                    }
                    stringResource(
                        R.string.perapp_status,
                        pluralStringResource(
                            R.plurals.perapp_selected,
                            state.selected.size,
                            state.selected.size,
                        ),
                        applyHint,
                    )
                }
                Text(
                    text = hint,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )

                if (BuildConfig.RUSTTIER_KSU_DAEMON &&
                    state.selectionMode == PerAppSelectionMode.Proxy &&
                    state.selected.isNotEmpty()
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = stringResource(R.string.perapp_include_root),
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Text(
                                text = stringResource(R.string.perapp_include_root_desc),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Switch(
                            checked = state.includeRoot,
                            enabled = editing,
                            onCheckedChange = { state = state.copy(includeRoot = it) },
                        )
                    }
                }

                if (summary.sharedUidPackages.isNotEmpty()) {
                    Text(
                        text = stringResource(
                            R.string.perapp_shared_uid_warning,
                            summary.sharedUidPackages.size,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (summary.unresolvedPackages.isNotEmpty()) {
                    Text(
                        text = stringResource(
                            R.string.perapp_unresolved_warning,
                            summary.unresolvedPackages.size,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                summary.lastError?.let { errorText ->
                    Text(
                        text = errorText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }

                Spacer(Modifier.height(2.dp))
                OutlinedTextField(
                    value = state.query,
                    onValueChange = { state = state.copy(query = it) },
                    placeholder = { Text(stringResource(R.string.perapp_search)) },
                    singleLine = true,
                    enabled = editing,
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            LazyColumn(
                contentPadding = PaddingValues(
                    start = 16.dp,
                    end = 16.dp,
                    top = 8.dp,
                    bottom = padding.calculateBottomPadding() + 16.dp,
                ),
            ) {
                items(state.visibleApps, key = InstalledApp::packageName) { app ->
                    AppRow(
                        app = app,
                        checked = app.packageName in state.selected,
                        enabled = editing,
                        onToggle = {
                            state = state.copy(
                                selected = PerAppSelection.toggleApp(state.selected, app.packageName),
                            )
                        },
                        loadIcon = { pkg ->
                            if (iconCache.containsKey(pkg)) {
                                iconCache[pkg]
                            } else {
                                val drawable = catalog.loadIcon(pkg)
                                val bitmap = drawable?.let {
                                    withContext(Dispatchers.Default) {
                                        runCatching { drawableToBitmap(it, ICON_PX).asImageBitmap() }
                                            .getOrNull()
                                    }
                                }
                                iconCache[pkg] = bitmap
                                bitmap
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun AppRow(
    app: InstalledApp,
    checked: Boolean,
    enabled: Boolean,
    onToggle: () -> Unit,
    loadIcon: suspend (String) -> ImageBitmap?,
) {
    val icon by produceState<ImageBitmap?>(initialValue = null, app.packageName) {
        value = loadIcon(app.packageName)
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled, onClick = onToggle)
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        val bitmap = icon
        if (bitmap != null) {
            Image(bitmap = bitmap, contentDescription = null, modifier = Modifier.size(36.dp))
        } else {
            Icon(
                painter = painterResource(R.drawable.ic_android_fallback),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.6f),
                modifier = Modifier.size(36.dp),
            )
        }
        Column(Modifier.weight(1f)) {
            Text(
                text = app.label,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = app.packageName,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Checkbox(checked = checked, onCheckedChange = { onToggle() }, enabled = enabled)
    }
}

private fun drawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap {
    if (drawable is BitmapDrawable && drawable.bitmap != null) {
        return Bitmap.createScaledBitmap(drawable.bitmap, sizePx, sizePx, true)
    }
    val bitmap = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bitmap)
    drawable.setBounds(0, 0, canvas.width, canvas.height)
    drawable.draw(canvas)
    return bitmap
}

private const val ICON_PX = 96
