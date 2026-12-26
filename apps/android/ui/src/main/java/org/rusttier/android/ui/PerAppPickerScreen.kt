// Reusable, host-themeable Per-App Proxy picker screen and host route backed by :perapp.
package org.rusttier.android.ui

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
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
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
import org.rusttier.android.perapp.ParsedPerAppList
import org.rusttier.android.perapp.PerAppImport
import org.rusttier.android.perapp.PerAppListCodec
import org.rusttier.android.perapp.PerAppMode
import org.rusttier.android.perapp.PerAppPickerState
import org.rusttier.android.perapp.PerAppPolicy
import org.rusttier.android.perapp.PerAppSelection
import org.rusttier.android.perapp.PerAppSelectionMode

@Immutable
data class PerAppPickerNotice(
    val supported: Boolean = true,
    val liveAppliesImmediately: Boolean = false,
    val showIncludeRootOption: Boolean = false,
    val appliedToCurrentSession: Boolean? = null,
    val customApplyHint: String? = null,
    val unresolvedPackages: List<String> = emptyList(),
    val sharedUidPackages: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val lastError: String? = null,
    val loadFailed: Boolean = false,
    val blockSave: Boolean = false,
) {
    internal val showSelectionHint get() = supported && !loadFailed && lastError == null
}

@Composable
fun perAppPolicySummary(
    policy: PerAppPolicy,
    supported: Boolean = true,
): String {
    if (!supported) return stringResource(R.string.rusttier_perapp_unsupported)
    return when {
        policy.mode == PerAppMode.All && policy.packages.isEmpty() ->
            stringResource(R.string.rusttier_perapp_summary_all)
        policy.mode == PerAppMode.All || policy.packages.isEmpty() ->
            stringResource(R.string.rusttier_perapp_unavailable)
        policy.mode == PerAppMode.Allow ->
            pluralStringResource(
                R.plurals.rusttier_perapp_summary_proxy,
                policy.packages.size,
                policy.packages.size,
            )
        else ->
            pluralStringResource(
                R.plurals.rusttier_perapp_summary_bypass,
                policy.packages.size,
                policy.packages.size,
            )
    }
}

fun drawableToImageBitmap(drawable: Drawable, sizePx: Int = 96): ImageBitmap {
    val bitmap = if (drawable is BitmapDrawable && drawable.bitmap != null) {
        Bitmap.createScaledBitmap(drawable.bitmap, sizePx, sizePx, true)
    } else {
        Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888).also { target ->
            val canvas = Canvas(target)
            drawable.setBounds(0, 0, canvas.width, canvas.height)
            drawable.draw(canvas)
        }
    }
    return bitmap.asImageBitmap()
}

@Composable
fun RustTierPerAppRoute(
    host: RustTierPerAppHost,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    containerColor: Color = RustTierTheme.colorScheme.background,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val catalog = remember(context) { InstalledAppsRepository(context.applicationContext) }
    val iconCache = remember { mutableMapOf<String, ImageBitmap?>() }

    var state by remember { mutableStateOf(PerAppPickerState(loading = true)) }
    var summary by remember { mutableStateOf(PerAppRuntimeSummary()) }
    var inspection by remember { mutableStateOf<PerAppSelectionInspection?>(null) }
    var installedPackages by remember { mutableStateOf<Set<String>>(emptySet()) }
    var saving by remember { mutableStateOf(false) }
    var reload by remember { mutableStateOf(0) }
    var resetRequested by remember { mutableStateOf(false) }
    var clearRequested by remember { mutableStateOf(false) }

    val saveFailedText = stringResource(R.string.rusttier_perapp_save_failed)
    val mismatchText = stringResource(R.string.rusttier_perapp_mismatch)

    BackHandler(onBack = onBack)

    LaunchedEffect(host, reload) {
        state = state.copy(loading = true)
        try {
            val loadedSummary = host.loadSummary()
            if (loadedSummary.loadFailed) {
                summary = loadedSummary
                state = state.copy(loading = false)
                return@LaunchedEffect
            }
            val apps = catalog.loadApps()
            val census = catalog.installedPackageNames()
            summary = loadedSummary
            installedPackages = census
            // A missing package must remain visible and removable, never become an implicit clear.
            val initialSelected = loadedSummary.policy.packages
            val missingRows = (initialSelected - apps.map { it.packageName }.toSet()).map {
                InstalledApp(it, it, isSystem = true)
            }
            state = PerAppPickerState(
                loading = false,
                selectionMode = loadedSummary.policy.toUiSelectionMode(),
                selected = initialSelected,
                includeRoot = loadedSummary.policy.includeRoot,
                allUsers = loadedSummary.policy.allUsers,
                apps = apps + missingRows,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            summary = summary.copy(loadFailed = true, lastError = error.message ?: error.javaClass.simpleName)
            state = state.copy(loading = false)
        }
    }

    LaunchedEffect(host, state.loading, state.selectionMode, state.selected, state.includeRoot) {
        if (!state.loading && !summary.loadFailed) {
            inspection = try {
                host.inspectSelection(state.toPolicy())
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                PerAppSelectionInspection(lastError = error.message ?: error.javaClass.simpleName)
            }
        }
    }

    fun saveDraft() {
        if (saving || state.loading || summary.loadFailed || inspection?.lastError != null) return
        saving = true
        val draft = state
        scope.launch {
            try {
                summary = savePerAppDraft(host, draft, mismatchText)
                onBack()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                val detail = error.message?.takeIf(String::isNotBlank)
                scope.launch {
                    snackbarHostState.showSnackbar(if (detail != null) "$saveFailedText: $detail" else saveFailedText)
                }
            } finally {
                saving = false
            }
        }
    }

    if (clearRequested) {
        AlertDialog(
            onDismissRequest = { clearRequested = false },
            text = { Text(stringResource(R.string.rusttier_perapp_clear_confirm)) },
            confirmButton = {
                TextButton(onClick = {
                    clearRequested = false
                    saveDraft()
                }) { Text(stringResource(R.string.rusttier_perapp_reset)) }
            },
            dismissButton = {
                TextButton(onClick = { clearRequested = false }) { Text(stringResource(R.string.rusttier_perapp_cancel)) }
            },
        )
    }

    if (resetRequested) {
        AlertDialog(
            onDismissRequest = { resetRequested = false },
            text = { Text(stringResource(R.string.rusttier_perapp_reset_confirm)) },
            confirmButton = {
                TextButton(onClick = {
                    resetRequested = false
                    saving = true
                    scope.launch {
                        try {
                            host.resetCorruptPolicy()
                            reload++
                        } catch (cancelled: CancellationException) {
                            throw cancelled
                        } catch (error: Exception) {
                            snackbarHostState.showSnackbar(error.message ?: saveFailedText)
                        } finally {
                            saving = false
                        }
                    }
                }) { Text(stringResource(R.string.rusttier_perapp_reset)) }
            },
            dismissButton = {
                TextButton(onClick = { resetRequested = false }) { Text(stringResource(R.string.rusttier_perapp_cancel)) }
            },
        )
    }

    val currentInspection = inspection
    PerAppPickerScreen(
        state = state,
        installedPackages = installedPackages,
        onStateChange = { state = it },
        onSave = {
            if (state.selected.isEmpty() && summary.policy.mode != PerAppMode.All) clearRequested = true
            else saveDraft()
        },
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
        modifier = modifier,
        notice = PerAppPickerNotice(
            supported = summary.supported,
            liveAppliesImmediately = summary.liveAppliesImmediately,
            showIncludeRootOption = host.showIncludeRootOption,
            appliedToCurrentSession = summary.appliedToCurrentSession,
            customApplyHint = summary.customApplyHint,
            unresolvedPackages = currentInspection?.unresolvedPackages ?: summary.unresolvedPackages,
            sharedUidPackages = currentInspection?.sharedUidPackages ?: summary.sharedUidPackages,
            warnings = currentInspection?.warnings ?: summary.warnings,
            lastError = listOfNotNull(summary.lastError, currentInspection?.lastError)
                .distinct().joinToString("\n").ifEmpty { null },
            loadFailed = summary.loadFailed,
            blockSave = currentInspection?.lastError != null,
        ),
        onRetry = { reload++ },
        onReset = if (summary.canReset) ({ resetRequested = true }) else null,
        saving = saving,
        pruneUninstalled = host.pruneUninstalledOnOpen,
        snackbarHostState = snackbarHostState,
        containerColor = containerColor,
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PerAppPickerScreen(
    state: PerAppPickerState,
    installedPackages: Set<String>,
    onStateChange: (PerAppPickerState) -> Unit,
    onSave: () -> Unit,
    onBack: () -> Unit,
    loadIcon: suspend (String) -> ImageBitmap?,
    modifier: Modifier = Modifier,
    notice: PerAppPickerNotice = PerAppPickerNotice(),
    saving: Boolean = false,
    snackbarHostState: SnackbarHostState = remember { SnackbarHostState() },
    onExport: ((String) -> Unit)? = null,
    readClipboardText: (() -> String?)? = null,
    pruneUninstalled: Boolean = true,
    containerColor: Color = RustTierTheme.colorScheme.background,
    onRetry: (() -> Unit)? = null,
    onReset: (() -> Unit)? = null,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val scheme = RustTierTheme.colorScheme
    val extended = RustTierTheme.colors
    var menuOpen by remember { mutableStateOf(false) }
    var pendingImport by remember { mutableStateOf<ParsedPerAppList?>(null) }

    val importedFormat = stringResource(R.string.rusttier_perapp_imported)
    val importInvalidText = stringResource(R.string.rusttier_perapp_import_invalid)
    val unsupportedText = stringResource(R.string.rusttier_perapp_unsupported)
    val tooLarge = stringResource(R.string.rusttier_perapp_too_large, PerAppPolicy.MAX_PACKAGES)
    val noCatalog = stringResource(R.string.rusttier_perapp_no_catalog)
    val editing = !state.loading && !saving && notice.supported && !notice.loadFailed

    fun notify(message: String) {
        scope.launch { snackbarHostState.showSnackbar(message) }
    }

    fun change(next: PerAppPickerState) {
        if (next.selected.size > PerAppPolicy.MAX_PACKAGES) notify(tooLarge) else onStateChange(next)
    }

    fun applyImport(list: ParsedPerAppList) {
        if (list.packages.isEmpty()) return
        change(state.copy(selectionMode = list.selectionMode ?: state.selectionMode, selected = list.packages))
        notify(String.format(importedFormat, list.packages.size, list.invalid + list.duplicates + list.uninstalled))
    }

    pendingImport?.let { list ->
        AlertDialog(
            onDismissRequest = { pendingImport = null },
            text = {
                Text(stringResource(
                    R.string.rusttier_perapp_import_review,
                    list.packages.size, list.invalid, list.duplicates, list.uninstalled,
                ))
            },
            confirmButton = {
                if (list.packages.isNotEmpty()) {
                    TextButton(
                        enabled = editing,
                        onClick = { pendingImport = null; applyImport(list) },
                    ) { Text(stringResource(R.string.rusttier_perapp_replace)) }
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingImport = null }) { Text(stringResource(R.string.rusttier_perapp_cancel)) }
            },
        )
    }

    Scaffold(
        modifier = modifier,
        containerColor = containerColor,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.rusttier_perapp_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            painter = painterResource(R.drawable.ic_rusttier_back),
                            contentDescription = stringResource(R.string.rusttier_perapp_back),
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
                                painter = painterResource(R.drawable.ic_rusttier_more_vert),
                                contentDescription = stringResource(R.string.rusttier_perapp_more_options),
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
                                            if (deselect) R.string.rusttier_perapp_deselect_all
                                            else R.string.rusttier_perapp_select_all,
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
                                    change(
                                        state.copy(
                                            selected = PerAppSelection.applyBulkAction(
                                                state.selected,
                                                visible,
                                                action,
                                            ),
                                        ),
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.rusttier_perapp_invert_visible)) },
                                enabled = visible.isNotEmpty(),
                                onClick = {
                                    menuOpen = false
                                    change(
                                        state.copy(
                                            selected = PerAppSelection.applyBulkAction(
                                                state.selected,
                                                visible,
                                                AppBulkAction.InvertVisible,
                                            ),
                                        ),
                                    )
                                },
                            )
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        stringResource(
                                            if (state.showSystemApps) R.string.rusttier_perapp_hide_system
                                            else R.string.rusttier_perapp_show_system,
                                        ),
                                    )
                                },
                                onClick = {
                                    menuOpen = false
                                    onStateChange(state.copy(showSystemApps = !state.showSystemApps))
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.rusttier_perapp_clear)) },
                                enabled = state.selected.isNotEmpty(),
                                onClick = {
                                    menuOpen = false
                                    change(state.copy(selected = emptySet()))
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.rusttier_perapp_export)) },
                                enabled = state.selected.isNotEmpty(),
                                onClick = {
                                    menuOpen = false
                                    val encoded = PerAppListCodec.encode(state.selectionMode, state.selected)
                                    if (onExport != null) {
                                        onExport(encoded)
                                    } else {
                                        val send = Intent(Intent.ACTION_SEND).apply {
                                            type = "text/plain"
                                            putExtra(Intent.EXTRA_TEXT, encoded)
                                        }
                                        context.startActivity(Intent.createChooser(send, null))
                                    }
                                },
                            )
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.rusttier_perapp_import)) },
                                onClick = {
                                    menuOpen = false
                                    val text = try {
                                        if (readClipboardText != null) readClipboardText()
                                        else context.getSystemService(ClipboardManager::class.java)
                                            ?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text
                                    } catch (_: Exception) {
                                        null
                                    }
                                    if (text == null) {
                                        notify(importInvalidText)
                                    } else if (text.length > PerAppListCodec.MAX_TEXT_CHARS) {
                                        notify(tooLarge)
                                    } else {
                                        val census = installedPackages.takeIf { pruneUninstalled }
                                        when (val result = PerAppListCodec.preview(text.toString(), census)) {
                                            PerAppImport.TooLarge -> notify(tooLarge)
                                            PerAppImport.CatalogUnavailable -> notify(noCatalog)
                                            is PerAppImport.Preview -> {
                                                val list = result.list
                                                when {
                                                    list.needsConfirmation -> pendingImport = list
                                                    list.packages.isEmpty() -> notify(importInvalidText)
                                                    else -> applyImport(list)
                                                }
                                            }
                                        }
                                    }
                                },
                            )
                        }
                    }
                    IconButton(
                        onClick = onSave,
                        enabled = editing && !notice.blockSave && state.selected.size <= PerAppPolicy.MAX_PACKAGES,
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_rusttier_check),
                            contentDescription = stringResource(R.string.rusttier_perapp_save),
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

        if (notice.loadFailed) {
            Column(
                modifier = Modifier.padding(padding).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(notice.lastError ?: stringResource(R.string.rusttier_perapp_unavailable), color = scheme.error)
                onRetry?.let { retry ->
                    TextButton(onClick = retry, enabled = !saving) { Text(stringResource(R.string.rusttier_perapp_retry)) }
                }
                onReset?.let { reset ->
                    TextButton(onClick = reset, enabled = !saving) { Text(stringResource(R.string.rusttier_perapp_reset)) }
                }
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
                if (!notice.supported) {
                    Text(
                        text = unsupportedText,
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.error,
                    )
                }
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    val modes = PerAppSelectionMode.entries
                    modes.forEachIndexed { index, mode ->
                        SegmentedButton(
                            selected = state.selectionMode == mode,
                            enabled = editing,
                            onClick = { onStateChange(state.copy(selectionMode = mode)) },
                            shape = SegmentedButtonDefaults.itemShape(index, modes.size),
                        ) {
                            Text(
                                stringResource(
                                    when (mode) {
                                        PerAppSelectionMode.Proxy -> R.string.rusttier_perapp_mode_proxy
                                        PerAppSelectionMode.Bypass -> R.string.rusttier_perapp_mode_bypass
                                    },
                                ),
                            )
                        }
                    }
                }

                val hint = if (!notice.showSelectionHint) {
                    null
                } else if (state.selected.isEmpty()) {
                    stringResource(R.string.rusttier_perapp_disabled_hint)
                } else {
                    val applyHint = notice.customApplyHint ?: when {
                        notice.appliedToCurrentSession == true ->
                            stringResource(R.string.rusttier_perapp_applied_current)
                        notice.appliedToCurrentSession == false ->
                            stringResource(R.string.rusttier_perapp_pending_reconnect)
                        notice.liveAppliesImmediately ->
                            stringResource(R.string.rusttier_perapp_live_apply)
                        else ->
                            stringResource(R.string.rusttier_perapp_restart_required)
                    }
                    stringResource(
                        R.string.rusttier_perapp_status,
                        pluralStringResource(
                            R.plurals.rusttier_perapp_selected,
                            state.selected.size,
                            state.selected.size,
                        ),
                        applyHint,
                    )
                }
                if (hint != null) Text(
                    text = hint,
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )

                if (notice.showIncludeRootOption &&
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
                                text = stringResource(R.string.rusttier_perapp_include_root),
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Text(
                                text = stringResource(R.string.rusttier_perapp_include_root_desc),
                                style = MaterialTheme.typography.bodySmall,
                                color = scheme.onSurfaceVariant,
                            )
                        }
                        Switch(
                            checked = state.includeRoot,
                            enabled = editing,
                            onCheckedChange = { onStateChange(state.copy(includeRoot = it)) },
                        )
                    }
                }

                if (notice.sharedUidPackages.isNotEmpty()) {
                    Text(
                        text = stringResource(
                            R.string.rusttier_perapp_shared_uid_warning,
                            notice.sharedUidPackages.size,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = extended.onWarningContainer,
                    )
                }
                if (notice.unresolvedPackages.isNotEmpty()) {
                    Text(
                        text = stringResource(
                            R.string.rusttier_perapp_unresolved_warning,
                            notice.unresolvedPackages.size,
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = extended.onWarningContainer,
                    )
                }
                notice.warnings.forEach { warning ->
                    Text(
                        text = warning,
                        style = MaterialTheme.typography.bodySmall,
                        color = extended.onWarningContainer,
                    )
                }
                notice.lastError?.let { errorText ->
                    Text(
                        text = errorText,
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.error,
                    )
                }

                Spacer(Modifier.height(2.dp))
                OutlinedTextField(
                    value = state.query,
                    onValueChange = { onStateChange(state.copy(query = it)) },
                    placeholder = { Text(stringResource(R.string.rusttier_perapp_search)) },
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
                            change(
                                state.copy(
                                    selected = PerAppSelection.toggleApp(state.selected, app.packageName),
                                ),
                            )
                        },
                        loadIcon = loadIcon,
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
    val scheme = RustTierTheme.colorScheme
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
                painter = painterResource(R.drawable.ic_rusttier_android_fallback),
                contentDescription = null,
                tint = scheme.onSurfaceVariant.copy(alpha = 0.6f),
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
                color = scheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Checkbox(checked = checked, onCheckedChange = { onToggle() }, enabled = enabled)
    }
}
