// Reusable, host-themeable RT-interface-scoped TCP/UDP port forwarding screen.
package org.rusttier.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
fun portForwardingSummary(summary: PortForwardSummary): String {
    if (!summary.supported) return stringResource(R.string.rusttier_pf_unsupported)
    if (summary.effectivePhase == PortForwardPhase.Stopping) {
        return stringResource(
            if (summary.config.enabled) R.string.rusttier_pf_state_stopping else R.string.rusttier_pf_off_unconfirmed,
        )
    }
    if (summary.effectivePhase == PortForwardPhase.Unavailable) return stringResource(R.string.rusttier_pf_state_unavailable)
    if (summary.effectivePhase == PortForwardPhase.NeedsReapply) {
        return stringResource(R.string.rusttier_pf_summary_needs_reapply)
    }
    val count = summary.config.rules.size
    if (!summary.config.enabled) {
        return if (count == 0) stringResource(R.string.rusttier_pf_summary_off)
        else pluralStringResource(R.plurals.rusttier_pf_summary_off_rules, count, count)
    }
    return pluralStringResource(
        R.plurals.rusttier_pf_summary_on,
        count,
        count,
        summary.active.activeListeners,
    )
}

@Composable
fun RustTierPortForwardingRoute(
    host: RustTierPortForwardingHost,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    containerColor: Color = RustTierTheme.colorScheme.background,
) {
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val summary by host.summaryFlow.collectAsState()
    var loading by remember { mutableStateOf(true) }
    var saving by remember { mutableStateOf(false) }

    val saveFailedText = stringResource(R.string.rusttier_pf_save_failed)

    BackHandler(onBack = onBack)

    LaunchedEffect(host) {
        try {
            host.loadSummary()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // Live summary flow already carries the error state when available.
        } finally {
            loading = false
        }
    }

    val runAction: (suspend () -> Result<PortForwardSummary>) -> Unit = { action ->
        if (!saving && !loading) {
            saving = true
            scope.launch {
                val result = try {
                    action()
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (failure: Exception) {
                    Result.failure(failure)
                } finally {
                    saving = false
                }
                if (result.isFailure) runCatching { host.loadSummary() }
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
        onSaveConfig = { next -> runAction { host.saveConfig(next) } },
        onBack = onBack,
        onReapply = { runAction { host.reapply() } },
        modifier = modifier,
        snackbarHostState = snackbarHostState,
        containerColor = containerColor,
    )
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PortForwardingScreen(
    summary: PortForwardSummary,
    loading: Boolean,
    saving: Boolean,
    onSaveConfig: (PortForwardConfig) -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    snackbarHostState: SnackbarHostState = remember { SnackbarHostState() },
    containerColor: Color = RustTierTheme.colorScheme.background,
    onReapply: (() -> Unit)? = null,
) {
    val scheme = RustTierTheme.colorScheme
    val extended = RustTierTheme.colors
    val capabilities = summary.capabilities
    val editing = !loading && !saving && summary.supported
    val config = summary.config
    val phase = summary.effectivePhase
    val scope = rememberCoroutineScope()
    val rulesRequiredText = stringResource(R.string.rusttier_pf_err_rules_required)

    var editingIndex by remember { mutableStateOf<Int?>(null) }
    var editor by remember { mutableStateOf<PortRuleEdit?>(null) }
    var deletion by remember { mutableStateOf<PortRuleEdit?>(null) }
    val conflict = stringResource(R.string.rusttier_pf_edit_conflict)
    fun submitEdit(edit: PortRuleEdit, replacement: PortForwardRule?) {
        val next = edit.applyTo(config, replacement)
        if (next != null && editing) onSaveConfig(next)
        else scope.launch { snackbarHostState.showSnackbar(conflict) }
    }
    var sourcesText by remember(config) {
        mutableStateOf(config.allowedSources.joinToString(", "))
    }
    var sourcesError by remember(config) { mutableStateOf<PortForwardValidationError?>(null) }

    val activeEntrance = config.entranceAddress ?: summary.availableEntrances.singleOrNull()

    Scaffold(
        modifier = modifier,
        containerColor = containerColor,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.rusttier_pf_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            painter = painterResource(R.drawable.ic_rusttier_back),
                            contentDescription = stringResource(R.string.rusttier_pf_back),
                        )
                    }
                },
                actions = {
                    IconButton(
                        enabled = editing && config.rules.size < PortForwardValidation.MAX_RULES,
                        onClick = {
                            editingIndex = null
                            editor = PortRuleEdit(config, editingIndex)
                        },
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_rusttier_add),
                            contentDescription = stringResource(R.string.rusttier_pf_add_rule),
                        )
                    }
                },
            )
        },
    ) { padding ->
        if (loading) {
            Box(
                modifier = Modifier.fillMaxSize().padding(padding),
                contentAlignment = Alignment.Center,
            ) {
                CircularProgressIndicator()
            }
            return@Scaffold
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp),
            contentPadding = PaddingValues(
                top = padding.calculateTopPadding() + 8.dp,
                bottom = padding.calculateBottomPadding() + 24.dp,
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item("notice") {
                val warnBg = if (config.enabled) extended.warningContainer else scheme.surfaceVariant
                val warnFg = if (config.enabled) extended.onWarningContainer else scheme.onSurfaceVariant
                val bodyRes = when {
                    capabilities.hostedScopeNotice && config.allowedSources.isEmpty() ->
                        R.string.rusttier_pf_scope_body_hosted_open
                    capabilities.hostedScopeNotice ->
                        R.string.rusttier_pf_scope_body_hosted_restricted
                    config.allowedSources.isEmpty() -> R.string.rusttier_pf_scope_body_open
                    else -> R.string.rusttier_pf_scope_body_restricted
                }
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = warnBg,
                    contentColor = warnFg,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.rusttier_pf_scope_title),
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = stringResource(bodyRes),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }

            if (!summary.supported) {
                item("unsupported") {
                    Text(
                        text = stringResource(R.string.rusttier_pf_unsupported),
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.error,
                    )
                }
            }

            item("master") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = stringResource(R.string.rusttier_pf_enable),
                                    style = MaterialTheme.typography.titleMedium,
                                )
                                if (phase != PortForwardPhase.Stopping && phase != PortForwardPhase.Unavailable) {
                                    Text(
                                        text = pluralStringResource(
                                            R.plurals.rusttier_pf_active_listeners,
                                            summary.active.activeListeners,
                                            summary.active.activeListeners,
                                        ),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = scheme.onSurfaceVariant,
                                    )
                                }
                            }
                            StatusBadge(
                                label = stringResource(phaseLabel(phase)),
                                tone = phaseTone(phase),
                            )
                            Switch(
                                checked = config.enabled,
                                enabled = editing && phase != PortForwardPhase.Stopping,
                                onCheckedChange = { enabled ->
                                    if (enabled && capabilities.requiresRulesToEnable && config.rules.none(PortForwardRule::enabled)) {
                                        scope.launch { snackbarHostState.showSnackbar(rulesRequiredText) }
                                    } else {
                                        onSaveConfig(config.copy(enabled = enabled))
                                    }
                                },
                            )
                        }

                        val statusDetail = if (phase == PortForwardPhase.Stopping && !config.enabled) {
                            stringResource(R.string.rusttier_pf_off_unconfirmed)
                        } else summary.active.statusDetail
                        statusDetail?.takeIf(String::isNotBlank)?.let { detail ->
                            Text(
                                text = detail,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (phase == PortForwardPhase.NeedsReapply) extended.onWarningContainer else scheme.onSurfaceVariant,
                            )
                        }

                        if (phase == PortForwardPhase.NeedsReapply && onReapply != null) {
                            OutlinedButton(
                                enabled = editing,
                                onClick = onReapply,
                            ) {
                                Text(stringResource(R.string.rusttier_pf_reapply))
                            }
                        }

                        if (summary.active.boundEndpoints.isNotEmpty()) {
                            Text(
                                text = stringResource(R.string.rusttier_pf_bound_endpoints),
                                style = MaterialTheme.typography.labelSmall,
                                color = scheme.onSurfaceVariant,
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                summary.active.boundEndpoints.forEach { ep ->
                                    Surface(
                                        shape = MaterialTheme.shapes.small,
                                        color = extended.peerIpChipContainer,
                                    ) {
                                        Text(
                                            text = "${ep.interfaceName} · ${ep.address}",
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                        )
                                    }
                                }
                            }
                        }

                        summary.active.warnings.forEach { warning ->
                            Text(
                                text = warning,
                                style = MaterialTheme.typography.bodySmall,
                                color = extended.onWarningContainer,
                            )
                        }
                        summary.active.ruleErrors.forEach { error ->
                            Text(
                                text = error,
                                style = MaterialTheme.typography.bodySmall,
                                color = scheme.error,
                            )
                        }
                        (summary.active.lastError ?: summary.lastError)?.let { error ->
                            Text(
                                text = error,
                                style = MaterialTheme.typography.bodySmall,
                                color = scheme.error,
                            )
                        }
                    }
                }
            }

            val staleSavedEntrance = config.entranceAddress?.takeIf { it !in summary.availableEntrances }
            val showEntranceCard = capabilities.supportsEntranceSelection &&
                (summary.availableEntrances.size > 1 || staleSavedEntrance != null)
            if (showEntranceCard) {
                item("entrance") {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.rusttier_pf_entrance_header).uppercase(),
                            style = MaterialTheme.typography.labelSmall,
                            color = scheme.onSurfaceVariant,
                        )
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(
                                        if (summary.availableEntrances.isNotEmpty()) R.string.rusttier_pf_entrance_hint
                                        else R.string.rusttier_pf_entrance_stale_hint,
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = scheme.onSurfaceVariant,
                                )
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    summary.availableEntrances.forEach { address ->
                                        FilterChip(
                                            selected = config.entranceAddress == address,
                                            enabled = editing && phase != PortForwardPhase.Stopping,
                                            onClick = { onSaveConfig(config.copy(entranceAddress = address)) },
                                            label = { Text(address, fontFamily = FontFamily.Monospace) },
                                        )
                                    }
                                    if (staleSavedEntrance != null) {
                                        FilterChip(
                                            selected = true,
                                            enabled = false,
                                            onClick = {},
                                            label = { Text(staleSavedEntrance, fontFamily = FontFamily.Monospace) },
                                        )
                                    }
                                }
                                if (config.entranceAddress != null) {
                                    TextButton(
                                        enabled = editing && phase != PortForwardPhase.Stopping,
                                        onClick = { onSaveConfig(config.copy(entranceAddress = null)) },
                                    ) {
                                        Text(stringResource(R.string.rusttier_pf_entrance_clear))
                                    }
                                }
                            }
                        }
                    }
                }
            }

            item("rules_header") {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.rusttier_pf_rules_header).uppercase(),
                        style = MaterialTheme.typography.labelSmall,
                        color = scheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        enabled = editing && config.rules.size < PortForwardValidation.MAX_RULES,
                        onClick = {
                            editingIndex = null
                            editor = PortRuleEdit(config, editingIndex)
                        },
                    ) {
                        Text(stringResource(R.string.rusttier_pf_add_rule))
                    }
                }
            }

            if (config.rules.isEmpty()) {
                item("rules_empty") {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
                    ) {
                        Text(
                            text = stringResource(R.string.rusttier_pf_empty),
                            style = MaterialTheme.typography.bodyMedium,
                            color = scheme.onSurfaceVariant,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
            } else {
                itemsIndexed(
                    items = config.rules,
                    key = { index, rule -> "${rule.protocol.key}:${rule.listenDisplay()}:$index" },
                ) { index, rule ->
                    PortForwardRuleCard(
                        rule = rule,
                        enabled = editing,
                        showToggle = capabilities.supportsPerRuleToggle,
                        showLabel = capabilities.supportsRuleLabels,
                        onClick = {
                            editingIndex = index
                            editor = PortRuleEdit(config, editingIndex)
                        },
                        onToggle = { checked ->
                            val updated = config.rules.toMutableList().apply {
                                this[index] = rule.copy(enabled = checked)
                            }
                            onSaveConfig(config.copy(rules = updated))
                        },
                        onDelete = { deletion = PortRuleEdit(config, index) },
                    )
                }
            }

            item("sources") {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.rusttier_pf_sources_header).uppercase(),
                        style = MaterialTheme.typography.labelSmall,
                        color = scheme.onSurfaceVariant,
                    )
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedTextField(
                                value = sourcesText,
                                onValueChange = {
                                    sourcesText = it
                                    sourcesError = null
                                },
                                enabled = editing,
                                isError = sourcesError != null,
                                label = {
                                    Text(
                                        stringResource(
                                            if (capabilities.supportsIpv6Sources) R.string.rusttier_pf_sources_label
                                            else R.string.rusttier_pf_sources_label_ipv4,
                                        ),
                                    )
                                },
                                placeholder = {
                                    Text(
                                        if (capabilities.supportsIpv6Sources) "10.244.4.0/24, fd18::/64"
                                        else "10.244.4.0/24, 10.245.0.0/16",
                                    )
                                },
                                supportingText = {
                                    Text(
                                        sourcesError?.let { validationMessage(it) }
                                            ?: stringResource(
                                                if (capabilities.supportsIpv6Sources) R.string.rusttier_pf_sources_hint
                                                else R.string.rusttier_pf_sources_hint_ipv4,
                                            ),
                                    )
                                },
                                minLines = 1,
                                maxLines = 3,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End,
                            ) {
                                OutlinedButton(
                                    enabled = editing && (sourcesText.isNotEmpty() || config.allowedSources.isNotEmpty()),
                                    onClick = {
                                        sourcesText = ""
                                        sourcesError = null
                                        onSaveConfig(config.copy(allowedSources = emptyList()))
                                    },
                                ) {
                                    Text(stringResource(R.string.rusttier_pf_sources_clear))
                                }
                                Spacer(Modifier.width(8.dp))
                                Button(
                                    enabled = editing,
                                    onClick = {
                                        val (parsed, error) = PortForwardValidation.parseAllowedSources(
                                            sourcesText,
                                            capabilities = capabilities,
                                        )
                                        if (error != null || parsed == null) {
                                            sourcesError = error ?: PortForwardValidationError.InvalidSourceCidr
                                        } else {
                                            sourcesError = null
                                            onSaveConfig(config.copy(allowedSources = parsed))
                                        }
                                    },
                                ) {
                                    Text(stringResource(R.string.rusttier_pf_sources_save))
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    editor?.let { edit ->
        val current = edit.original
        PortForwardRuleDialog(
            initial = current,
            existingRules = config.rules,
            ignoreIndex = editingIndex,
            capabilities = capabilities,
            entranceAddress = activeEntrance,
            onDismiss = { editor = null },
            onConfirm = { rule ->
                editor = null
                submitEdit(edit, rule)
            },
        )
    }

    deletion?.let { edit ->
        val rule = checkNotNull(edit.original)
        AlertDialog(
            onDismissRequest = { deletion = null },
            title = { Text(stringResource(R.string.rusttier_pf_delete_title)) },
            text = {
                Text(
                    "${rule.protocol.key.uppercase()} ${rule.listenDisplay()} → ${rule.targetDisplay()}",
                    fontFamily = FontFamily.Monospace,
                )
            },
            dismissButton = {
                TextButton(onClick = { deletion = null }) {
                    Text(stringResource(android.R.string.cancel))
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        deletion = null
                        submitEdit(edit, null)
                    },
                ) {
                    Text(
                        stringResource(R.string.rusttier_pf_delete_confirm),
                        color = scheme.error,
                    )
                }
            },
        )
    }
}

private fun phaseLabel(phase: PortForwardPhase): Int = when (phase) {
    PortForwardPhase.Active -> R.string.rusttier_pf_state_active
    PortForwardPhase.Waiting -> R.string.rusttier_pf_state_waiting
    PortForwardPhase.Applying -> R.string.rusttier_pf_state_applying
    PortForwardPhase.Stopping -> R.string.rusttier_pf_state_stopping
    PortForwardPhase.NeedsReapply -> R.string.rusttier_pf_state_needs_reapply
    PortForwardPhase.Off -> R.string.rusttier_pf_state_off
    PortForwardPhase.Unavailable -> R.string.rusttier_pf_state_unavailable
}

private fun phaseTone(phase: PortForwardPhase): StatusTone = when (phase) {
    PortForwardPhase.Active -> StatusTone.Positive
    PortForwardPhase.Waiting, PortForwardPhase.Applying, PortForwardPhase.Stopping, PortForwardPhase.NeedsReapply ->
        StatusTone.Warning
    PortForwardPhase.Off -> StatusTone.Neutral
    PortForwardPhase.Unavailable -> StatusTone.Negative
}

@Composable
private fun PortForwardRuleCard(
    rule: PortForwardRule,
    enabled: Boolean,
    showToggle: Boolean,
    showLabel: Boolean,
    onClick: () -> Unit,
    onToggle: (Boolean) -> Unit,
    onDelete: () -> Unit,
) {
    val scheme = RustTierTheme.colorScheme
    val tone = when (rule.protocol) {
        PortForwardProtocol.Tcp -> StatusTone.Planet
        PortForwardProtocol.Udp -> StatusTone.Moon
        PortForwardProtocol.Both -> StatusTone.Positive
    }
    Card(
        modifier = Modifier.fillMaxWidth().clickable(enabled = enabled, onClick = onClick),
        colors = CardDefaults.cardColors(containerColor = scheme.surfaceContainerLow),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(start = 14.dp, end = 6.dp, top = 12.dp, bottom = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    StatusBadge(
                        label = when (rule.protocol) {
                            PortForwardProtocol.Tcp -> "TCP"
                            PortForwardProtocol.Udp -> "UDP"
                            PortForwardProtocol.Both -> "TCP+UDP"
                        },
                        tone = tone,
                    )
                    if (showLabel && rule.label.isNotEmpty()) {
                        Text(
                            text = rule.label,
                            style = MaterialTheme.typography.titleSmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                Text(
                    text = "${rule.listenDisplay()} → ${rule.targetDisplay()}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = scheme.onSurface,
                )
            }
            if (showToggle) {
                Switch(
                    checked = rule.enabled,
                    enabled = enabled,
                    onCheckedChange = onToggle,
                )
            }
            IconButton(enabled = enabled, onClick = onDelete) {
                Icon(
                    painter = painterResource(R.drawable.ic_rusttier_delete),
                    contentDescription = stringResource(R.string.rusttier_pf_delete_confirm),
                    tint = scheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp),
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PortForwardRuleDialog(
    initial: PortForwardRule?,
    existingRules: List<PortForwardRule>,
    ignoreIndex: Int?,
    capabilities: PortForwardCapabilities,
    entranceAddress: String?,
    onDismiss: () -> Unit,
    onConfirm: (PortForwardRule) -> Unit,
) {
    val scheme = RustTierTheme.colorScheme
    val extended = RustTierTheme.colors
    val options = remember(capabilities.allowedProtocols) {
        PortForwardProtocol.entries.filter { it in capabilities.allowedProtocols }.ifEmpty {
            listOf(PortForwardProtocol.Tcp, PortForwardProtocol.Udp)
        }
    }
    var protocol by remember {
        mutableStateOf(initial?.protocol?.takeIf { it in options } ?: options.first())
    }
    var listenText by remember { mutableStateOf(initial?.listenDisplay().orEmpty()) }
    var targetAddr by remember { mutableStateOf(initial?.targetAddress ?: PortForwardRule.DEFAULT_TARGET_ADDRESS) }
    var targetPort by remember { mutableStateOf(initial?.targetPort?.toString().orEmpty()) }
    var label by remember { mutableStateOf(initial?.label.orEmpty()) }
    var validationError by remember { mutableStateOf<PortForwardValidationError?>(null) }

    val previewTarget = targetAddr.trim().ifEmpty { PortForwardRule.DEFAULT_TARGET_ADDRESS }
    val showNonLoopbackNotice = PortForwardValidation.isValidTargetAddress(previewTarget) &&
        !PortForwardValidation.isLoopbackTarget(previewTarget)
    val previewRange = PortForwardValidation.parsePortRange(listenText)
    val previewTargetPort = targetPort.trim().toIntOrNull()
    val touchesDebugPort = previewRange != null && previewTargetPort != null &&
        PortForwardValidation.touchesSensitiveDebugPort(
            PortForwardRule(
                protocol = protocol,
                listenPort = previewRange.first,
                listenPortEnd = previewRange.second,
                targetAddress = previewTarget,
                targetPort = previewTargetPort.coerceIn(1, 65535),
            ),
        )
    val showDebugPortWarning = touchesDebugPort && !capabilities.forbidsDebugPorts

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                stringResource(
                    if (initial == null) R.string.rusttier_pf_add_rule
                    else R.string.rusttier_pf_edit_rule,
                ),
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    options.forEachIndexed { index, option ->
                        SegmentedButton(
                            selected = protocol == option,
                            onClick = {
                                protocol = option
                                validationError = null
                            },
                            shape = SegmentedButtonDefaults.itemShape(index, options.size),
                        ) {
                            Text(
                                when (option) {
                                    PortForwardProtocol.Tcp -> "TCP"
                                    PortForwardProtocol.Udp -> "UDP"
                                    PortForwardProtocol.Both -> "TCP+UDP"
                                },
                                maxLines = 1,
                            )
                        }
                    }
                }
                OutlinedTextField(
                    value = listenText,
                    onValueChange = {
                        listenText = it.take(15)
                        validationError = null
                    },
                    singleLine = true,
                    label = { Text(stringResource(R.string.rusttier_pf_listen_port)) },
                    placeholder = { Text("31022 / 31022-31024") },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = targetAddr,
                    onValueChange = {
                        targetAddr = it.take(64)
                        validationError = null
                    },
                    singleLine = true,
                    label = { Text(stringResource(R.string.rusttier_pf_target_address)) },
                    placeholder = { Text(PortForwardRule.DEFAULT_TARGET_ADDRESS) },
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = targetPort,
                    onValueChange = {
                        targetPort = it.filter(Char::isDigit).take(5)
                        validationError = null
                    },
                    singleLine = true,
                    label = { Text(stringResource(R.string.rusttier_pf_target_port)) },
                    placeholder = { Text("30022") },
                    modifier = Modifier.fillMaxWidth(),
                )
                if (capabilities.supportsRuleLabels) {
                    OutlinedTextField(
                        value = label,
                        onValueChange = {
                            label = it.take(PortForwardValidation.MAX_LABEL_LEN)
                            validationError = null
                        },
                        singleLine = true,
                        label = { Text(stringResource(R.string.rusttier_pf_rule_label)) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (showNonLoopbackNotice || showDebugPortWarning) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = extended.warningContainer,
                        contentColor = extended.onWarningContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            if (showNonLoopbackNotice) {
                                Text(
                                    text = stringResource(R.string.rusttier_pf_warn_non_loopback),
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            if (showDebugPortWarning) {
                                Text(
                                    text = stringResource(R.string.rusttier_pf_warn_debug_port),
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                    }
                }
                validationError?.let { error ->
                    Text(
                        text = validationMessage(error),
                        style = MaterialTheme.typography.bodySmall,
                        color = scheme.error,
                    )
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val (rule, error) = PortForwardValidation.validateRule(
                        protocol = protocol,
                        listenText = listenText,
                        targetAddressText = targetAddr,
                        targetPortText = targetPort,
                        labelText = label,
                        enabled = initial?.enabled ?: true,
                        existingRules = existingRules,
                        ignoreIndex = ignoreIndex,
                        capabilities = capabilities,
                        entranceAddress = entranceAddress,
                    )
                    if (error != null || rule == null) {
                        validationError = error ?: PortForwardValidationError.InvalidListenPort
                    } else {
                        onConfirm(rule)
                    }
                },
            ) {
                Text(stringResource(R.string.rusttier_perapp_save))
            }
        },
    )
}

@Composable
private fun validationMessage(error: PortForwardValidationError): String = stringResource(
    when (error) {
        PortForwardValidationError.InvalidListenPort -> R.string.rusttier_pf_err_listen_port
        PortForwardValidationError.InvalidListenRange -> R.string.rusttier_pf_err_listen_range
        PortForwardValidationError.RangeTooWide -> R.string.rusttier_pf_err_range_wide
        PortForwardValidationError.InvalidTargetAddress -> R.string.rusttier_pf_err_target_addr
        PortForwardValidationError.InvalidTargetPort -> R.string.rusttier_pf_err_target_port
        PortForwardValidationError.TargetRangeOverflow -> R.string.rusttier_pf_err_target_overflow
        PortForwardValidationError.InvalidLabel -> R.string.rusttier_pf_err_label
        PortForwardValidationError.TooManyRules -> R.string.rusttier_pf_err_too_many_rules
        PortForwardValidationError.TooManyTotalPorts -> R.string.rusttier_pf_err_too_many_ports
        PortForwardValidationError.OverlappingRule -> R.string.rusttier_pf_err_overlap
        PortForwardValidationError.InvalidSourceCidr -> R.string.rusttier_pf_err_source_cidr
        PortForwardValidationError.InvalidIpv4SourceCidr -> R.string.rusttier_pf_err_source_cidr_ipv4
        PortForwardValidationError.TooManySources -> R.string.rusttier_pf_err_too_many_sources
        PortForwardValidationError.DebugPortForbidden -> R.string.rusttier_pf_err_debug_forbidden
        PortForwardValidationError.RulesRequiredToEnable -> R.string.rusttier_pf_err_rules_required
        PortForwardValidationError.SelfLoopTarget -> R.string.rusttier_pf_err_self_loop
    },
)
