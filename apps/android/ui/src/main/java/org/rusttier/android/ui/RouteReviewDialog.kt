// Native route review dialog displayed before committing hosted network addresses and routes.
package org.rusttier.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp

@Composable
fun RouteReviewDialog(
    state: RouteReviewState,
    onConfirm: () -> Unit,
    onRetry: () -> Unit,
    onCancel: () -> Unit,
) {
    val scheme = RustTierTheme.colorScheme
    val extended = RustTierTheme.colors
    val title = state.networkName?.takeIf(String::isNotBlank) ?: state.networkId

    AlertDialog(
        onDismissRequest = onCancel,
        title = { Text(stringResource(R.string.rusttier_route_review_title)) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(title, style = MaterialTheme.typography.titleSmall)
                    if (title != state.networkId) {
                        Text(
                            state.networkId,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant,
                        )
                    }
                    state.revision?.let { rev ->
                        Text(
                            stringResource(R.string.rusttier_route_review_revision, rev),
                            style = MaterialTheme.typography.labelSmall,
                            color = scheme.onSurfaceVariant,
                        )
                    }
                }

                if (state.waiting) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                        )
                        Text(
                            state.waitingMessage?.takeIf(String::isNotBlank)
                                ?: stringResource(R.string.rusttier_route_review_waiting),
                            style = MaterialTheme.typography.bodySmall,
                            color = scheme.onSurfaceVariant,
                        )
                    }
                }

                if (state.conflicts.isNotEmpty()) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = scheme.errorContainer,
                        contentColor = scheme.onErrorContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                stringResource(R.string.rusttier_route_review_conflicts),
                                style = MaterialTheme.typography.labelMedium,
                            )
                            state.conflicts.forEach { conflict ->
                                Text(conflict, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }

                if (state.warnings.isNotEmpty()) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = extended.warningContainer,
                        contentColor = extended.onWarningContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                stringResource(R.string.rusttier_route_review_warnings),
                                style = MaterialTheme.typography.labelMedium,
                            )
                            state.warnings.forEach { warning ->
                                Text(warning, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }

                state.error?.takeIf(String::isNotBlank)?.let { error ->
                    Text(error, color = scheme.error, style = MaterialTheme.typography.bodySmall)
                }

                if (state.addresses.isNotEmpty()) {
                    HorizontalDivider(color = scheme.outlineVariant)
                    Text(
                        stringResource(R.string.rusttier_route_review_addresses),
                        style = MaterialTheme.typography.labelMedium,
                        color = scheme.onSurfaceVariant,
                    )
                    state.addresses.forEach { addr ->
                        Text(addr, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                }

                if (state.routes.isNotEmpty()) {
                    HorizontalDivider(color = scheme.outlineVariant)
                    Text(
                        stringResource(R.string.rusttier_route_review_routes),
                        style = MaterialTheme.typography.labelMedium,
                        color = scheme.onSurfaceVariant,
                    )
                    state.routes.forEach { route ->
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                route.offeredPrefix + (route.via?.let { " " + stringResource(R.string.rusttier_route_review_via, it) } ?: ""),
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            if (route.installedPrefixes.isNotEmpty() && route.installedPrefixes != listOf(route.offeredPrefix)) {
                                Text(
                                    stringResource(
                                        R.string.rusttier_route_review_installed,
                                        route.installedPrefixes.joinToString(", "),
                                    ),
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = scheme.onSurfaceVariant,
                                )
                            }
                            val overrides = route.physicalOverrides + route.hostOverrides
                            if (overrides.isNotEmpty()) {
                                Text(
                                    stringResource(
                                        R.string.rusttier_route_review_superseded,
                                        overrides.joinToString(", "),
                                    ),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = extended.onWarningContainer,
                                )
                            }
                        }
                    }
                }

                if (state.physicalExclusions.isNotEmpty()) {
                    HorizontalDivider(color = scheme.outlineVariant)
                    Text(
                        stringResource(R.string.rusttier_route_review_exclusions),
                        style = MaterialTheme.typography.labelMedium,
                        color = scheme.onSurfaceVariant,
                    )
                    state.physicalExclusions.forEach { exclusion ->
                        Text(exclusion, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        },
        dismissButton = {
            if (!state.waiting && (state.conflicts.isNotEmpty() || state.error != null)) {
                TextButton(enabled = !state.busy, onClick = onRetry) {
                    Text(stringResource(R.string.rusttier_route_review_retry))
                }
            }
            TextButton(onClick = onCancel) {
                Text(stringResource(R.string.rusttier_cancel))
            }
        },
        confirmButton = {
            Button(enabled = state.canConfirm, onClick = onConfirm) {
                Text(stringResource(R.string.rusttier_route_review_confirm))
            }
        },
    )
}
