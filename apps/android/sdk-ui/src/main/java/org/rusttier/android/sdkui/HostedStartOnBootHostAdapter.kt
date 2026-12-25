// Adapter bridging HostedBootAutoConnectStore into :ui's RustTierStartOnBootHost.
package org.rusttier.android.sdkui

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.rusttier.android.HostedBootAutoConnectStore
import org.rusttier.android.ui.RustTierStartOnBootHost
import org.rusttier.android.ui.StartOnBootState

class HostedStartOnBootHostAdapter(
    private val store: HostedBootAutoConnectStore,
    private val supported: Boolean = true,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val subtitleFormatter: (HostedBootAutoConnectStore.Target?) -> String? = { target ->
        target?.let { "Restores ${it.networkId} (rev ${it.confirmedRouteRevision}) after reboot." }
    },
) : RustTierStartOnBootHost {
    private val stateFlow = MutableStateFlow(toUiState(store.load()))
    override val state: StateFlow<StartOnBootState> = stateFlow.asStateFlow()

    suspend fun refresh(): StartOnBootState = withContext(ioDispatcher) {
        toUiState(store.load()).also { stateFlow.value = it }
    }

    suspend fun recordConfirmedTarget(
        networkId: String,
        routeRevision: Long,
        routeDigest: String,
    ): Result<StartOnBootState> = withContext(ioDispatcher) {
        runCatching {
            val current = store.load()
            when (val result = store.recordConfirmedTarget(current, networkId, routeRevision, routeDigest)) {
                is HostedBootAutoConnectStore.WriteResult.Saved -> toUiState(result.snapshot)
                is HostedBootAutoConnectStore.WriteResult.Changed -> error("Start-on-boot preference changed concurrently.")
                HostedBootAutoConnectStore.WriteResult.InvalidTarget -> error("Invalid confirmed network route metadata.")
                is HostedBootAutoConnectStore.WriteResult.Failed -> error(describeIssue(result.issue))
            }.also { stateFlow.value = it }
        }
    }

    override suspend fun setEnabled(enabled: Boolean): Result<Unit> = withContext(ioDispatcher) {
        stateFlow.value = stateFlow.value.copy(busy = true, lastError = null)
        val result = runCatching {
            val current = store.load()
            when (val write = store.setEnabled(current, enabled)) {
                is HostedBootAutoConnectStore.WriteResult.Saved -> toUiState(write.snapshot)
                is HostedBootAutoConnectStore.WriteResult.Changed -> error("Start-on-boot preference changed concurrently.")
                HostedBootAutoConnectStore.WriteResult.InvalidTarget ->
                    error("Connect and confirm a network route once before enabling start on boot.")
                is HostedBootAutoConnectStore.WriteResult.Failed -> error(describeIssue(write.issue))
            }
        }
        result.onSuccess { updated ->
            stateFlow.value = updated
        }.onFailure { error ->
            val current = toUiState(store.load())
            stateFlow.value = current.copy(lastError = error.message ?: error.javaClass.simpleName)
        }.map { }
    }

    private fun toUiState(snapshot: HostedBootAutoConnectStore.Snapshot): StartOnBootState =
        StartOnBootState(
            enabled = snapshot.enabled,
            supported = supported && snapshot.issue == null,
            canEnable = snapshot.target != null && snapshot.issue == null,
            subtitle = if (snapshot.target != null) subtitleFormatter(snapshot.target) else null,
            busy = false,
            lastError = snapshot.issue?.let(::describeIssue),
        )

    private fun describeIssue(issue: HostedBootAutoConnectStore.Issue): String = when (issue) {
        HostedBootAutoConnectStore.Issue.Corrupt -> "Start-on-boot preference is corrupt."
        HostedBootAutoConnectStore.Issue.Unavailable -> "Start-on-boot preference is unavailable."
        HostedBootAutoConnectStore.Issue.RevisionExhausted -> "Start-on-boot preference revision exhausted."
    }
}
