// Adapter bridging HostedBootAutoConnectStore into :ui's RustTierStartOnBootHost.
package org.rusttier.android.sdkui

import android.content.Context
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
    private val subtitleFormatter: ((HostedBootAutoConnectStore.Target?) -> String?)? = null,
    private val strings: HostedUiStrings = HostedUiStrings.English,
) : RustTierStartOnBootHost {
    constructor(
        context: Context,
        store: HostedBootAutoConnectStore,
        supported: Boolean = true,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        subtitleFormatter: ((HostedBootAutoConnectStore.Target?) -> String?)? = null,
    ) : this(
        store = store,
        supported = supported,
        ioDispatcher = ioDispatcher,
        subtitleFormatter = subtitleFormatter,
        strings = HostedUiStrings.from(context),
    )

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
                is HostedBootAutoConnectStore.WriteResult.Changed -> error(strings.startOnBootChanged)
                HostedBootAutoConnectStore.WriteResult.InvalidTarget -> error(strings.startOnBootInvalidTarget)
                is HostedBootAutoConnectStore.WriteResult.Failed -> error(strings.startOnBootIssue(result.issue))
            }.also { stateFlow.value = it }
        }
    }

    override suspend fun setEnabled(enabled: Boolean): Result<Unit> = withContext(ioDispatcher) {
        stateFlow.value = stateFlow.value.copy(busy = true, lastError = null)
        val result = runCatching {
            val current = store.load()
            when (val write = store.setEnabled(current, enabled)) {
                is HostedBootAutoConnectStore.WriteResult.Saved -> toUiState(write.snapshot)
                is HostedBootAutoConnectStore.WriteResult.Changed -> error(strings.startOnBootChanged)
                HostedBootAutoConnectStore.WriteResult.InvalidTarget -> error(strings.startOnBootTargetRequired)
                is HostedBootAutoConnectStore.WriteResult.Failed -> error(strings.startOnBootIssue(write.issue))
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
            subtitle = snapshot.target?.let { target ->
                subtitleFormatter?.invoke(target)
                    ?: strings.startOnBootSubtitle(target.networkId, target.confirmedRouteRevision)
            },
            busy = false,
            lastError = snapshot.issue?.let(strings::startOnBootIssue),
        )
}
