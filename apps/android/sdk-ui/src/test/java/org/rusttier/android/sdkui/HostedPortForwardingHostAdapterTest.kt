package org.rusttier.android.sdkui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.rusttier.android.HostedPortControlReadback
import org.rusttier.android.HostedPortControlState
import org.rusttier.android.HostedPortPreferenceStore
import org.rusttier.android.RustTierPortDraftStore
import org.rusttier.android.ui.PortForwardConfig
import org.rusttier.android.ui.PortForwardPhase
import org.rusttier.android.ui.PortForwardProtocol
import org.rusttier.android.ui.PortForwardRule

@OptIn(ExperimentalCoroutinesApi::class)
class HostedPortForwardingHostAdapterTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private class FakeBridge(
        private val prefStore: HostedPortPreferenceStore,
        private val networkId: Long = 0xfedcba9876543210UL.toLong(),
    ) : HostedPortForwardingRuntimeBridge {
        var enableCalls = 0
        var disableCalls = 0
        var lastEnabledGen: Long? = null
        var lastEntrance: String? = null
        override val runtimeState = MutableStateFlow(
            HostedPortForwardingRuntimeSnapshot(
                supported = true,
                activeNetworkId = "fedcba9876543210",
                availableEntrances = listOf("10.244.4.10", "10.244.4.11"),
                boundInterfaceName = "tun0",
                boundEntranceAddress = "10.244.4.10",
            ),
        )

        override suspend fun enablePersistent(
            configurationGeneration: Long,
            entrance: String?,
            expectedPreferenceRevision: Long,
        ): String? {
            enableCalls++
            lastEnabledGen = configurationGeneration
            lastEntrance = entrance
            val current = prefStore.load()
            val saved = prefStore.enable(current, networkId, configurationGeneration, entrance)
            check(saved is HostedPortPreferenceStore.WriteResult.Saved)
            runtimeState.value = runtimeState.value.copy(
                readback = HostedPortControlReadback(HostedPortControlState.Applied, 1L, null),
                activeConfigurationGeneration = configurationGeneration,
                boundEntranceAddress = entrance,
            )
            return null
        }

        override suspend fun disablePersistent(expectedPreferenceRevision: Long): String? {
            disableCalls++
            val current = prefStore.load()
            val saved = prefStore.disable(current)
            check(saved is HostedPortPreferenceStore.WriteResult.Saved)
            runtimeState.value = runtimeState.value.copy(
                readback = HostedPortControlReadback(HostedPortControlState.Withdrawn, 1L, null),
                activeConfigurationGeneration = null,
            )
            return null
        }
    }

    @Test
    fun savesV1RulesEnablesDetectsNeedsReapplyAndReapplies() = runTest {
        val dir = tempFolder.newFolder("adapter")
        val draftStore = RustTierPortDraftStore.inStorage(dir)
        val prefStore = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefStore)
        val dispatcher = StandardTestDispatcher(testScheduler)
        val adapter = HostedPortForwardingHostAdapter(
            draftStore = draftStore,
            preferenceStore = prefStore,
            bridge = bridge,
            ioDispatcher = dispatcher,
            scope = backgroundScope,
        )

        val rule = PortForwardRule(
            protocol = PortForwardProtocol.Both,
            listenPort = 31022,
            listenPortEnd = 31023,
            targetAddress = "127.0.0.1",
            targetPort = 22022,
            enabled = true,
            label = "SSH",
        )
        val enabledSummary = adapter.saveConfig(
            PortForwardConfig(
                enabled = true,
                allowedSources = listOf("10.244.4.0/24"),
                rules = listOf(rule),
                entranceAddress = "10.244.4.11",
            ),
        ).getOrThrow()
        assertEquals(1, bridge.enableCalls)
        assertEquals("10.244.4.11", bridge.lastEntrance)
        assertEquals(PortForwardPhase.Active, enabledSummary.effectivePhase)
        assertEquals(4, enabledSummary.active.activeListeners)
        assertEquals("SSH", enabledSummary.config.rules.single().label)
        assertTrue(enabledSummary.capabilities.forbidsDebugPorts)
        assertFalse(enabledSummary.capabilities.supportsIpv6Sources)

        // Editing rules while active persists the draft and surfaces NeedsReapply.
        val edited = adapter.saveConfig(
            enabledSummary.config.copy(
                rules = listOf(rule.copy(enabled = false), PortForwardRule(PortForwardProtocol.Tcp, 32000, null, "127.0.0.1", 8080)),
            ),
        ).getOrThrow()
        assertEquals(1, bridge.enableCalls)
        assertEquals(PortForwardPhase.NeedsReapply, edited.effectivePhase)

        val reapplied = adapter.reapply().getOrThrow()
        assertEquals(2, bridge.enableCalls)
        assertEquals(2L, bridge.lastEnabledGen)
        assertEquals(PortForwardPhase.Active, reapplied.effectivePhase)
        assertEquals(1, reapplied.active.activeListeners)

        val disabled = adapter.saveConfig(reapplied.config.copy(enabled = false)).getOrThrow()
        assertEquals(1, bridge.disableCalls)
        assertEquals(PortForwardPhase.Off, disabled.effectivePhase)
        assertFalse(disabled.config.enabled)
    }
}
