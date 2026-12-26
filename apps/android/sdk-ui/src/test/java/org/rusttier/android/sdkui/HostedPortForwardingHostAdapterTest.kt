package org.rusttier.android.sdkui

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
        var failEnableWith: String? = null
        var appliedCount: Int = 1
        var delayedRetirement = false
        var lostDisableReply: Exception? = null
        override val currentOwner = MutableStateFlow<HostedPortRuntimeOwner?>(HostedPortRuntimeOwner("vpn-a", 2, 3))
        override val runtimeState = MutableStateFlow(
            HostedPortForwardingRuntimeSnapshot(
                owner = currentOwner.value,
                preferenceRevision = prefStore.load().revision,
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
            failEnableWith?.let { return it }
            lastEnabledGen = configurationGeneration
            lastEntrance = entrance
            val current = prefStore.load()
            if (current.revision != expectedPreferenceRevision) return "preference_changed"
            val saved = prefStore.enable(current, networkId, configurationGeneration, entrance)
            check(saved is HostedPortPreferenceStore.WriteResult.Saved)
            if (current.desired != null) {
                // The host allocates a fresh installation on replacement, even within one VPN.
                val owner = checkNotNull(currentOwner.value)
                currentOwner.value = owner.copy(installationGeneration = owner.installationGeneration + 1)
            }
            runtimeState.value = runtimeState.value.copy(
                owner = currentOwner.value,
                preferenceRevision = saved.snapshot.revision,
                readback = HostedPortControlReadback(HostedPortControlState.Applied, 1L, activeListeners = appliedCount),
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
            lostDisableReply?.let { throw it }
            if (delayedRetirement) return null
            runtimeState.value = runtimeState.value.copy(
                preferenceRevision = saved.snapshot.revision,
                readback = HostedPortControlReadback(HostedPortControlState.Withdrawn, 1L, null),
                activeConfigurationGeneration = null,
            )
            return null
        }
    }

    @Test
    fun staleDraftCannotOverwriteOrReactivateAndBrokenDraftCannotPreventStop() = runTest {
        val dir = tempFolder.newFolder("stale-draft")
        val drafts = RustTierPortDraftStore.inStorage(dir)
        val preferences = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(preferences)
        val adapter = HostedPortForwardingHostAdapter(
            drafts, preferences, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val enabled = adapter.saveConfig(adapter.loadSummary().config.copy(
            enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.11",
        )).getOrThrow()
        val other = RustTierPortDraftStore.inStorage(dir)
        val old = other.load()
        other.save(old, old.rules, "10.244.0.0/16")
        assertTrue(adapter.saveConfig(enabled.config).isFailure)
        assertEquals("10.244.0.0/16", drafts.load().sources.text)
        val latest = adapter.loadSummary()
        val file = dir.resolve("rusttier-port-drafts")
        file.writeText("damaged")
        adapter.saveConfig(latest.config.copy(enabled = false)).getOrThrow()
        assertEquals(1, bridge.disableCalls)
        assertEquals("damaged", file.readText())
        assertTrue(adapter.saveConfig(latest.config).isFailure)
        assertEquals(1, bridge.enableCalls)
        adapter.close()
    }

    @Test
    fun savesV1RulesEnablesDetectsNeedsReapplyAndReapplies() = runTest {
        val dir = tempFolder.newFolder("adapter")
        val draftStore = RustTierPortDraftStore.inStorage(dir)
        val prefStore = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefStore)
        bridge.appliedCount = 4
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
        assertEquals(4, edited.active.activeListeners)

        bridge.appliedCount = 1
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

    @Test
    fun delayedCallbacksCannotAdoptTheCurrentOwnerOrSupersedeAValidReceipt() = runTest {
        val dir = tempFolder.newFolder("readback-owner")
        val drafts = RustTierPortDraftStore.inStorage(dir)
        val preferences = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(preferences)
        val adapter = HostedPortForwardingHostAdapter(
            drafts, preferences, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val enabled = adapter.saveConfig(
            adapter.loadSummary().config.copy(enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10"),
        ).getOrThrow()
        val receipt = bridge.runtimeState.value
        val original = checkNotNull(receipt.owner)
        val preference = preferences.load()
        val stale = listOf(
            receipt.copy(owner = null),
            receipt.copy(owner = original.copy(runtimeInstance = "vpn-b")),
            receipt.copy(owner = original.copy(ownerGeneration = 1)),
            receipt.copy(owner = original.copy(installationGeneration = 2)),
            receipt.copy(preferenceRevision = null),
            receipt.copy(preferenceRevision = preference.revision - 1),
            receipt.copy(activeNetworkId = "ffdcba9876543210"),
            receipt.copy(activeConfigurationGeneration = 42L),
            receipt.copy(activeConfigurationGeneration = null),
            receipt.copy(readback = receipt.readback.copy(activeListeners = 0)),
            receipt.copy(boundEntranceAddress = "10.244.4.11"),
        )
        for (invalid in stale) {
            val old = invalid.copy(lastError = "obsolete", availableEntrances = listOf("10.0.0.1"))
            val coldStart = HostedPortForwardingMapper.buildSummary(
                drafts.load(), preference, old, currentOwner = original,
            )
            assertEquals(PortForwardPhase.Waiting, coldStart.effectivePhase)
            assertTrue(coldStart.availableEntrances.isEmpty())
            assertTrue(coldStart.active.boundEndpoints.isEmpty())
            assertFalse(coldStart.active.active)
            assertEquals(0, coldStart.active.activeListeners)
            assertNull(coldStart.lastError)
            bridge.runtimeState.value = old
            assertEquals(enabled, adapter.loadSummary())
        }
        // Identity can change independently of runtimeState, including Binder loss.
        bridge.runtimeState.value = receipt
        runCurrent()
        val replacement = original.copy(runtimeInstance = "restarted")
        bridge.currentOwner.value = replacement
        runCurrent()
        assertEquals(PortForwardPhase.Waiting, adapter.summaryFlow.value.effectivePhase)
        bridge.runtimeState.value = receipt.copy(owner = replacement, boundInterfaceName = "tun1")
        runCurrent()
        assertEquals(PortForwardPhase.Active, adapter.summaryFlow.value.effectivePhase)
        assertTrue(adapter.saveConfig(enabled.config.copy(entranceAddress = "10.244.4.11")).isFailure)
        assertEquals(1, bridge.enableCalls)
        bridge.runtimeState.value = receipt
        runCurrent()
        assertEquals("tun1", adapter.summaryFlow.value.active.boundEndpoints.single().interfaceName)
        bridge.runtimeState.value = receipt.copy(
            owner = replacement,
            readback = HostedPortControlReadback(HostedPortControlState.WithdrawalPending),
        )
        runCurrent()
        bridge.runtimeState.value = receipt.copy(owner = replacement)
        runCurrent()
        assertEquals(PortForwardPhase.Stopping, adapter.summaryFlow.value.effectivePhase)
        bridge.currentOwner.value = null
        runCurrent()
        assertEquals(PortForwardPhase.Waiting, adapter.summaryFlow.value.effectivePhase)
        assertFalse(adapter.summaryFlow.value.active.active)
        adapter.close()
    }

    @Test
    fun appliedInstallationRejectsDelayedAdmissionButStillReportsFailureAndRetirement() = runTest {
        val dir = tempFolder.newFolder("late-admission")
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs)
        val adapter = HostedPortForwardingHostAdapter(
            RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val active = adapter.saveConfig(adapter.loadSummary().config.copy(
            enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10",
        )).getOrThrow()
        assertEquals(PortForwardPhase.Active, active.effectivePhase)
        val applied = bridge.runtimeState.value
        for (late in listOf(
            HostedPortControlReadback(HostedPortControlState.Prepared, 1L),
            HostedPortControlReadback(HostedPortControlState.ReadyForAdmission, 1L),
            HostedPortControlReadback(),
        )) {
            bridge.runtimeState.value = applied.copy(readback = late, boundInterfaceName = null)
            assertEquals(active, adapter.loadSummary())
        }
        bridge.runtimeState.value = applied.copy(
            readback = HostedPortControlReadback(HostedPortControlState.Disabled, 1L, "binding_unconfirmed"),
        )
        val failed = adapter.loadSummary()
        assertFalse(failed.active.active)
        assertTrue(failed.lastError != null)
        bridge.runtimeState.value = applied.copy(
            readback = HostedPortControlReadback(HostedPortControlState.Disabled, 1L, retirementConfirmed = true),
        )
        val retired = adapter.loadSummary()
        assertNull(retired.lastError)
        bridge.runtimeState.value = applied
        assertEquals(retired, adapter.loadSummary())
        adapter.close()
    }

    @Test
    fun savingOffDoesNotConfirmWithdrawalAndOnlyTheExactTerminalSurvivesTeardown() = runTest {
        val dir = tempFolder.newFolder("off-receipt")
        val drafts = RustTierPortDraftStore.inStorage(dir)
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs).apply { delayedRetirement = true }
        val adapter = HostedPortForwardingHostAdapter(
            drafts, prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val initial = adapter.loadSummary()
        assertEquals(PortForwardPhase.Off, initial.effectivePhase)
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val enabled = adapter.saveConfig(initial.config.copy(
            enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10",
        )).getOrThrow()
        val applied = bridge.runtimeState.value
        val stopping = adapter.saveConfig(enabled.config.copy(enabled = false)).getOrThrow()
        assertFalse(stopping.config.enabled)
        assertEquals(PortForwardPhase.Stopping, stopping.effectivePhase)
        assertTrue(adapter.saveConfig(stopping.config.copy(entranceAddress = "10.244.4.11")).isFailure)
        assertTrue(adapter.saveConfig(stopping.config.copy(enabled = true)).isFailure)
        assertEquals(1, bridge.enableCalls)
        assertFalse(stopping.active.active)
        assertTrue(stopping.active.boundEndpoints.isEmpty())
        val revision = prefs.load().revision
        val terminal = applied.copy(
            readback = HostedPortControlReadback(HostedPortControlState.Withdrawn),
            preferenceRevision = revision, activeConfigurationGeneration = null,
        )
        val owner = checkNotNull(terminal.owner)
        for (unconfirmed in listOf(
            terminal.copy(preferenceRevision = revision - 1),
            terminal.copy(owner = owner.copy(installationGeneration = 1)),
            terminal.copy(readback = HostedPortControlReadback()),
            terminal.copy(readback = terminal.readback.copy(activeListeners = 1)),
            terminal.copy(readback = terminal.readback.copy(state = HostedPortControlState.Disabled, activeListeners = 1)),
            terminal.copy(readback = HostedPortControlReadback(HostedPortControlState.WithdrawalPending)),
            terminal.copy(readback = applied.readback),
        )) {
            bridge.runtimeState.value = unconfirmed
            assertEquals(PortForwardPhase.Stopping, adapter.loadSummary().effectivePhase)
        }
        bridge.currentOwner.value = null
        bridge.runtimeState.value = terminal
        assertEquals(PortForwardPhase.Stopping, adapter.loadSummary().effectivePhase)
        bridge.currentOwner.value = owner
        assertEquals(PortForwardPhase.Off, adapter.loadSummary().effectivePhase)
        bridge.currentOwner.value = null
        bridge.runtimeState.value = applied
        val cleared = adapter.loadSummary()
        assertEquals(PortForwardPhase.Off, cleared.effectivePhase)
        assertNull(cleared.config.ownerNetwork)
        assertTrue(cleared.availableEntrances.isEmpty())
        // An independent On/Off cycle must wait for its own receipt.
        prefs.enable(prefs.load(), 0xfedcba9876543210UL.toLong(), drafts.load().generation)
        prefs.disable(prefs.load())
        assertEquals(PortForwardPhase.Stopping, adapter.loadSummary().effectivePhase)
        adapter.close()
    }

    @Test
    fun losingTheDisableReplyPublishesPendingOffAndStaleReapplyCannotReenable() = runTest {
        for (failure in listOf(IllegalStateException("binder"), CancellationException("cancelled"))) {
            val dir = tempFolder.newFolder(failure.message)
            val prefs = HostedPortPreferenceStore.inStorage(dir)
            val bridge = FakeBridge(prefs).apply { lostDisableReply = failure }
            val adapter = HostedPortForwardingHostAdapter(
                RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
            )
            val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
            val on = adapter.saveConfig(adapter.loadSummary().config.copy(
                enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10",
            )).getOrThrow()
            val off = on.config.copy(enabled = false)
            if (failure is CancellationException) {
                val thrown = runCatching { adapter.saveConfig(off) }.exceptionOrNull()
                assertTrue(thrown is CancellationException)
            } else {
                assertTrue(adapter.saveConfig(off).isFailure)
            }
            assertFalse(adapter.summaryFlow.value.config.enabled)
            assertEquals(PortForwardPhase.Stopping, adapter.summaryFlow.value.effectivePhase)
            assertTrue(adapter.reapply().isFailure)
            assertEquals(1, bridge.enableCalls)
            assertNull(prefs.load().desired)
            adapter.close()
        }
    }

    @Test
    fun disabledEntranceSurvivesRefreshAndRuleSaveUntilEnable() = runTest {
        val dir = tempFolder.newFolder("disabled-entrance")
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs)
        val adapter = HostedPortForwardingHostAdapter(
            RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val chosen = "10.244.4.11"
        val picked = adapter.saveConfig(adapter.loadSummary().config.copy(entranceAddress = chosen)).getOrThrow()
        assertFalse(picked.config.enabled)
        assertEquals(chosen, picked.config.entranceAddress)
        bridge.runtimeState.value = bridge.runtimeState.value.copy(boundInterfaceName = "tun1")
        runCurrent()
        assertEquals(chosen, adapter.summaryFlow.value.config.entranceAddress)
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val edited = adapter.saveConfig(adapter.loadSummary().config.copy(rules = listOf(rule))).getOrThrow()
        assertEquals(chosen, edited.config.entranceAddress)
        assertNull(prefs.load().desired)
        assertEquals(0, bridge.enableCalls)
        val enabled = adapter.saveConfig(adapter.loadSummary().config.copy(enabled = true)).getOrThrow()
        assertEquals(1, bridge.enableCalls)
        assertEquals(chosen, bridge.lastEntrance)
        assertEquals(RustTierPortDraftStore.inStorage(dir).load().generation, bridge.lastEnabledGen)
        assertEquals(chosen, prefs.load().desired?.entrance)
        assertEquals(PortForwardPhase.Active, enabled.effectivePhase)
        adapter.close()
    }

    @Test
    fun disabledEntranceCanBeClearedAndAmbiguousEnableNeverCallsBridge() = runTest {
        val dir = tempFolder.newFolder("disabled-clear")
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs)
        val adapter = HostedPortForwardingHostAdapter(
            RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val rulesOnly = adapter.saveConfig(adapter.loadSummary().config.copy(rules = listOf(rule))).getOrThrow()
        assertNull(rulesOnly.config.entranceAddress)
        assertTrue(adapter.saveConfig(rulesOnly.config.copy(enabled = true)).isFailure)
        assertEquals(0, bridge.enableCalls)
        val picked = adapter.saveConfig(rulesOnly.config.copy(entranceAddress = "10.244.4.11")).getOrThrow()
        assertEquals("10.244.4.11", picked.config.entranceAddress)
        adapter.saveConfig(picked.config.copy(entranceAddress = null)).getOrThrow()
        val cleared = adapter.loadSummary()
        assertNull(cleared.config.entranceAddress)
        assertTrue(adapter.saveConfig(rulesOnly.config.copy(entranceAddress = "10.244.4.10")).isFailure)
        assertTrue(adapter.saveConfig(picked.config.copy(enabled = true)).isFailure)
        assertTrue(adapter.saveConfig(cleared.config.copy(enabled = true)).isFailure)
        assertEquals(0, bridge.enableCalls)
        assertNull(prefs.load().desired)
        bridge.runtimeState.value = bridge.runtimeState.value.copy(availableEntrances = listOf("10.244.4.10"))
        adapter.saveConfig(adapter.loadSummary().config.copy(enabled = true)).getOrThrow()
        assertEquals(1, bridge.enableCalls)
        assertEquals("10.244.4.10", bridge.lastEntrance)
        adapter.close()
    }

    @Test
    fun disabledEntranceNeverCrossesNetworksOrSubstitutesForAnExpiredAddress() = runTest {
        val dir = tempFolder.newFolder("disabled-stale")
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs)
        val adapter = HostedPortForwardingHostAdapter(
            RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val selected = adapter.loadSummary().config.copy(rules = listOf(rule), entranceAddress = "10.244.4.11")
        val saved = adapter.saveConfig(selected).getOrThrow()
        val stale = saved.config.copy(enabled = true, entranceAddress = selected.entranceAddress)
        val original = bridge.runtimeState.value
        bridge.runtimeState.value = original.copy(availableEntrances = listOf("10.244.4.10"))
        assertTrue(adapter.saveConfig(stale).isFailure)
        val expired = adapter.loadSummary()
        assertEquals("10.244.4.11", expired.config.entranceAddress)
        assertTrue(adapter.saveConfig(expired.config.copy(enabled = true)).isFailure)
        assertEquals(0, bridge.enableCalls)
        bridge.runtimeState.value = original
        adapter.saveConfig(adapter.loadSummary().config.copy(entranceAddress = selected.entranceAddress)).getOrThrow()
        bridge.runtimeState.value = original.copy(activeNetworkId = "ffdcba9876543210")
        assertNull(adapter.loadSummary().config.entranceAddress)
        assertTrue(adapter.saveConfig(stale).isFailure)
        assertEquals(0, bridge.enableCalls)
        assertNull(prefs.load().desired)
        adapter.close()
    }

    @Test
    fun disabledEntranceIsScopedToTheInstallationAndConfirmedOffRevision() = runTest {
        val dir = tempFolder.newFolder("disabled-owner")
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs)
        val adapter = HostedPortForwardingHostAdapter(
            RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val enabled = adapter.saveConfig(adapter.loadSummary().config.copy(
            enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10",
        )).getOrThrow()
        val off = adapter.saveConfig(enabled.config.copy(enabled = false)).getOrThrow()
        val receipt = prefs.load()
        val picked = adapter.saveConfig(off.config.copy(entranceAddress = "10.244.4.11")).getOrThrow()
        assertEquals(PortForwardPhase.Off, picked.effectivePhase)
        assertEquals(receipt, prefs.load())
        val replacement = checkNotNull(bridge.currentOwner.value).copy(installationGeneration = 4)
        bridge.currentOwner.value = replacement
        bridge.runtimeState.value = bridge.runtimeState.value.copy(owner = replacement)
        val fresh = adapter.loadSummary()
        assertNull(fresh.config.entranceAddress)
        assertTrue(adapter.saveConfig(off.config.copy(entranceAddress = "10.244.4.11")).isFailure)
        assertTrue(adapter.saveConfig(picked.config.copy(enabled = true)).isFailure)
        assertEquals(1, bridge.enableCalls)
        val newPick = adapter.saveConfig(fresh.config.copy(entranceAddress = "10.244.4.11")).getOrThrow()
        bridge.failEnableWith = "request_pending"
        assertTrue(adapter.saveConfig(newPick.config.copy(enabled = true)).isFailure)
        assertEquals(receipt, prefs.load())
        bridge.failEnableWith = null
        val retry = adapter.loadSummary()
        assertEquals("10.244.4.11", retry.config.entranceAddress)
        adapter.saveConfig(retry.config.copy(enabled = true)).getOrThrow()
        assertEquals("10.244.4.11", bridge.lastEntrance)
        assertEquals(3, bridge.enableCalls)
        adapter.close()
    }

    @Test
    fun cannotReapplyPinnedEntranceToAnotherNetworkWithTheSameAddresses() = runTest {
        val dir = tempFolder.newFolder("cross-network")
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs)
        val adapter = HostedPortForwardingHostAdapter(
            RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        adapter.saveConfig(adapter.loadSummary().config.copy(
            enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10",
        )).getOrThrow()
        bridge.runtimeState.value = bridge.runtimeState.value.copy(
            activeNetworkId = "ffdcba9876543210", readback = HostedPortControlReadback(HostedPortControlState.Withdrawn),
        )
        val other = adapter.loadSummary()
        assertEquals("ffdcba9876543210", other.config.ownerNetwork)
        assertTrue(adapter.reapply().isFailure)
        assertTrue(adapter.saveConfig(other.config.copy(entranceAddress = "10.244.4.11")).isFailure)
        assertEquals(1, bridge.enableCalls)
        adapter.saveConfig(other.config.copy(enabled = false)).getOrThrow()
        assertEquals(1, bridge.disableCalls)
        adapter.close()
    }

    @Test
    fun activeEntranceSwitchUsesOneEnableAndIgnoresTheOldInstallation() = runTest {
        val dir = tempFolder.newFolder("active-switch")
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs)
        val adapter = HostedPortForwardingHostAdapter(
            RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val first = adapter.saveConfig(adapter.loadSummary().config.copy(
            enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10",
        )).getOrThrow()
        val previous = bridge.runtimeState.value
        val before = prefs.load()
        val switched = adapter.saveConfig(first.config.copy(entranceAddress = "10.244.4.11")).getOrThrow()
        assertEquals(2, bridge.enableCalls)
        assertEquals(0, bridge.disableCalls)
        assertEquals("10.244.4.11", bridge.lastEntrance)
        assertEquals(previous.activeConfigurationGeneration, bridge.lastEnabledGen)
        assertEquals(checkNotNull(previous.owner).installationGeneration + 1, bridge.currentOwner.value?.installationGeneration)
        assertEquals(before.revision + 1, prefs.load().revision)
        assertEquals("10.244.4.11", prefs.load().desired?.entrance)
        assertEquals("10.244.4.11", switched.config.entranceAddress)
        assertEquals("10.244.4.11", switched.active.boundEndpoints.single().address)
        assertEquals(PortForwardPhase.Active, switched.effectivePhase)

        for (late in listOf(previous, previous.copy(
            readback = HostedPortControlReadback(HostedPortControlState.Withdrawn),
        ))) {
            bridge.runtimeState.value = late
            runCurrent()
            assertEquals(switched, adapter.summaryFlow.value)
            assertEquals(switched, adapter.loadSummary())
        }
        assertTrue(adapter.saveConfig(first.config).isFailure)
        assertEquals(2, bridge.enableCalls)
        assertEquals(0, bridge.disableCalls)
        adapter.close()
    }

    @Test
    fun activeEntranceRejectsUnknownAddressAndPreservesCurrentBindingWhenBridgeIsBusy() = runTest {
        val dir = tempFolder.newFolder("active-rejected")
        val prefs = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefs)
        val adapter = HostedPortForwardingHostAdapter(
            RustTierPortDraftStore.inStorage(dir), prefs, bridge, StandardTestDispatcher(testScheduler), backgroundScope,
        )
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val active = adapter.saveConfig(adapter.loadSummary().config.copy(
            enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10",
        )).getOrThrow()
        val original = prefs.load()
        val owner = bridge.currentOwner.value
        assertTrue(adapter.saveConfig(active.config.copy(entranceAddress = "10.244.4.99")).isFailure)
        assertEquals(1, bridge.enableCalls)
        assertEquals(original, prefs.load())

        bridge.failEnableWith = "request_pending"
        val refused = adapter.saveConfig(active.config.copy(entranceAddress = "10.244.4.11"))
        assertEquals(HostedUiStrings.English.portForwardIssue("request_pending"), refused.exceptionOrNull()?.message)
        assertEquals(2, bridge.enableCalls)
        assertEquals(0, bridge.disableCalls)
        assertEquals(owner, bridge.currentOwner.value)
        assertEquals(original, prefs.load())
        assertEquals(active, adapter.loadSummary())
        adapter.close()
    }

    @Test
    fun clearsEntranceOnlineAndOfflineAndDoesNotSpuriouslyReenableOnRuleEdit() = runTest {
        val dir = tempFolder.newFolder("adapter-entrance")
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

        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val enabled = adapter.saveConfig(
            PortForwardConfig(enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.11"),
        ).getOrThrow()
        assertEquals(1, bridge.enableCalls)
        assertEquals("10.244.4.11", enabled.config.entranceAddress)

        // Clearing while online delegates to bridge.enablePersistent with entrance = null.
        val clearedOnline = adapter.saveConfig(enabled.config.copy(entranceAddress = null)).getOrThrow()
        assertEquals(2, bridge.enableCalls)
        assertNull(bridge.lastEntrance)
        assertNull(clearedOnline.config.entranceAddress)
        assertNull(prefStore.load().desired?.entrance)

        // Editing rules while enabled with desired.entrance == null and a single available entrance
        // must not spuriously invoke enablePersistent.
        bridge.runtimeState.value = bridge.runtimeState.value.copy(availableEntrances = listOf("10.244.4.10"))
        val edited = adapter.saveConfig(
            clearedOnline.config.copy(rules = listOf(rule.copy(label = "SSH"))),
        ).getOrThrow()
        assertEquals(2, bridge.enableCalls)
        assertEquals(PortForwardPhase.NeedsReapply, edited.effectivePhase)
        assertNull(edited.config.entranceAddress)

        // Save a specific entrance again, go offline, and verify clearing updates preference directly.
        bridge.runtimeState.value = bridge.runtimeState.value.copy(
            availableEntrances = listOf("10.244.4.10", "10.244.4.11"),
        )
        val pinned = adapter.saveConfig(edited.config.copy(entranceAddress = "10.244.4.11")).getOrThrow()
        assertEquals(3, bridge.enableCalls)
        assertEquals("10.244.4.11", pinned.config.entranceAddress)

        bridge.failEnableWith = "stale_owner"
        bridge.runtimeState.value = bridge.runtimeState.value.copy(
            activeNetworkId = null,
            availableEntrances = emptyList(),
            readback = HostedPortControlReadback(HostedPortControlState.Withdrawn, 2L, null),
            activeConfigurationGeneration = null,
            boundEntranceAddress = null,
        )
        val clearedOffline = adapter.saveConfig(pinned.config.copy(entranceAddress = null)).getOrThrow()
        assertEquals(3, bridge.enableCalls)
        assertNull(clearedOffline.config.entranceAddress)
        assertNull(prefStore.load().desired?.entrance)
        assertEquals(PortForwardPhase.Waiting, clearedOffline.effectivePhase)
    }

    @Test
    fun usesCustomLocalizedStringsForPhaseDetailsAndErrors() = runTest {
        val dir = tempFolder.newFolder("adapter-i18n")
        val draftStore = RustTierPortDraftStore.inStorage(dir)
        val prefStore = HostedPortPreferenceStore.inStorage(dir)
        val bridge = FakeBridge(prefStore)
        val customStrings = object : HostedUiStrings by HostedUiStrings.English {
            override fun portForwardPhaseDetail(phase: PortForwardPhase): String? =
                if (phase == PortForwardPhase.Waiting) "WAIT_LOCALIZED" else null
            override fun portForwardIssue(code: String): String = "ISSUE:$code"
            override val portForwardNoEnabledRules: String = "NO_RULES_LOCALIZED"
        }
        val adapter = HostedPortForwardingHostAdapter(
            draftStore = draftStore,
            preferenceStore = prefStore,
            bridge = bridge,
            ioDispatcher = StandardTestDispatcher(testScheduler),
            scope = backgroundScope,
            strings = customStrings,
        )

        val emptyFailure = adapter.saveConfig(PortForwardConfig(enabled = true, rules = emptyList()))
        assertEquals("NO_RULES_LOCALIZED", emptyFailure.exceptionOrNull()?.message)

        bridge.failEnableWith = "stale_owner"
        val rule = PortForwardRule(PortForwardProtocol.Tcp, 31022, null, "127.0.0.1", 22022)
        val staleFailure = adapter.saveConfig(PortForwardConfig(
            enabled = true, rules = listOf(rule), entranceAddress = "10.244.4.10",
        ))
        assertEquals("ISSUE:stale_owner", staleFailure.exceptionOrNull()?.message)

        val savedPref = (prefStore.enable(prefStore.load(), 0xfedcba9876543210UL.toLong(), 1L, null)
            as HostedPortPreferenceStore.WriteResult.Saved).snapshot
        val waitingSummary = HostedPortForwardingMapper.buildSummary(
            drafts = draftStore.load(),
            preference = savedPref,
            runtime = HostedPortForwardingRuntimeSnapshot(supported = true),
            strings = customStrings,
        )
        assertEquals("WAIT_LOCALIZED", waitingSummary.active.statusDetail)
    }
}
