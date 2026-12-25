package org.rusttier.android.sdkui

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.rusttier.android.HostedBootAutoConnectStore

@OptIn(ExperimentalCoroutinesApi::class)
class HostedStartOnBootHostAdapterTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun requiresConfirmedTargetBeforeEnablingAndPersistsState() = runTest {
        val dir = tempFolder.newFolder("boot-adapter")
        val store = HostedBootAutoConnectStore.inStorage(dir)
        val adapter = HostedStartOnBootHostAdapter(store, ioDispatcher = StandardTestDispatcher(testScheduler))

        assertFalse(adapter.state.value.canEnable)
        assertFalse(adapter.state.value.enabled)
        assertTrue(adapter.setEnabled(true).isFailure)

        val recorded = adapter.recordConfirmedTarget("aabbccddee001122", 7L, "digest-7").getOrThrow()
        assertTrue(recorded.canEnable)
        assertFalse(recorded.enabled)

        assertTrue(adapter.setEnabled(true).isSuccess)
        assertTrue(adapter.state.value.enabled)
        assertEquals(true, store.load().enabled)

        assertTrue(adapter.setEnabled(false).isSuccess)
        assertFalse(adapter.state.value.enabled)
        assertTrue(adapter.state.value.canEnable)
    }

    @Test
    fun usesCustomLocalizedStringsForSubtitleAndErrors() = runTest {
        val dir = tempFolder.newFolder("boot-adapter-i18n")
        val store = HostedBootAutoConnectStore.inStorage(dir)
        val customStrings = object : HostedUiStrings by HostedUiStrings.English {
            override fun startOnBootSubtitle(networkId: String, routeRevision: Long): String =
                "BOOT:$networkId:$routeRevision"
            override val startOnBootTargetRequired: String = "TARGET_REQUIRED_LOCALIZED"
        }
        val adapter = HostedStartOnBootHostAdapter(
            store = store,
            ioDispatcher = StandardTestDispatcher(testScheduler),
            strings = customStrings,
        )

        val failure = adapter.setEnabled(true)
        assertEquals("TARGET_REQUIRED_LOCALIZED", failure.exceptionOrNull()?.message)
        assertEquals("TARGET_REQUIRED_LOCALIZED", adapter.state.value.lastError)

        val recorded = adapter.recordConfirmedTarget("aabbccddee001122", 7L, "digest-7").getOrThrow()
        assertEquals("BOOT:aabbccddee001122:7", recorded.subtitle)
    }

    @Test
    fun invokesSystemStateCallbackAndRollsBackStoreOnFailure() = runTest {
        val dir = tempFolder.newFolder("boot-adapter-system")
        val store = HostedBootAutoConnectStore.inStorage(dir)
        val applied = mutableListOf<Boolean>()
        var failWith: RuntimeException? = null
        val adapter = HostedStartOnBootHostAdapter(
            store = store,
            ioDispatcher = StandardTestDispatcher(testScheduler),
            onApplySystemState = { enabled ->
                applied += enabled
                failWith?.let { throw it }
            },
        )
        adapter.recordConfirmedTarget("aabbccddee001122", 7L, "digest-7").getOrThrow()

        failWith = IllegalStateException("receiver_enable_failed")
        val enableFailure = adapter.setEnabled(true)
        assertTrue(enableFailure.isFailure)
        assertFalse(store.load().enabled)
        assertFalse(adapter.state.value.enabled)
        assertEquals("receiver_enable_failed", adapter.state.value.lastError)
        assertEquals(listOf(true), applied)

        failWith = null
        assertTrue(adapter.setEnabled(true).isSuccess)
        assertTrue(store.load().enabled)
        assertTrue(adapter.state.value.enabled)
        assertEquals(listOf(true, true), applied)

        failWith = IllegalStateException("receiver_disable_failed")
        val disableFailure = adapter.setEnabled(false)
        assertTrue(disableFailure.isFailure)
        assertTrue(store.load().enabled)
        assertTrue(adapter.state.value.enabled)
        assertEquals("receiver_disable_failed", adapter.state.value.lastError)
        assertEquals(listOf(true, true, false), applied)

        failWith = null
        assertTrue(adapter.setEnabled(false).isSuccess)
        assertFalse(store.load().enabled)
        assertFalse(adapter.state.value.enabled)
        assertEquals(listOf(true, true, false, false), applied)
    }
}
