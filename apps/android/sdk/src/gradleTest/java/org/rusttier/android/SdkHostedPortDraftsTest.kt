package org.rusttier.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SdkHostedPortDraftsTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun hostRestrictionIsAppliedToExistingRulesBothProtocolsAndLiveTargetChanges() {
        val dir = tempFolder.newFolder("target-policy")
        val rule = checkNotNull(PortMappingDraft.validate(MappedTransport.BOTH, "9000", "8000", "10.2.3.4"))
        val unrestricted = RustTierPortDraftStore.inStorage(dir)
        val saved = unrestricted.save(unrestricted.load(), listOf(rule)) as PortDraftSaveResult.Saved
        var address: String? = "10.2.3.4"
        var allowUdp = false
        val policy = HostedPortTargetPolicy.tunOnly({
            address?.let { HostedPrefix.numericAddress(it) as java.net.Inet4Address }
        }) { transport, port -> port == 8000 && (allowUdp || transport == MappedTransport.TCP) }
        val restricted = RustTierPortDraftStore.inStorage(dir, policy)
        val expanded = rule.expandTransports()
        assertFalse(restricted.permits(expanded))
        assertEquals(PortDraftSaveResult.Invalid, restricted.save(saved.snapshot, listOf(rule)))
        assertEquals(saved.snapshot, restricted.load())
        allowUdp = true
        assertTrue(restricted.permits(expanded))
        assertFalse(restricted.permits(listOf(rule.copy(targetAddress = "127.0.0.1"))))
        assertFalse(restricted.permits(listOf(rule.copy(targetAddress = "192.168.1.1"))))
        address = "10.2.3.5"
        assertFalse(restricted.permits(expanded))
        address = null
        assertFalse(restricted.permits(expanded))
    }

    @Test
    fun v1DraftStoreRoundTripsBothEnabledAndLabelAndRejectsOverlapsAndControlChars() {
        val dir = tempFolder.newFolder("drafts")
        val store = RustTierPortDraftStore.inStorage(dir)
        val initial = store.load()
        assertEquals(0L, initial.generation)
        assertTrue(initial.rules.isEmpty())

        val tcp = checkNotNull(PortMappingDraft.validate(MappedTransport.TCP, "31022", "30022", "127.0.0.1", true, "SSH"))
        val both = checkNotNull(PortMappingDraft.validate(MappedTransport.BOTH, "31030-31031", "22030-22031", "10.10.4.2", false, "Dual"))
        val saved = store.save(initial, listOf(tcp, both), "10.244.4.9/24, 10.245.0.0/16") as PortDraftSaveResult.Saved

        val raw = File(dir, "rusttier-port-drafts").readText()
        assertTrue(raw.startsWith("v1\t1\t10.244.4.0/24, 10.245.0.0/16\n"))

        val reloaded = store.load()
        assertEquals(saved.snapshot, reloaded)
        assertEquals(MappedTransport.BOTH, reloaded.rules[1].transport)
        assertFalse(reloaded.rules[1].enabled)
        assertEquals("Dual", reloaded.rules[1].label)
        assertEquals(listOf(MappedTransport.TCP, MappedTransport.UDP), reloaded.rules[1].expandTransports().map { it.transport })

        val overlapUdp = checkNotNull(PortMappingDraft.validate(MappedTransport.UDP, "31031", "5353", "127.0.0.1"))
        assertEquals(PortDraftSaveResult.Conflict, store.save(reloaded, reloaded.rules + overlapUdp))

        assertNull(PortMappingDraft.validate(MappedTransport.TCP, "40000", "40000", "127.0.0.1", label = "bad\ttab"))
        assertNull(PortMappingDraft.validate(MappedTransport.TCP, "40000", "40000", "127.0.0.1", label = "bad\nline"))
        assertNull(PortMappingDraft.validate(MappedTransport.TCP, "5555", "5555", "127.0.0.1"))
        assertNull(PortMappingDraft.validate(MappedTransport.TCP, "31022", "5037", "127.0.0.1"))
        assertEquals(PortDraftSaveResult.Invalid, store.save(reloaded, reloaded.rules, "::1/64"))
        assertEquals(PortDraftSaveResult.Changed, store.save(initial, listOf(tcp)))
    }

    @Test
    fun rejectsExpandedRulesExceedingMaxRuleCount() {
        val dir = tempFolder.newFolder("limits")
        val store = RustTierPortDraftStore.inStorage(dir)
        val rules = (0 until 17).map { i ->
            val port = 20000 + i
            checkNotNull(PortMappingDraft.validate(MappedTransport.BOTH, "$port", "$port", "127.0.0.1"))
        }
        assertEquals(PortDraftSaveResult.Invalid, store.save(store.load(), rules))
        assertNotNull(store.load())
    }

    @Test
    fun runsPortSourceSubnetsCheck() {
        val draftsDir = tempFolder.newFolder("check-drafts")
        invokeMain("org.rusttier.android.PortSourceSubnetsCheckKt", arrayOf(draftsDir.absolutePath))
    }

    @Test
    fun runsHostedPortLifecycleCheck() {
        invokeMain("org.rusttier.android.HostedPortLifecycleCheckKt")
    }

    @Test
    fun runsHostedIcmpEchoRepliesCheck() {
        invokeMain("org.rusttier.android.HostedIcmpEchoRepliesCheckKt")
    }

    @Test
    fun runsHostedRelayRegressionCheck() {
        invokeMain("org.rusttier.android.HostedRelayRegressionCheckKt")
    }

    @Test
    fun runsHostedPortPreferenceCheck() {
        val prefsDir = tempFolder.newFolder("check-prefs")
        invokeMain("org.rusttier.android.HostedPortPreferenceCheckKt", arrayOf(prefsDir.absolutePath))
    }

    @Test
    fun runsHostedPortPersistentRuntimeCheck() {
        val runtimeDir = tempFolder.newFolder("check-runtime")
        invokeMain("org.rusttier.android.HostedPortPersistentRuntimeCheckKt", arrayOf(runtimeDir.absolutePath))
    }

    private fun invokeMain(className: String, args: Array<String>? = null) {
        val clazz = Class.forName(className)
        if (args == null) {
            clazz.getMethod("main").invoke(null)
        } else {
            clazz.getMethod("main", Array<String>::class.java).invoke(null, args)
        }
    }
}
