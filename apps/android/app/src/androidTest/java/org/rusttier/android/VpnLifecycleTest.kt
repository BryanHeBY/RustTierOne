// Run the real network-selection and foreground service lifecycle on Android.
package org.rusttier.android

import android.content.Intent
import android.graphics.drawable.AdaptiveIconDrawable
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VpnLifecycleTest {
    @Test
    fun switchesProfilesAndStopsCleanly() = runBlocking {
        // A validated fallback outranks both captive Wi-Fi and unvalidated Wi-Fi.
        val validatedCellular = underlayRank(1, validated = true, captive = false)
        assertTrue(validatedCellular > underlayRank(3, validated = false, captive = true))
        assertTrue(validatedCellular > underlayRank(3, validated = false, captive = false))
        assertTrue(underlayRank(3, validated = true, captive = false) > validatedCellular)
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        if (Build.VERSION.SDK_INT >= 26) {
            assertTrue(context.packageManager.getApplicationIcon(context.applicationInfo) is AdaptiveIconDrawable)
        }
        // Ad-hoc ZeroTier networks supply their configuration locally.
        val first = Profile("ff5f645f65000000", "First fixture")
        val second = Profile("ff5f665f67000000", "Second fixture")
        val profiles = Profiles(context)
        profiles.save(first)
        profiles.save(second)
        assertEquals(listOf(first, second), Profiles(context).entries.value)
        val activity = instrumentation.startActivitySync(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )

        try {
            instrumentation.uiAutomation.executeShellCommand(
                "appops set ${context.packageName} ACTIVATE_VPN allow",
            ).let { descriptor ->
                ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { it.readBytes() }
            }
            assertNull(VpnService.prepare(context))
            RustTierVpnService.start(context, first.id)
            val initial = withTimeout(30_000) {
                RustTierVpnService.connection.first { it.profileId == first.id && it.interfaceReady }
            }
            assertNotNull(initial.nodeId)
            assertTrue(initial.addresses.any { it.startsWith("fc") })

            RustTierVpnService.start(context, second.id)
            val switched = withTimeout(30_000) {
                RustTierVpnService.connection.first { it.profileId == second.id && it.interfaceReady }
            }
            assertEquals(initial.nodeId, switched.nodeId)
            assertTrue(switched.addresses.any { it.startsWith("fc") && it !in initial.addresses })

            RustTierVpnService.disconnect(context)
            withTimeout(15_000) {
                RustTierVpnService.connection.first { it.status == "DISCONNECTED" }
            }
            assertEquals(listOf(first, second), Profiles(context).entries.value)
        } finally {
            RustTierVpnService.disconnect(context)
            profiles.remove(first.id)
            profiles.remove(second.id)
            instrumentation.runOnMainSync { activity.finish() }
        }
    }
}
