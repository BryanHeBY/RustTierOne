package org.rusttier.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class HostedMoonInspectionTest {
    @Test
    fun unavailableJniDoesNotCrashTheHostOrEnableImport() {
        // The JVM test classpath has no Android JNI library. Repeated attempts must
        // handle both the first linkage error and a previously failed class init.
        repeat(2) {
            assertFalse(RustTierHostedSession.supportsMoonFileImport)
            assertNull(RustTierHostedSession.inspectMoon(byteArrayOf(127)))
        }
    }

    @Test
    fun inspectionRespectsTheHostPacketWriteFence() {
        HostedFinalWrite.guarded {
            assertThrows(IllegalStateException::class.java) { RustTierHostedSession.inspectMoon(byteArrayOf(1)) }
            assertThrows(IllegalStateException::class.java) { RustTierHostedSession.supportsMoonFileImport }
        }
    }
}
