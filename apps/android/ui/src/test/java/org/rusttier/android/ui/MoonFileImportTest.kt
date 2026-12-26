package org.rusttier.android.ui

import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MoonFileImportTest {
    private val world = "000000123456789a"

    @Test
    fun disablingFileInspectionKeepsManualOrbitAvailable() {
        val host = RustTierHostCapabilities(copyStyle = RustTierCopyStyle.Hosted)
        assertFalse(host.supportsMoonFileImport)
        assertTrue(host.supportsMoonManagement)
        val enabled = host.copy(supportsMoonFileImport = true, supportsMoonProbe = false)
        assertTrue(enabled.supportsMoonFileImport)
        assertTrue(enabled.supportsMoonManagement)
        assertFalse(enabled.supportsMoonProbe)
    }

    @Test
    fun confirmationUsesTheInspectedPayloadAndRequiresAnExactWorldId() {
        val data = byteArrayOf(0x7f, 0, -1, 0x1a)
        val stream = object : ByteArrayInputStream(data) {
            override fun read(bytes: ByteArray, offset: Int, length: Int) = super.read(bytes, offset, minOf(1, length))
        }
        assertEquals(MoonFilePreview(world, "7f00ff1a"), readMoonFile(stream) {
            assertTrue(it.contentEquals(data))
            world
        })
        for (invalid in listOf(null, "123456789a", "0000000000000000", "bad world")) {
            assertNull(readMoonFile(data.inputStream()) { invalid })
        }
        for (size in listOf(0, 16_384, 16_385)) {
            assertNull(readMoonFile(ByteArray(size).inputStream()) { error("unexpected inspection") })
        }
    }
}
