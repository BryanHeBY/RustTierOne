package org.rusttier.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class MoonBinaryInspectorTest {
    private fun validMoonBytes(worldId: Long = 0x000000123456789AL, roots: Int = 1, type: Int = 127): ByteArray {
        val bytes = ByteArray(180)
        bytes[0] = type.toByte()
        for (i in 0 until 8) {
            bytes[1 + i] = ((worldId ushr ((7 - i) * 8)) and 0xffL).toByte()
        }
        bytes[177] = roots.toByte()
        return bytes
    }

    @Test
    fun extractsWorldIdFromValidMoonHeader() {
        assertEquals("000000123456789a", MoonBinaryInspector.inspectWorldId(validMoonBytes()))
        assertEquals("abcdef0123456789", MoonBinaryInspector.inspectWorldId(validMoonBytes(-0x543210fedcba9877L, roots = 4)))
    }

    @Test
    fun rejectsInvalidLengthTypeZeroIdOrRootCount() {
        assertNull(MoonBinaryInspector.inspectWorldId(ByteArray(10)))
        assertNull(MoonBinaryInspector.inspectWorldId(ByteArray(16_385)))
        assertNull(MoonBinaryInspector.inspectWorldId(validMoonBytes(type = 1)))
        assertNull(MoonBinaryInspector.inspectWorldId(validMoonBytes(worldId = 0L)))
        assertNull(MoonBinaryInspector.inspectWorldId(validMoonBytes(roots = 0)))
        assertNull(MoonBinaryInspector.inspectWorldId(validMoonBytes(roots = 5)))
    }
}
