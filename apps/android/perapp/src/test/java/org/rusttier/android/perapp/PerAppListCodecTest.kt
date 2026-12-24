package org.rusttier.android.perapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PerAppListCodecTest {
    @Test
    fun encodesAndParsesKnownFormats() {
        val encoded = PerAppListCodec.encode(
            PerAppSelectionMode.Bypass,
            listOf("com.example.z", "com.example.a", "com.example.z"),
        )
        assertEquals("bypass\ncom.example.a\ncom.example.z", encoded)

        val parsed = PerAppListCodec.parse("\uFEFF# header\ntrue\n com.example.b \n\ncom.example.a")!!
        assertEquals(PerAppSelectionMode.Bypass, parsed.selectionMode)
        assertEquals(listOf("com.example.a", "com.example.b"), parsed.packages.toList())

        val allow = PerAppListCodec.parse("allow\ncom.example.x\ninvalid pkg")!!
        assertEquals(PerAppSelectionMode.Proxy, allow.selectionMode)
        assertEquals(setOf("com.example.x"), allow.packages)

        val bare = PerAppListCodec.parse("com.example.only")!!
        assertNull(bare.selectionMode)
        assertEquals(setOf("com.example.only"), bare.packages)
    }

    @Test
    fun returnsNullWhenInputHasNoUsableContent() {
        assertNull(PerAppListCodec.parse("  \n# only comments\n"))
        assertNull(PerAppListCodec.parse("not a valid package"))
    }
}
