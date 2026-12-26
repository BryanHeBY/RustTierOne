package org.rusttier.android.perapp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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

    @Test
    fun headerOnlyInvalidAndUninstalledImportsCannotClearTheDraft() {
        assertNull(PerAppListCodec.parse("proxy"))
        assertNull(PerAppListCodec.parse("bypass\nbad/pkg"))
        val result = PerAppListCodec.preview("proxy\ncom.missing", setOf("com.other")) as PerAppImport.Preview
        assertTrue(result.list.packages.isEmpty())
        assertEquals(1, result.list.uninstalled)
        assertEquals(PerAppImport.CatalogUnavailable, PerAppListCodec.preview("com.a", emptySet()))
    }

    @Test
    fun mixedPreviewSeparatesInvalidDuplicateAndUninstalledRows() {
        val result = PerAppListCodec.preview(
            "allow\ncom.a\ncom..b\ncom.a\ncom.missing\ncom.missing\ncom.bad-foo\n.com.y",
            setOf("com.a"),
        ) as PerAppImport.Preview
        assertTrue(result.list.needsConfirmation)
        assertEquals(ParsedPerAppList(PerAppSelectionMode.Proxy, setOf("com.a"), 3, 2, 1), result.list)
    }

    @Test
    fun importBoundsApplyBeforePruningAndAfterDeduplication() {
        for (count in listOf(0, 1, 4095, 4096, 4097)) {
            val text = (1..count).joinToString("\n") { "com.app$it" }
            if (count > 4096) {
                assertEquals(PerAppImport.TooLarge, PerAppListCodec.preview(text, setOf("com.app1")))
                assertNull(PerAppListCodec.parse(text))
            } else {
                val result = PerAppListCodec.preview(text) as PerAppImport.Preview
                assertEquals(count, result.list.packages.size)
                if (count == 4096) assertEquals(4096, PerAppListCodec.parse("$text\ncom.app1")!!.packages.size)
            }
        }
        assertEquals(PerAppImport.TooLarge, PerAppListCodec.preview("x".repeat(PerAppListCodec.MAX_TEXT_CHARS + 1)))
        assertEquals(PerAppImport.TooLarge, PerAppListCodec.preview("#\n".repeat(PerAppListCodec.MAX_LINES)))
    }
}
