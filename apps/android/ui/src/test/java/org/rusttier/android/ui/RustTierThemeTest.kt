package org.rusttier.android.ui

import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class RustTierThemeTest {
    @Test
    fun colorSchemesMatchExistingLightAndDarkPalette() {
        val light = RustTierThemeDefaults.colorScheme(darkTheme = false)
        val dark = RustTierThemeDefaults.colorScheme(darkTheme = true)

        assertEquals(Color(0xFFA52D1D), light.primary)
        assertEquals(Color(0xFFFFF9F6), light.onPrimary)
        assertEquals(Color(0xFFFBFAF8), light.background)

        assertEquals(Color(0xFFFFA08B), dark.primary)
        assertEquals(Color(0xFF321810), dark.onPrimary)
        assertEquals(Color(0xFF19191B), dark.background)
        assertEquals(Color(0xFF242427), dark.surface)
        assertEquals(Color(0xFF302D2E), dark.surfaceVariant)
        assertEquals(Color(0xFFBEB5AF), dark.onSurfaceVariant)
    }

    @Test
    fun extendedColorsDifferBetweenLightAndDarkAndSupportOverrides() {
        val light = RustTierThemeDefaults.extendedColors(darkTheme = false)
        val dark = RustTierThemeDefaults.extendedColors(darkTheme = true)

        assertNotEquals(light.positiveContainer, dark.positiveContainer)
        assertNotEquals(light.warningContainer, dark.warningContainer)
        assertNotEquals(light.planetContainer, dark.planetContainer)
        assertNotEquals(light.moonContainer, dark.moonContainer)
        assertNotEquals(light.moonDetailContainer, dark.moonDetailContainer)
        assertNotEquals(light.moonAccent, dark.moonAccent)
        assertNotEquals(light.peerIpChipContainer, dark.peerIpChipContainer)
        assertEquals(Color(0xFFDDEBFA), light.peerNameChipContainer)
        assertEquals(Color(0xFF173751), light.onPeerNameChipContainer)
        assertEquals(Color(0xFF294359), dark.peerNameChipContainer)
        assertEquals(Color(0xFFD8E9FF), dark.onPeerNameChipContainer)
        assertNotEquals(light.peerNameChipContainer, dark.peerNameChipContainer)
        assertNotEquals(light.onPeerNameChipContainer, dark.onPeerNameChipContainer)

        val customAccent = Color(0xFF00AAFF)
        val overridden = light.copy(
            moonAccent = customAccent,
            peerNameChipContainer = customAccent,
            onPeerNameChipContainer = Color.Black,
        )
        assertEquals(customAccent, overridden.moonAccent)
        assertEquals(customAccent, overridden.peerNameChipContainer)
        assertEquals(Color.Black, overridden.onPeerNameChipContainer)
        assertEquals(light.peerIpChipContainer, overridden.peerIpChipContainer)
    }
}
