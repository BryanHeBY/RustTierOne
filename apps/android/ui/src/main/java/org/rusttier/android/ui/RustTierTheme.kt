// Unified RustTier Material 3 theme and extended semantic color tokens for host integration.
package org.rusttier.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance

@Immutable
data class RustTierExtendedColors(
    val positiveContainer: Color,
    val onPositiveContainer: Color,
    val warningContainer: Color,
    val onWarningContainer: Color,
    val planetContainer: Color,
    val onPlanetContainer: Color,
    val moonContainer: Color,
    val onMoonContainer: Color,
    val moonDetailContainer: Color,
    val moonAccent: Color,
    val peerIpChipContainer: Color,
    val peerNameChipContainer: Color,
    val onPeerNameChipContainer: Color,
)

object RustTierThemeDefaults {
    fun lightColorScheme(): ColorScheme = lightColorScheme(
        primary = Color(0xFFA52D1D),
        onPrimary = Color(0xFFFFF9F6),
        background = Color(0xFFFBFAF8),
    )

    fun darkColorScheme(): ColorScheme = darkColorScheme(
        primary = Color(0xFFFFA08B),
        onPrimary = Color(0xFF321810),
        background = Color(0xFF19191B),
        surface = Color(0xFF242427),
        surfaceVariant = Color(0xFF302D2E),
        onSurfaceVariant = Color(0xFFBEB5AF),
    )

    fun colorScheme(darkTheme: Boolean): ColorScheme =
        if (darkTheme) darkColorScheme() else lightColorScheme()

    fun lightExtendedColors(): RustTierExtendedColors = RustTierExtendedColors(
        positiveContainer = Color(0xFFDDF3E5),
        onPositiveContainer = Color(0xFF164831),
        warningContainer = Color(0xFFFFEDC7),
        onWarningContainer = Color(0xFF5C3E00),
        planetContainer = Color(0xFFDFEBFF),
        onPlanetContainer = Color(0xFF224778),
        moonContainer = Color(0xFFF0E4FC),
        onMoonContainer = Color(0xFF57356F),
        moonDetailContainer = Color(0xFFF0E7F7),
        moonAccent = Color(0xFF1B5D9B),
        peerIpChipContainer = Color(0xFFC9DDF1),
        peerNameChipContainer = Color(0xFFDDEBFA),
        onPeerNameChipContainer = Color(0xFF173751),
    )

    fun darkExtendedColors(): RustTierExtendedColors = RustTierExtendedColors(
        positiveContainer = Color(0xFF18382B),
        onPositiveContainer = Color(0xFFAFF1C9),
        warningContainer = Color(0xFF453515),
        onWarningContainer = Color(0xFFFFDF9A),
        planetContainer = Color(0xFF243755),
        onPlanetContainer = Color(0xFFBED7FF),
        moonContainer = Color(0xFF382C4B),
        onMoonContainer = Color(0xFFE7CFFF),
        moonDetailContainer = Color(0xFF332641),
        moonAccent = Color(0xFF8AC8FF),
        peerIpChipContainer = Color(0xFF233A50),
        peerNameChipContainer = Color(0xFF294359),
        onPeerNameChipContainer = Color(0xFFD8E9FF),
    )

    fun extendedColors(darkTheme: Boolean): RustTierExtendedColors =
        if (darkTheme) darkExtendedColors() else lightExtendedColors()
}

val LocalRustTierColors: ProvidableCompositionLocal<RustTierExtendedColors?> =
    staticCompositionLocalOf { null }

object RustTierTheme {
    val colorScheme: ColorScheme
        @Composable
        @ReadOnlyComposable
        get() = MaterialTheme.colorScheme

    val colors: RustTierExtendedColors
        @Composable
        @ReadOnlyComposable
        get() = LocalRustTierColors.current
            ?: RustTierThemeDefaults.extendedColors(MaterialTheme.colorScheme.surface.luminance() < 0.5f)
}

@Composable
fun ProvideRustTierColors(
    colors: RustTierExtendedColors,
    content: @Composable () -> Unit,
) {
    CompositionLocalProvider(LocalRustTierColors provides colors, content = content)
}

@Composable
fun RustTierTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    colorScheme: ColorScheme = RustTierThemeDefaults.colorScheme(darkTheme),
    extendedColors: RustTierExtendedColors = RustTierThemeDefaults.extendedColors(darkTheme),
    typography: Typography = MaterialTheme.typography,
    shapes: Shapes = MaterialTheme.shapes,
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = colorScheme,
        typography = typography,
        shapes = shapes,
    ) {
        ProvideRustTierColors(colors = extendedColors, content = content)
    }
}
