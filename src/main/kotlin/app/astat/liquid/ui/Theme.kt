package app.astat.liquid.ui

import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shadow
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.platform.Font

object LiquidPalette {
    val Void = Color(0xFF040508)
    val TextPrimary = Color(0xFFF6F9FE)
    val TextSecondary = Color(0xFFE0E7F3)
    val TextMuted = Color(0xFFBAC7DB)
    val Hairline = Color(0x22FFFFFF)
    val AccentConnected = Color(0xFF4BE8C0)
    val AccentConnecting = Color(0xFF69AEFF)
    val AccentWarn = Color(0xFFE9BA63)
    val AccentDanger = Color(0xFFEA747E)
    val AccentIdle = Color(0xFFDEE4F0)
    /** Subtle dark optical text drop shadow for effortless contrast over clear fluted glass. */
    val ClearTextShadow = Shadow(color = Color(0xB802040A), offset = Offset(0f, 1.2f), blurRadius = 5f)
}

object LiquidFonts {
    /** Real static Unbounded TTF (Cyrillic + Latin) for brand & key headings. */
    val Brand: FontFamily by lazy {
        loadFamily(
            "fonts/Unbounded-SemiBold.ttf" to FontWeight.SemiBold,
            "fonts/Unbounded-Bold.ttf" to FontWeight.Bold,
        )
    }

    val Display: FontFamily by lazy {
        loadFamily(
            "fonts/SpaceGrotesk-StaticMedium.ttf" to FontWeight.Medium,
            "fonts/SpaceGrotesk-StaticBold.ttf" to FontWeight.Bold,
        )
    }

    val Sans: FontFamily by lazy {
        loadFamily(
            "fonts/Inter-Regular.ttf" to FontWeight.Normal,
            "fonts/Inter-Medium.ttf" to FontWeight.Medium,
            "fonts/Inter-SemiBold.ttf" to FontWeight.SemiBold,
            "fonts/Inter-Bold.ttf" to FontWeight.Bold,
        )
    }

    val Mono: FontFamily by lazy {
        loadFamily(
            "fonts/JetBrainsMono-Medium.ttf" to FontWeight.Medium,
        )
    }

    private fun loadFamily(vararg entries: Pair<String, FontWeight>): FontFamily {
        val loaded = entries.mapNotNull { (resourcePath, weight) ->
            val exists = LiquidFonts::class.java.classLoader.getResource(resourcePath) != null
            if (exists) Font(resource = resourcePath, weight = weight) else null
        }
        return if (loaded.isNotEmpty()) FontFamily(loaded) else FontFamily.SansSerif
    }
}
