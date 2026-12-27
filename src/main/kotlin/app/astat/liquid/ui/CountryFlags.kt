package app.astat.liquid.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.util.Locale

private val KNOWN_FLAGS = setOf(
    "NL", "DE", "FI", "SE", "GB", "UK", "PL", "FR", "CH", "US", "JP", "SG", "TR", "KZ",
    "RU", "AT", "CZ", "EE", "LV", "LT", "NO", "IT", "ES", "CA", "HK", "KR", "UA", "MD",
    "IN", "BR", "AU", "AE", "RO", "BG", "RS", "IL", "TH", "VN", "ID", "BY", "GE", "AM", "UZ", "HU", "IE", "PT", "BE",
)

fun formatDataGb(gb: Float): String {
    val safe = gb.coerceAtLeast(0f)
    return if (safe >= 1000f) "%.2f ТБ".format(Locale.US, safe / 1024f)
    else "%.1f ГБ".format(Locale.US, safe)
}

fun formatQuotaLabel(usedGb: Float, totalGb: Float): String =
    if (totalGb > 0f) "${formatDataGb(usedGb)} / ${formatDataGb(totalGb)}"
    else "${formatDataGb(usedGb)} · безлимит"

@Composable
fun CountryFlagBadge(
    countryCode: String,
    widthDp: Dp = 22.dp,
    heightDp: Dp = 15.dp,
    modifier: Modifier = Modifier,
) {
    val cc = when (val upper = countryCode.uppercase(Locale.ROOT).trim()) {
        "UK" -> "GB"
        else -> upper
    }
    val shape = RoundedCornerShape(3.5.dp)
    if (cc !in KNOWN_FLAGS) {
        Box(
            modifier = modifier
                .size(widthDp, heightDp)
                .clip(shape)
                .background(Color.White.copy(alpha = 0.11f))
                .border(0.6.dp, Color.White.copy(alpha = 0.22f), shape),
            contentAlignment = Alignment.Center,
        ) {
            BasicText(
                cc.take(2).ifBlank { "—" },
                style = TextStyle(
                    fontFamily = LiquidFonts.Mono,
                    fontWeight = FontWeight.Medium,
                    fontSize = 8.sp,
                    color = LiquidPalette.TextPrimary,
                ),
            )
        }
        return
    }

    Box(
        modifier = modifier
            .size(widthDp, heightDp)
            .clip(shape)
            .border(0.6.dp, Color.White.copy(alpha = 0.22f), shape),
    ) {
        Canvas(modifier = Modifier.matchParentSize()) {
            val w = size.width
            val h = size.height

            fun hStripes(c1: Long, c2: Long, c3: Long) {
                drawRect(Color(c1), Offset.Zero, Size(w, h / 3f + 0.5f))
                drawRect(Color(c2), Offset(0f, h / 3f), Size(w, h / 3f + 0.5f))
                drawRect(Color(c3), Offset(0f, h * 2f / 3f), Size(w, h / 3f + 0.5f))
            }

            fun vStripes(c1: Long, c2: Long, c3: Long) {
                drawRect(Color(c1), Offset.Zero, Size(w / 3f + 0.5f, h))
                drawRect(Color(c2), Offset(w / 3f, 0f), Size(w / 3f + 0.5f, h))
                drawRect(Color(c3), Offset(w * 2f / 3f, 0f), Size(w / 3f + 0.5f, h))
            }

            when (cc) {
                "NL" -> hStripes(0xFFAE1C28, 0xFFF7F7F7, 0xFF21468B)
                "DE" -> hStripes(0xFF151515, 0xFFDD0000, 0xFFFFCE00)
                "RU" -> hStripes(0xFFF7F7F7, 0xFF0039A6, 0xFFD52B1E)
                "AT" -> hStripes(0xFFED2939, 0xFFF7F7F7, 0xFFED2939)
                "EE" -> hStripes(0xFF0072CE, 0xFF141414, 0xFFF7F7F7)
                "LV" -> {
                    drawRect(Color(0xFF9E3039), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFFF7F7F7), Offset(0f, h * 0.40f), Size(w, h * 0.20f))
                }
                "LT" -> hStripes(0xFFFDB913, 0xFF006A44, 0xFFC1272D)
                "FR" -> vStripes(0xFF002395, 0xFFF7F7F7, 0xFFED2939)
                "IT" -> vStripes(0xFF009246, 0xFFF7F7F7, 0xFFCE2B37)
                "MD" -> vStripes(0xFF0046AE, 0xFFFFD200, 0xFFCC092F)
                "PL" -> {
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w, h * 0.5f + 0.5f))
                    drawRect(Color(0xFFDC143C), Offset(0f, h * 0.5f), Size(w, h * 0.5f + 0.5f))
                }
                "UA" -> {
                    drawRect(Color(0xFF005BBB), Offset.Zero, Size(w, h * 0.5f + 0.5f))
                    drawRect(Color(0xFFFFD500), Offset(0f, h * 0.5f), Size(w, h * 0.5f + 0.5f))
                }
                "FI" -> {
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFF003580), Offset(w * 0.28f, 0f), Size(w * 0.17f, h))
                    drawRect(Color(0xFF003580), Offset(0f, h * 0.37f), Size(w, h * 0.26f))
                }
                "SE" -> {
                    drawRect(Color(0xFF006AA7), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFFFECC00), Offset(w * 0.28f, 0f), Size(w * 0.16f, h))
                    drawRect(Color(0xFFFECC00), Offset(0f, h * 0.39f), Size(w, h * 0.22f))
                }
                "NO" -> {
                    drawRect(Color(0xFFBA0C2F), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFFF7F7F7), Offset(w * 0.26f, 0f), Size(w * 0.22f, h))
                    drawRect(Color(0xFFF7F7F7), Offset(0f, h * 0.34f), Size(w, h * 0.32f))
                    drawRect(Color(0xFF00205B), Offset(w * 0.31f, 0f), Size(w * 0.12f, h))
                    drawRect(Color(0xFF00205B), Offset(0f, h * 0.41f), Size(w, h * 0.18f))
                }
                "CH" -> {
                    drawRect(Color(0xFFD52B1E), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFFF7F7F7), Offset(w * 0.42f, h * 0.20f), Size(w * 0.16f, h * 0.60f))
                    drawRect(Color(0xFFF7F7F7), Offset(w * 0.29f, h * 0.38f), Size(w * 0.42f, h * 0.24f))
                }
                "GB" -> {
                    drawRect(Color(0xFF012169), Offset.Zero, Size(w, h))
                    drawLine(Color(0xFFF7F7F7), Offset(0f, 0f), Offset(w, h), strokeWidth = h * 0.24f)
                    drawLine(Color(0xFFF7F7F7), Offset(w, 0f), Offset(0f, h), strokeWidth = h * 0.24f)
                    drawLine(Color(0xFFC8102E), Offset(0f, 0f), Offset(w, h), strokeWidth = h * 0.10f)
                    drawLine(Color(0xFFC8102E), Offset(w, 0f), Offset(0f, h), strokeWidth = h * 0.10f)
                    drawRect(Color(0xFFF7F7F7), Offset(w * 0.40f, 0f), Size(w * 0.20f, h))
                    drawRect(Color(0xFFF7F7F7), Offset(0f, h * 0.35f), Size(w, h * 0.30f))
                    drawRect(Color(0xFFC8102E), Offset(w * 0.44f, 0f), Size(w * 0.12f, h))
                    drawRect(Color(0xFFC8102E), Offset(0f, h * 0.41f), Size(w, h * 0.18f))
                }
                "CZ" -> {
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w, h * 0.5f + 0.5f))
                    drawRect(Color(0xFFD7141A), Offset(0f, h * 0.5f), Size(w, h * 0.5f + 0.5f))
                    val tri = Path().apply {
                        moveTo(0f, 0f)
                        lineTo(w * 0.48f, h * 0.5f)
                        lineTo(0f, h)
                        close()
                    }
                    drawPath(tri, Color(0xFF11457E))
                }
                "ES" -> {
                    drawRect(Color(0xFFAA151B), Offset.Zero, Size(w, h * 0.25f + 0.5f))
                    drawRect(Color(0xFFF1BF00), Offset(0f, h * 0.25f), Size(w, h * 0.50f + 0.5f))
                    drawRect(Color(0xFFAA151B), Offset(0f, h * 0.75f), Size(w, h * 0.25f + 0.5f))
                }
                "US" -> {
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w, h))
                    val sh = h / 7f
                    for (i in 0..6) {
                        if (i % 2 == 0) drawRect(Color(0xFFB22234), Offset(0f, i * sh), Size(w, sh + 0.4f))
                    }
                    drawRect(Color(0xFF3C3B6E), Offset.Zero, Size(w * 0.44f, h * 0.56f))
                    for (r in 0..2) for (c in 0..2) {
                        drawCircle(Color(0xFFF7F7F7), h * 0.045f, Offset(w * (0.09f + c * 0.13f), h * (0.14f + r * 0.14f)))
                    }
                }
                "JP" -> {
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w, h))
                    drawCircle(Color(0xFFBC002D), h * 0.30f, Offset(w * 0.5f, h * 0.5f))
                }
                "KR" -> {
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w, h))
                    drawArc(Color(0xFFCD2E3A), 180f, 180f, true, Offset(w * 0.5f - h * 0.24f, h * 0.26f), Size(h * 0.48f, h * 0.48f))
                    drawArc(Color(0xFF0047A0), 0f, 180f, true, Offset(w * 0.5f - h * 0.24f, h * 0.26f), Size(h * 0.48f, h * 0.48f))
                }
                "SG" -> {
                    drawRect(Color(0xFFEF3340), Offset.Zero, Size(w, h * 0.5f + 0.5f))
                    drawRect(Color(0xFFF7F7F7), Offset(0f, h * 0.5f), Size(w, h * 0.5f + 0.5f))
                    drawCircle(Color(0xFFF7F7F7), h * 0.16f, Offset(w * 0.22f, h * 0.25f))
                    drawCircle(Color(0xFFEF3340), h * 0.14f, Offset(w * 0.27f, h * 0.25f))
                }
                "TR" -> {
                    drawRect(Color(0xFFE30A17), Offset.Zero, Size(w, h))
                    drawCircle(Color(0xFFF7F7F7), h * 0.25f, Offset(w * 0.36f, h * 0.5f))
                    drawCircle(Color(0xFFE30A17), h * 0.20f, Offset(w * 0.41f, h * 0.5f))
                    drawCircle(Color(0xFFF7F7F7), h * 0.08f, Offset(w * 0.59f, h * 0.5f))
                }
                "KZ" -> {
                    drawRect(Color(0xFF00AFCA), Offset.Zero, Size(w, h))
                    drawCircle(Color(0xFFFEC50C), h * 0.22f, Offset(w * 0.5f, h * 0.48f))
                    drawRect(Color(0xFFFEC50C), Offset(w * 0.06f, 0f), Size(w * 0.06f, h))
                }
                "CA" -> {
                    drawRect(Color(0xFFD80621), Offset.Zero, Size(w * 0.25f, h))
                    drawRect(Color(0xFFF7F7F7), Offset(w * 0.25f, 0f), Size(w * 0.50f, h))
                    drawRect(Color(0xFFD80621), Offset(w * 0.75f, 0f), Size(w * 0.25f, h))
                    drawCircle(Color(0xFFD80621), h * 0.18f, Offset(w * 0.5f, h * 0.5f))
                }
                "HK" -> {
                    drawRect(Color(0xFFDE2910), Offset.Zero, Size(w, h))
                    drawCircle(Color(0xFFF7F7F7), h * 0.20f, Offset(w * 0.5f, h * 0.5f))
                    drawCircle(Color(0xFFDE2910), h * 0.06f, Offset(w * 0.5f, h * 0.5f))
                }
                "IN" -> {
                    hStripes(0xFFFF9933, 0xFFF7F7F7, 0xFF138808)
                    drawCircle(Color(0xFF000080), h * 0.13f, Offset(w * 0.5f, h * 0.5f))
                    drawCircle(Color(0xFFF7F7F7), h * 0.08f, Offset(w * 0.5f, h * 0.5f))
                }
                "BR" -> {
                    drawRect(Color(0xFF009B3A), Offset.Zero, Size(w, h))
                    val diamond = Path().apply {
                        moveTo(w * 0.5f, h * 0.14f)
                        lineTo(w * 0.86f, h * 0.5f)
                        lineTo(w * 0.5f, h * 0.86f)
                        lineTo(w * 0.14f, h * 0.5f)
                        close()
                    }
                    drawPath(diamond, Color(0xFFFEDF00))
                    drawCircle(Color(0xFF002776), h * 0.21f, Offset(w * 0.5f, h * 0.5f))
                }
                "HU" -> hStripes(0xFFCD2A3E, 0xFFF7F7F7, 0xFF436F4D)
                "BG" -> hStripes(0xFFF7F7F7, 0xFF00966E, 0xFFD62612)
                "RO" -> vStripes(0xFF002B7F, 0xFFFCD116, 0xFFCE1126)
                "BE" -> vStripes(0xFF151515, 0xFFFDDA24, 0xFFEF3340)
                "IE" -> vStripes(0xFF169B62, 0xFFF7F7F7, 0xFFFF883E)
                "PT" -> {
                    drawRect(Color(0xFF006600), Offset.Zero, Size(w * 0.40f, h))
                    drawRect(Color(0xFFFF0000), Offset(w * 0.40f, 0f), Size(w * 0.60f, h))
                    drawCircle(Color(0xFFFFCC00), h * 0.18f, Offset(w * 0.40f, h * 0.5f))
                }
                "ID" -> {
                    drawRect(Color(0xFFCE1126), Offset.Zero, Size(w, h * 0.5f + 0.5f))
                    drawRect(Color(0xFFF7F7F7), Offset(0f, h * 0.5f), Size(w, h * 0.5f + 0.5f))
                }
                "TH" -> {
                    drawRect(Color(0xFFA51931), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFFF4F5F8), Offset(0f, h * 0.17f), Size(w, h * 0.66f))
                    drawRect(Color(0xFF2D2A4A), Offset(0f, h * 0.33f), Size(w, h * 0.34f))
                }
                "VN" -> {
                    drawRect(Color(0xFFDA251D), Offset.Zero, Size(w, h))
                    drawCircle(Color(0xFFFFFF00), h * 0.22f, Offset(w * 0.5f, h * 0.5f))
                }
                "AE" -> {
                    hStripes(0xFF00732F, 0xFFF7F7F7, 0xFF151515)
                    drawRect(Color(0xFFFF0000), Offset.Zero, Size(w * 0.25f, h))
                }
                "IL" -> {
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFF0038B8), Offset(0f, h * 0.12f), Size(w, h * 0.15f))
                    drawRect(Color(0xFF0038B8), Offset(0f, h * 0.73f), Size(w, h * 0.15f))
                    drawCircle(Color(0xFF0038B8), h * 0.16f, Offset(w * 0.5f, h * 0.5f))
                    drawCircle(Color(0xFFF7F7F7), h * 0.10f, Offset(w * 0.5f, h * 0.5f))
                }
                "RS" -> hStripes(0xFFC6363C, 0xFF0C4076, 0xFFF7F7F7)
                "BY" -> {
                    drawRect(Color(0xFFD22730), Offset.Zero, Size(w, h * 0.67f))
                    drawRect(Color(0xFF009739), Offset(0f, h * 0.67f), Size(w, h * 0.33f))
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w * 0.14f, h))
                }
                "GE" -> {
                    drawRect(Color(0xFFF7F7F7), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFFFF0000), Offset(w * 0.42f, 0f), Size(w * 0.16f, h))
                    drawRect(Color(0xFFFF0000), Offset(0f, h * 0.38f), Size(w, h * 0.24f))
                }
                "AM" -> hStripes(0xFFD90012, 0xFF0033A0, 0xFFF2A800)
                "UZ" -> hStripes(0xFF1EB53A, 0xFFF7F7F7, 0xFF0099B5).also {
                    drawRect(Color(0xFF0099B5), Offset.Zero, Size(w, h / 3f + 0.5f))
                    drawRect(Color(0xFF1EB53A), Offset(0f, h * 2f / 3f), Size(w, h / 3f + 0.5f))
                }
                "AU" -> {
                    drawRect(Color(0xFF00008B), Offset.Zero, Size(w, h))
                    drawRect(Color(0xFFF7F7F7), Offset(w * 0.18f, 0f), Size(w * 0.08f, h * 0.5f))
                    drawRect(Color(0xFFF7F7F7), Offset(0f, h * 0.19f), Size(w * 0.44f, h * 0.12f))
                    drawRect(Color(0xFFFF0000), Offset(w * 0.20f, 0f), Size(w * 0.04f, h * 0.5f))
                    drawRect(Color(0xFFFF0000), Offset(0f, h * 0.22f), Size(w * 0.44f, h * 0.06f))
                    drawCircle(Color(0xFFF7F7F7), h * 0.09f, Offset(w * 0.72f, h * 0.32f))
                    drawCircle(Color(0xFFF7F7F7), h * 0.08f, Offset(w * 0.76f, h * 0.68f))
                }
            }
        }
    }
}
