package app.astat.liquid.engine

import androidx.compose.runtime.Immutable

/**
 * Pixel-space geometry for a centered crease-free rounded-box glass element:
 * (cx, cy) = center in physical pixels
 * (halfW, halfH) = half extents in physical pixels
 * radius = corner radius in physical pixels
 */
@Immutable
data class GlassRect(
    val cx: Float = 0f,
    val cy: Float = 0f,
    val halfW: Float = 0f,
    val halfH: Float = 0f,
    val radius: Float = 0f,
) {
    val left: Float get() = cx - halfW
    val right: Float get() = cx + halfW
    val top: Float get() = cy - halfH
    val bottom: Float get() = cy + halfH
    val width: Float get() = halfW * 2f
    val height: Float get() = halfH * 2f

    fun isVisible(): Boolean = halfW > 1f && halfH > 1f

    companion object {
        val Empty = GlassRect()
        fun fromLTRB(left: Float, top: Float, right: Float, bottom: Float, radius: Float): GlassRect =
            GlassRect(
                cx = (left + right) * 0.5f,
                cy = (top + bottom) * 0.5f,
                halfW = ((right - left) * 0.5f).coerceAtLeast(0f),
                halfH = ((bottom - top) * 0.5f).coerceAtLeast(0f),
                radius = radius,
            )
    }
}

/**
 * Unified GPU frame snapshot shared 1:1 between backdrop.sksl, liquid_glass.sksl,
 * and Compose overlays. Structural geometry stays pixel-snapped to prevent shimmer.
 */
@Immutable
data class GlassFrame(
    val widthPx: Float,
    val heightPx: Float,
    val scale: Float,
    val timeSec: Float,
    val pointerX: Float,
    val pointerY: Float,
    val pointerActive: Float,
    val connectMix: Float,
    val connectingPulse: Float,
    // Customizable live abstract backdrop palette uniforms
    val bgBaseRgb: Int,
    val bgPrimaryRgb: Int,
    val bgSecondaryRgb: Int,
    val bgHighlightRgb: Int,
    val bgSeed: Float,
    val bgHueShiftRad: Float,
    val bgIntensity: Float,
    val bgShapeId: Float = 0f,
    val rgbRibbonStrength: Float = 0.45f,
    val fluteStrength: Float,
    val isResizingFast: Boolean = false,
    // Persistent left fluted-glass navigation rail + subtle slim active capsule
    val navRail: GlassRect,
    // Dynamic fluted-glass cards for the active screen
    val card0: GlassRect = GlassRect.Empty,
    val card1: GlassRect = GlassRect.Empty,
    val card2: GlassRect = GlassRect.Empty,
    val card3: GlassRect = GlassRect.Empty,
    val card4: GlassRect = GlassRect.Empty,
    // Home optical Connect Lens orb + satellite droplet (smin liquid merge)
    val orb: GlassRect = GlassRect.Empty,
    val orbHover: Float = 0f,
    val orbPress: Float = 0f,
    val satX: Float = 0f,
    val satY: Float = 0f,
    val satRadius: Float = 0f,
    val satMergeK: Float = 0f,
    // Home Node Pill + morphing liquid drawer (smin bridge)
    val nodePill: GlassRect = GlassRect.Empty,
    val drawer: GlassRect = GlassRect.Empty,
    val drawerOpen: Float = 0f,
    // Unified GPU crystal segmented switches (exact same shader material as Node Pill!)
    val switchTracks: List<GlassRect> = emptyList(),
    val switchThumbs: List<GlassRect> = emptyList(),
    // Scene-plane origin-style "astat^core" wordmark anchor
    val wordCenterX: Float = 0f,
    val wordBaselineY: Float = 0f,
    val showHeroWord: Boolean = true,
)
