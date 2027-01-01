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

        /**
         * Linear interpolation between two GlassRects for seamless tab transitions.
         */
        fun lerp(a: GlassRect, b: GlassRect, fraction: Float): GlassRect {
            val t = fraction.coerceIn(0f, 1f)
            return GlassRect(
                cx = a.cx + (b.cx - a.cx) * t,
                cy = a.cy + (b.cy - a.cy) * t,
                halfW = a.halfW + (b.halfW - a.halfW) * t,
                halfH = a.halfH + (b.halfH - a.halfH) * t,
                radius = a.radius + (b.radius - a.radius) * t,
            )
        }
    }
}

/**
 * Pure two-phase optical dissolve calculation for 3D backdrop shape switches (~460ms):
 *   Phase 1 (0..half): fade 1 -> 0, scale 1 -> 0.93, twist 0 -> +0.22 rad (old shape)
 *   Nadir (half):      displayedShape swaps to targetShape while invisible (single shape/frame!)
 *   Phase 2 (half..1): fade 0 -> 1, scale 0.93 -> 1, twist -0.22 -> 0 rad (new shape)
 */
@Immutable
data class ShapeTransitionFrame(
    val shapeId: Float,
    val fade: Float,
    val scale: Float,
    val twistRad: Float,
)

fun evaluateShapeTransition(
    fromShapeId: Float,
    toShapeId: Float,
    progress01: Float,
    maxTwistRad: Float = 0.22f,
    minScale: Float = 0.93f,
): ShapeTransitionFrame {
    val p = progress01.coerceIn(0f, 1f)
    if (p >= 1f) return ShapeTransitionFrame(toShapeId, 1f, 1f, 0f)
    if (p <= 0f) return ShapeTransitionFrame(fromShapeId, 1f, 1f, 0f)
    return if (p < 0.5f) {
        val local = p * 2f
        val eased = local * local * (3f - 2f * local)
        ShapeTransitionFrame(
            shapeId = fromShapeId,
            fade = (1f - eased).coerceIn(0f, 1f),
            scale = 1f - (1f - minScale) * eased,
            twistRad = maxTwistRad * eased,
        )
    } else {
        val local = (p - 0.5f) * 2f
        val eased = local * local * (3f - 2f * local)
        ShapeTransitionFrame(
            shapeId = toShapeId,
            fade = eased.coerceIn(0f, 1f),
            scale = minScale + (1f - minScale) * eased,
            twistRad = -maxTwistRad * (1f - eased),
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
    val bgShapeFade: Float = 1f,
    val bgShapeScale: Float = 1f,
    val bgShapeTwist: Float = 0f,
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
    // Smooth fade for Home-only glass elements (orb, nodePill, drawer, wordmark)
    val homeAlpha: Float = 1f,
    // Unified GPU crystal segmented switches (exact same shader material as Node Pill!)
    val switchTracks: List<GlassRect> = emptyList(),
    val switchThumbs: List<GlassRect> = emptyList(),
    // Scene-plane origin-style "astat^core" wordmark anchor
    val wordCenterX: Float = 0f,
    val wordBaselineY: Float = 0f,
    val showHeroWord: Boolean = true,
)
