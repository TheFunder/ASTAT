package app.astat.liquid.engine

import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.skiaCanvas
import org.jetbrains.skia.Data
import org.jetbrains.skia.FilterTileMode
import org.jetbrains.skia.Font
import org.jetbrains.skia.FontEdging
import org.jetbrains.skia.FontHinting
import org.jetbrains.skia.FontMgr
import org.jetbrains.skia.ImageFilter
import org.jetbrains.skia.Paint
import org.jetbrains.skia.PaintMode
import org.jetbrains.skia.RRect
import org.jetbrains.skia.Rect
import org.jetbrains.skia.RuntimeShaderBuilder
import org.jetbrains.skia.Typeface
import kotlin.math.abs
import kotlin.math.roundToInt

/**
 * Multi-pass Skia GPU ImageFilter DAG renderer (zero CPU readbacks):
 *   Pass 1: Live sculptural 3D/SDF backdrop.sksl + origin-inspired "astat^core" (Unbounded).
 *   Pass 2: Lightweight cached GPU Gaussian blur pyramid (fast single blur during resize!).
 *   Pass 3: liquid_glass.sksl applies Nothing-style vertical fluted micro-lenses across all
 *           cards + crease-free sdSmoothBox edges + smooth convex Connect Lens orb.
 */
class LiquidGlassRenderer(
    private val shaders: ShaderLibrary,
) {
    private val backdropBuilder = RuntimeShaderBuilder(shaders.backdropEffect)
    private val glassBuilder = RuntimeShaderBuilder(shaders.liquidGlassEffect)

    private val brandTypeface: Typeface = loadTypeface("/fonts/Unbounded-Bold.ttf")
    private val coreTypeface: Typeface = loadTypeface("/fonts/Unbounded-SemiBold.ttf")

    private val backdropPaint = Paint().apply { isAntiAlias = true }
    private val textPaint = Paint().apply { isAntiAlias = true }
    private val layerPaint = Paint().apply { isAntiAlias = true }
    private val fastFillPaint = Paint().apply {
        isAntiAlias = true
        mode = PaintMode.FILL
    }
    private val fastStrokePaint = Paint().apply {
        isAntiAlias = true
        mode = PaintMode.STROKE
    }
    private val glassShaderNames = arrayOf("uSharp", "uBlurSoft", "uBlurDeep")
    private val glassInputs = arrayOfNulls<ImageFilter?>(3)

    private var cachedSoftBlur: ImageFilter? = null
    private var cachedDeepBlur: ImageFilter? = null
    private var cachedFastBlur: ImageFilter? = null
    private var cachedHeroFont: Font? = null
    private var cachedSubFont: Font? = null
    private var cachedHeroWidth: Float = 0f
    private var cachedSubWidth: Float = 0f
    private var cachedScale: Float = -1f

    private fun rgbR(hex: Int): Float = ((hex shr 16) and 0xFF) / 255f
    private fun rgbG(hex: Int): Float = ((hex shr 8) and 0xFF) / 255f
    private fun rgbB(hex: Int): Float = (hex and 0xFF) / 255f

    fun render(
        drawScope: DrawScope,
        frame: GlassFrame,
        connected: Boolean,
        connecting: Boolean,
    ) {
        drawScope.drawIntoCanvas { composeCanvas ->
            val canvas = composeCanvas.skiaCanvas
            val w = frame.widthPx
            val h = frame.heightPx
            val s = frame.scale.coerceAtLeast(0.5f)
            if (w <= 4f || h <= 4f) return@drawIntoCanvas

            // Rebuild cached GPU filters & Font objects ONLY on DPI scale change (zero per-frame churn!)
            if (abs(cachedScale - s) > 0.01f || cachedSoftBlur == null) {
                cachedSoftBlur?.close()
                cachedDeepBlur?.close()
                cachedFastBlur?.close()
                cachedHeroFont?.close()
                cachedSubFont?.close()

                // Lighter, crisper blur kernels so thick fluted glass shows sharp stepped refraction!
                // Cap sigma on ultra-high-DPI 4K monitors to avoid bloated Gaussian tap counts with near-zero visual delta.
                val softSigma = (3.2f * s).coerceAtMost(5.2f)
                val deepSigma = (9.5f * s).coerceAtMost(14.0f)
                val fastSigma = (2.6f * s).coerceAtMost(4.2f)
                cachedSoftBlur = ImageFilter.makeBlur(softSigma, softSigma, FilterTileMode.CLAMP)
                cachedDeepBlur = ImageFilter.makeBlur(deepSigma, deepSigma, FilterTileMode.CLAMP)
                cachedFastBlur = ImageFilter.makeBlur(fastSigma, fastSigma, FilterTileMode.CLAMP)

                val hf = Font(brandTypeface, (68f * s).roundToInt().toFloat()).apply {
                    isSubpixel = true
                    edging = FontEdging.ANTI_ALIAS
                    hinting = FontHinting.NORMAL
                }
                val sf = Font(coreTypeface, (13.5f * s).roundToInt().toFloat()).apply {
                    isSubpixel = true
                    edging = FontEdging.ANTI_ALIAS
                    hinting = FontHinting.NORMAL
                }
                cachedHeroFont = hf
                cachedSubFont = sf
                cachedHeroWidth = hf.measureTextWidth("astat")
                cachedSubWidth = sf.measureTextWidth("core")
                cachedScale = s
            }

            // 1. Live sculptural 3D backdrop uniforms (instant palette & hue updates!)
            backdropBuilder.apply {
                uniform("uResolution", w, h)
                uniform("uScale", s)
                uniform("uTime", frame.timeSec)
                uniform("uPointer", frame.pointerX, frame.pointerY)
                uniform("uPointerActive", frame.pointerActive)
                uniform("uConnectMix", frame.connectMix)
                uniform("uConnectingPulse", frame.connectingPulse)
                uniform("uBaseColor", rgbR(frame.bgBaseRgb), rgbG(frame.bgBaseRgb), rgbB(frame.bgBaseRgb))
                uniform("uPrimaryColor", rgbR(frame.bgPrimaryRgb), rgbG(frame.bgPrimaryRgb), rgbB(frame.bgPrimaryRgb))
                uniform("uSecondaryColor", rgbR(frame.bgSecondaryRgb), rgbG(frame.bgSecondaryRgb), rgbB(frame.bgSecondaryRgb))
                uniform("uHighlightColor", rgbR(frame.bgHighlightRgb), rgbG(frame.bgHighlightRgb), rgbB(frame.bgHighlightRgb))
                uniform("uSeed", frame.bgSeed)
                uniform("uHueShift", frame.bgHueShiftRad)
                uniform("uIntensity", frame.bgIntensity)
                uniform("uShapeId", frame.bgShapeId)
                uniform("uShapeFade", frame.bgShapeFade)
                uniform("uShapeScale", frame.bgShapeScale)
                uniform("uShapeTwist", frame.bgShapeTwist)
            }

            // 2. Fluted liquid glass uniforms
            glassBuilder.apply {
                uniform("uResolution", w, h)
                uniform("uScale", s)
                uniform("uTime", frame.timeSec)
                uniform("uPointer", frame.pointerX, frame.pointerY)
                uniform("uConnectMix", frame.connectMix)
                uniform("uConnectingPulse", frame.connectingPulse)
                uniform("uFluteStrength", frame.fluteStrength)

                uniform("uNavRailRect", frame.navRail.cx, frame.navRail.cy, frame.navRail.halfW, frame.navRail.halfH)
                uniform("uNavRailRadius", frame.navRail.radius)

                uniform("uCard0Rect", frame.card0.cx, frame.card0.cy, frame.card0.halfW, frame.card0.halfH)
                uniform("uCard0Radius", frame.card0.radius)
                uniform("uCard1Rect", frame.card1.cx, frame.card1.cy, frame.card1.halfW, frame.card1.halfH)
                uniform("uCard1Radius", frame.card1.radius)
                uniform("uCard2Rect", frame.card2.cx, frame.card2.cy, frame.card2.halfW, frame.card2.halfH)
                uniform("uCard2Radius", frame.card2.radius)
                uniform("uCard3Rect", frame.card3.cx, frame.card3.cy, frame.card3.halfW, frame.card3.halfH)
                uniform("uCard3Radius", frame.card3.radius)
                uniform("uCard4Rect", frame.card4.cx, frame.card4.cy, frame.card4.halfW, frame.card4.halfH)
                uniform("uCard4Radius", frame.card4.radius)

                uniform("uOrbRect", frame.orb.cx, frame.orb.cy, frame.orb.halfW, frame.orb.halfH)
                uniform("uOrbHover", frame.orbHover)
                uniform("uOrbPress", frame.orbPress)
                uniform("uSatellite", frame.satX, frame.satY, frame.satRadius, frame.satMergeK)

                uniform("uNodePillRect", frame.nodePill.cx, frame.nodePill.cy, frame.nodePill.halfW, frame.nodePill.halfH)
                uniform("uNodePillRadius", frame.nodePill.radius)
                uniform("uDrawerRect", frame.drawer.cx, frame.drawer.cy, frame.drawer.halfW, frame.drawer.halfH)
                uniform("uDrawerOpen", frame.drawerOpen)
                uniform("uHomeAlpha", frame.homeAlpha.coerceIn(0f, 1f))

                // Up to 6 unified crystal segmented switches (track + sliding animated thumb)
                for (i in 0 until 6) {
                    val tr = frame.switchTracks.getOrNull(i) ?: GlassRect.Empty
                    val th = frame.switchThumbs.getOrNull(i) ?: GlassRect.Empty
                    uniform("uSw${i}T", tr.cx, tr.cy, tr.halfW, tr.halfH)
                    uniform("uSw${i}K", th.cx, th.cy, th.halfW, th.halfH)
                }
            }

            val bounds = Rect.makeWH(w, h)

            // Fast zero-saveLayer / zero-blur path during active border drag so Skiko D3D12
            // never reallocates offscreen render targets or Gaussian blur pyramids per pixel.
            if (frame.isResizingFast) {
                canvas.save()
                val mat = canvas.localToDeviceAsMatrix33
                val sx = mat.mat[0]
                val sy = mat.mat[4]
                if (abs(sx) > 0.001f && abs(sy) > 0.001f) {
                    canvas.scale(1f / sx, 1f / sy)
                }

                val backdropShader = backdropBuilder.makeShader()
                try {
                    backdropPaint.shader = backdropShader
                    canvas.drawRect(bounds, backdropPaint)
                } finally {
                    backdropPaint.shader = null
                    backdropShader.close()
                }

                drawHeroWord(canvas, frame, s)
                drawFastGlassCards(canvas, frame, s)
                canvas.restore()
                return@drawIntoCanvas
            }

            // Full multi-pass fluted Liquid Glass 2.0 DAG when idle/settled or animating normally
            glassInputs[0] = null
            glassInputs[1] = cachedSoftBlur
            glassInputs[2] = cachedDeepBlur

            val glassFilter = ImageFilter.makeRuntimeShader(
                runtimeShaderBuilder = glassBuilder,
                shaderNames = glassShaderNames,
                inputs = glassInputs,
            )

            try {
                canvas.save()
                val mat = canvas.localToDeviceAsMatrix33
                val sx = mat.mat[0]
                val sy = mat.mat[4]
                if (abs(sx) > 0.001f && abs(sy) > 0.001f) {
                    canvas.scale(1f / sx, 1f / sy)
                }

                layerPaint.imageFilter = glassFilter
                canvas.saveLayer(bounds, layerPaint)

                // PASS 1: Sculptural 3D abstract backdrop
                val backdropShader = backdropBuilder.makeShader()
                try {
                    backdropPaint.shader = backdropShader
                    canvas.drawRect(bounds, backdropPaint)
                } finally {
                    backdropPaint.shader = null
                    backdropShader.close()
                }

                drawHeroWord(canvas, frame, s)

                canvas.restore()
                layerPaint.imageFilter = null
                canvas.restore()
            } finally {
                glassFilter.close()
            }
        }
    }

    private fun drawHeroWord(canvas: org.jetbrains.skia.Canvas, frame: GlassFrame, s: Float) {
        // Origin-inspired lowercase "astat^core" — composite width centered symmetrically!
        // Stays pure neutral silver/white regardless of VPN state (no aggressive color tinting).
        val wordAlpha = frame.homeAlpha.coerceIn(0f, 1f)
        if (!frame.showHeroWord || wordAlpha <= 0.01f) return
        val hf = cachedHeroFont ?: return
        val sf = cachedSubFont ?: return
        val gapPx = 5f * s
        val totalW = cachedHeroWidth + gapPx + cachedSubWidth
        val wordX = (frame.wordCenterX - totalW * 0.5f).roundToInt().toFloat()
        val wordY = frame.wordBaselineY.roundToInt().toFloat()
        val coreX = (wordX + cachedHeroWidth + gapPx).roundToInt().toFloat()
        val coreY = (wordY - 34f * s).roundToInt().toFloat()

        // Subtle grounded shadow keeps crisp contrast over bright sculptural crests
        val shadowA = (0x42 * wordAlpha).roundToInt().coerceIn(0, 255)
        val mainA = (0xEA * wordAlpha).roundToInt().coerceIn(0, 255)
        val coreA = (0xC6 * wordAlpha).roundToInt().coerceIn(0, 255)
        textPaint.color = (shadowA shl 24) or 0x04070D
        canvas.drawString("astat", wordX, wordY + 2f * s, hf, textPaint)
        canvas.drawString("core", coreX, coreY + 1.5f * s, sf, textPaint)

        textPaint.color = (mainA shl 24) or 0xF2F5FA
        canvas.drawString("astat", wordX, wordY, hf, textPaint)

        // Refined superscript "core" tucked right beside the shoulder of "t"
        textPaint.color = (coreA shl 24) or 0xE6ECF4
        canvas.drawString("core", coreX, coreY, sf, textPaint)
    }

    private fun drawFastCard(
        canvas: org.jetbrains.skia.Canvas,
        rect: GlassRect,
        s: Float,
        fillAlpha: Float = 0.62f,
        strokeAlpha: Float = 0.14f,
    ) {
        if (!rect.isVisible() || fillAlpha <= 0.01f) return
        val rr = RRect.makeXYWH(rect.left, rect.top, rect.width, rect.height, rect.radius)
        val fa = (fillAlpha * 255f).roundToInt().coerceIn(0, 255)
        val sa = (strokeAlpha * 255f).roundToInt().coerceIn(0, 255)
        fastFillPaint.color = (fa shl 24) or 0x0B111C
        canvas.drawRRect(rr, fastFillPaint)
        fastStrokePaint.strokeWidth = (1f * s).coerceAtLeast(1f)
        fastStrokePaint.color = (sa shl 24) or 0xFFFFFF
        canvas.drawRRect(rr, fastStrokePaint)
    }

    private fun drawFastGlassCards(canvas: org.jetbrains.skia.Canvas, frame: GlassFrame, s: Float) {
        drawFastCard(canvas, frame.navRail, s, fillAlpha = 0.58f, strokeAlpha = 0.14f)
        drawFastCard(canvas, frame.card0, s, fillAlpha = 0.56f, strokeAlpha = 0.15f)
        drawFastCard(canvas, frame.card1, s, fillAlpha = 0.58f, strokeAlpha = 0.14f)
        drawFastCard(canvas, frame.card2, s, fillAlpha = 0.58f, strokeAlpha = 0.14f)
        drawFastCard(canvas, frame.card3, s, fillAlpha = 0.58f, strokeAlpha = 0.13f)
        drawFastCard(canvas, frame.card4, s, fillAlpha = 0.58f, strokeAlpha = 0.13f)
        val ha = frame.homeAlpha.coerceIn(0f, 1f)
        if (ha > 0.02f) {
            drawFastCard(canvas, frame.nodePill, s, fillAlpha = 0.68f * ha, strokeAlpha = 0.16f * ha)
            if (frame.drawerOpen > 0.04f) {
                val da = (frame.drawerOpen * ha).coerceIn(0f, 1f)
                drawFastCard(canvas, frame.drawer, s, fillAlpha = 0.78f * da, strokeAlpha = 0.16f * da)
            }
            if (frame.orb.isVisible()) {
                val fa = (0.72f * ha * 255f).roundToInt().coerceIn(0, 255)
                val sa = (0.24f * ha * 255f).roundToInt().coerceIn(0, 255)
                val r = frame.orb.halfW.coerceAtMost(frame.orb.halfH)
                fastFillPaint.color = (fa shl 24) or 0x111A29
                canvas.drawCircle(frame.orb.cx, frame.orb.cy, r, fastFillPaint)
                fastStrokePaint.strokeWidth = (1.4f * s).coerceAtLeast(1f)
                fastStrokePaint.color = (sa shl 24) or 0xFFFFFF
                canvas.drawCircle(frame.orb.cx, frame.orb.cy, r, fastStrokePaint)
            }
        }
        for (i in frame.switchTracks.indices) {
            drawFastCard(canvas, frame.switchTracks[i], s, fillAlpha = 0.68f, strokeAlpha = 0.14f)
        }
        for (i in frame.switchThumbs.indices) {
            drawFastCard(canvas, frame.switchThumbs[i], s, fillAlpha = 0.22f, strokeAlpha = 0.22f)
        }
    }

    fun close() {
        cachedSoftBlur?.close()
        cachedDeepBlur?.close()
        cachedFastBlur?.close()
        cachedHeroFont?.close()
        cachedSubFont?.close()
        backdropPaint.close()
        textPaint.close()
        layerPaint.close()
        fastFillPaint.close()
        fastStrokePaint.close()
        brandTypeface.close()
        coreTypeface.close()
    }

    private fun loadTypeface(resourcePath: String): Typeface {
        val bytes = LiquidGlassRenderer::class.java.getResourceAsStream(resourcePath)?.use { it.readBytes() }
        if (bytes != null && bytes.isNotEmpty()) {
            Data.makeFromBytes(bytes).use { data ->
                FontMgr.default.makeFromData(data)?.let { return it }
            }
        }
        return FontMgr.default.legacyMakeTypeface("Segoe UI", org.jetbrains.skia.FontStyle.BOLD)
            ?: Typeface.makeEmpty()
    }
}
