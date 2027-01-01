package app.astat.liquid.ui

import app.astat.liquid.core.CitrusCoreEngine
import java.awt.AlphaComposite
import java.awt.BasicStroke
import java.awt.Color
import java.awt.Font
import java.awt.GradientPaint
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.GraphicsDevice
import java.awt.GraphicsEnvironment
import java.awt.RadialGradientPaint
import java.awt.RenderingHints
import java.awt.geom.Point2D
import java.awt.geom.RoundRectangle2D
import java.awt.image.BufferedImage
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean
import javax.imageio.ImageIO
import javax.swing.JPanel
import javax.swing.JWindow
import javax.swing.SwingUtilities
import javax.swing.Timer
import kotlin.math.cos
import kotlin.math.PI

/**
 * Instant (<200ms) pure Java2D per-pixel anti-aliased obsidian glass StartupSplash
 * (zero Compose/Skiko/D3D12 init, zero jagged GDI window region).
 * Displays the real ASTAT emblem, `astat^core`, version pill, sleek sliding progress bar,
 * and live `bootStage` progress while CitrusCoreEngine + ShaderLibrary warm up in parallel.
 */
class StartupSplash(
    private val initialStage: String = "Проверка окружения…",
) {
    private val closed = AtomicBoolean(false)
    @Volatile private var window: JWindow? = null
    @Volatile private var panel: SplashPanel? = null
    @Volatile private var timer: Timer? = null

    fun show() {
        SwingUtilities.invokeLater {
            if (closed.get() || window != null) return@invokeLater
            val supportsPerPixel = runCatching {
                GraphicsEnvironment.getLocalGraphicsEnvironment()
                    .defaultScreenDevice
                    .isWindowTranslucencySupported(GraphicsDevice.WindowTranslucency.PERPIXEL_TRANSLUCENT)
            }.getOrDefault(false)

            val w = JWindow()
            val p = SplashPanel(initialStage, transparent = supportsPerPixel)
            w.contentPane = p
            w.setSize(SPLASH_W, SPLASH_H)
            w.setLocationRelativeTo(null)
            w.background = if (supportsPerPixel) Color(0, 0, 0, 0) else Color(7, 11, 18)
            w.isAlwaysOnTop = false
            w.isVisible = true

            val animTimer = Timer(16) {
                if (closed.get()) return@Timer
                p.tick()
            }.apply { start() }

            window = w
            panel = p
            timer = animTimer
        }
    }

    fun updateStage(stage: String) {
        panel?.setStage(stage)
    }

    fun dismiss() {
        if (!closed.compareAndSet(false, true)) return
        SwingUtilities.invokeLater {
            timer?.stop()
            timer = null
            window?.let { w ->
                w.isVisible = false
                w.dispose()
            }
            window = null
            panel = null
        }
    }

    private class SplashPanel(
        initialStage: String,
        private val transparent: Boolean,
    ) : JPanel() {
        @Volatile private var stageText: String = initialStage
        private var phase: Float = 0f

        private val brandFont: Font = loadFont("/fonts/Unbounded-Bold.ttf", 27f, Font.BOLD)
        private val coreFont: Font = loadFont("/fonts/Unbounded-SemiBold.ttf", 10f, Font.BOLD)
        private val versionFont: Font = loadFont("/fonts/JetBrainsMono-Medium.ttf", 10f, Font.PLAIN)
        private val stageFont: Font = loadFont("/fonts/Inter-Medium.ttf", 12f, Font.PLAIN)
        private val appIcon: BufferedImage? = loadScaledIcon("/icons/app_icon.png", 56)

        init {
            isOpaque = !transparent
            background = if (transparent) Color(0, 0, 0, 0) else Color(7, 11, 18)
        }

        fun setStage(stage: String) {
            if (stageText == stage) return
            stageText = stage
            repaint()
        }

        fun tick() {
            phase = (phase + 0.032f) % (2f * PI.toFloat())
            repaint()
        }

        override fun paintComponent(g: Graphics) {
            super.paintComponent(g)
            val g2 = g.create() as Graphics2D
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_LCD_HRGB)
                g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE)
                g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC)
                g2.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY)

                val w = width.toDouble()
                val h = height.toDouble()
                val inset = if (transparent) 8.0 else 0.0
                val cardW = w - inset * 2.0
                val cardH = h - inset * 2.0
                val arc = 44.0
                val cardShape = RoundRectangle2D.Double(inset, inset, cardW, cardH, arc, arc)

                if (transparent) {
                    // Clear frame with full alpha
                    g2.composite = AlphaComposite.Clear
                    g2.fillRect(0, 0, width, height)
                    g2.composite = AlphaComposite.SrcOver

                    // Soft diffused outer shadow around the rounded glass card
                    for (i in 1..4) {
                        val s = i * 2.0
                        val alpha = (26 - i * 5).coerceAtLeast(4)
                        g2.color = Color(0, 0, 0, alpha)
                        g2.fill(
                            RoundRectangle2D.Double(
                                inset - s * 0.5,
                                inset - s * 0.25 + 2.0,
                                cardW + s,
                                cardH + s,
                                arc + s,
                                arc + s,
                            ),
                        )
                    }
                } else {
                    g2.color = Color(7, 11, 18)
                    g2.fillRect(0, 0, width, height)
                }

                // Clip interior strictly inside anti-aliased rounded obsidian card
                val prevClip = g2.clip
                g2.clip(cardShape)

                // Deep obsidian base gradient
                g2.paint = GradientPaint(
                    inset.toFloat(), inset.toFloat(), Color(14, 19, 30),
                    (inset + cardW).toFloat(), (inset + cardH).toFloat(), Color(6, 9, 15),
                )
                g2.fill(cardShape)

                // Soft cyan optical halo behind the emblem (matches app_icon.png #1ED8F2)
                val pulse = 0.5f + 0.5f * cos(phase.toDouble()).toFloat()
                g2.paint = RadialGradientPaint(
                    Point2D.Float((w * 0.5).toFloat(), (inset + 62.0).toFloat()),
                    165f,
                    floatArrayOf(0f, 0.55f, 1f),
                    arrayOf(
                        Color(30, 216, 242, (34 + 14 * pulse).toInt()),
                        Color(20, 118, 168, 16),
                        Color(6, 9, 15, 0),
                    ),
                )
                g2.fill(cardShape)

                // Subtle bottom-left emerald depth tint
                g2.paint = RadialGradientPaint(
                    Point2D.Float((inset + 42.0).toFloat(), (inset + cardH - 18.0).toFloat()),
                    190f,
                    floatArrayOf(0f, 1f),
                    arrayOf(Color(46, 214, 164, 24), Color(6, 9, 15, 0)),
                )
                g2.fill(cardShape)

                // Subtle top specular highlight streak
                g2.paint = GradientPaint(
                    inset.toFloat(), inset.toFloat(), Color(255, 255, 255, 26),
                    inset.toFloat(), (inset + 46.0).toFloat(), Color(255, 255, 255, 0),
                )
                g2.fillRect(inset.toInt(), inset.toInt(), cardW.toInt() + 1, 46)

                g2.clip = prevClip

                // Crisp hairline glass border (brighter at top edge, soft at bottom)
                g2.stroke = BasicStroke(1.1f)
                g2.paint = GradientPaint(
                    inset.toFloat(), inset.toFloat(), Color(255, 255, 255, 58),
                    inset.toFloat(), (inset + cardH).toFloat(), Color(255, 255, 255, 16),
                )
                g2.draw(RoundRectangle2D.Double(inset + 0.55, inset + 0.55, cardW - 1.1, cardH - 1.1, arc, arc))

                // Switch to standard text AA over translucent surface (avoids LCD color fringing on alpha window)
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)

                // Real ASTAT emblem centered near top
                val iconSize = 54
                val iconX = ((width - iconSize) / 2.0).toInt()
                val iconY = (inset + 34.0).toInt()
                val iconShape = RoundRectangle2D.Double(iconX.toDouble(), iconY.toDouble(), iconSize.toDouble(), iconSize.toDouble(), 16.0, 16.0)
                val oldClip = g2.clip
                g2.clip(iconShape)
                if (appIcon != null) {
                    g2.drawImage(appIcon, iconX, iconY, iconSize, iconSize, null)
                } else {
                    g2.color = Color(13, 17, 23)
                    g2.fill(iconShape)
                }
                g2.clip = oldClip
                g2.stroke = BasicStroke(0.9f)
                g2.color = Color(255, 255, 255, 34)
                g2.draw(iconShape)

                // Centered "astat^core" wordmark + subtle version pill
                g2.font = brandFont
                val fmBrand = g2.fontMetrics
                val mainW = fmBrand.stringWidth("astat")
                g2.font = coreFont
                val fmCore = g2.fontMetrics
                val subW = fmCore.stringWidth("core")
                val wordGap = 3
                val wordTotalW = mainW + wordGap + subW
                val wordStartX = (width - wordTotalW) / 2f
                val wordBaselineY = (inset + 124.0).toFloat()

                g2.font = brandFont
                g2.color = Color(240, 246, 252)
                g2.drawString("astat", wordStartX, wordBaselineY)

                g2.font = coreFont
                g2.color = Color(148, 224, 240, 220)
                g2.drawString("core", wordStartX + mainW + wordGap, wordBaselineY - 14f)

                // Compact version pill beneath wordmark
                val verText = "v${CitrusCoreEngine.APP_VERSION} · ${CitrusCoreEngine.APP_CODENAME}"
                g2.font = versionFont
                val fmVer = g2.fontMetrics
                val pillW = fmVer.stringWidth(verText) + 18.0
                val pillH = 19.0
                val pillX = (width - pillW) / 2.0
                val pillY = inset + 137.0
                val pillShape = RoundRectangle2D.Double(pillX, pillY, pillW, pillH, pillH, pillH)
                g2.color = Color(255, 255, 255, 16)
                g2.fill(pillShape)
                g2.stroke = BasicStroke(0.8f)
                g2.color = Color(255, 255, 255, 30)
                g2.draw(pillShape)
                g2.color = Color(196, 212, 228, 225)
                g2.drawString(
                    verText,
                    (pillX + 9.0).toFloat(),
                    (pillY + (pillH + fmVer.ascent - fmVer.descent) / 2.0).toFloat(),
                )

                // Sleek animated indeterminate pill progress bar
                val barW = 248.0
                val barH = 4.0
                val barX = (width - barW) / 2.0
                val barY = inset + 178.0
                g2.color = Color(255, 255, 255, 26)
                g2.fill(RoundRectangle2D.Double(barX, barY, barW, barH, barH, barH))

                val norm = 0.5 - 0.5 * cos(phase.toDouble())
                val thumbW = 86.0
                val thumbX = barX + (barW - thumbW) * norm
                g2.paint = GradientPaint(
                    thumbX.toFloat(), barY.toFloat(), Color(30, 216, 242, 235),
                    (thumbX + thumbW).toFloat(), barY.toFloat(), Color(74, 228, 178, 235),
                )
                g2.fill(RoundRectangle2D.Double(thumbX, barY, thumbW, barH, barH, barH))

                // Centered live bootStage label
                g2.font = stageFont
                val fmStage = g2.fontMetrics
                val maxText = stageText.take(48)
                val textW = fmStage.stringWidth(maxText)
                g2.color = Color(196, 208, 224, 215)
                g2.drawString(maxText, (width - textW) / 2f, (inset + 206.0).toFloat())
            } finally {
                g2.dispose()
            }
        }

        private fun loadScaledIcon(resourcePath: String, sizePx: Int): BufferedImage? = runCatching {
            val stream = StartupSplash::class.java.getResourceAsStream(resourcePath) ?: return@runCatching null
            val raw = stream.use { ImageIO.read(it) } ?: return@runCatching null
            val target = sizePx * 2 // 2x oversampled for ultra-clean downscale on HiDPI
            val dst = BufferedImage(target, target, BufferedImage.TYPE_INT_ARGB)
            val g = dst.createGraphics()
            try {
                g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BICUBIC)
                g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY)
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
                g.drawImage(raw, 0, 0, target, target, null)
            } finally {
                g.dispose()
            }
            dst
        }.getOrNull()

        private fun loadFont(resourcePath: String, size: Float, fallbackStyle: Int): Font {
            val stream: InputStream? = StartupSplash::class.java.getResourceAsStream(resourcePath)
            if (stream != null) {
                val created = runCatching {
                    stream.use { Font.createFont(Font.TRUETYPE_FONT, it).deriveFont(size) }
                }.getOrNull()
                if (created != null) return created
            }
            return Font("Segoe UI", fallbackStyle, size.toInt())
        }
    }

    private companion object {
        const val SPLASH_W = 456
        const val SPLASH_H = 264
    }
}
