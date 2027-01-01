package app.astat.liquid.ui

import app.astat.liquid.core.NativeWinBridge
import java.awt.AlphaComposite
import java.awt.BasicStroke
import java.awt.Color
import java.awt.Font
import java.awt.GradientPaint
import java.awt.Graphics
import java.awt.Graphics2D
import java.awt.RenderingHints
import java.awt.geom.Arc2D
import java.awt.geom.RoundRectangle2D
import java.io.InputStream
import java.util.concurrent.atomic.AtomicBoolean
import javax.swing.JPanel
import javax.swing.JWindow
import javax.swing.SwingUtilities
import javax.swing.Timer

/**
 * Instant (<200ms) pure Java2D rounded obsidian StartupSplash (zero Compose/Skiko/D3D12 init).
 * Shows real live `bootStage` progress while CitrusCoreEngine + ShaderLibrary warm up in parallel.
 * Closes immediately once the main Compose window renders its first ready frame.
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
            val w = JWindow()
            val p = SplashPanel(initialStage)
            w.contentPane = p
            w.setSize(420, 220)
            w.setLocationRelativeTo(null)
            w.background = Color(6, 10, 19)
            w.isAlwaysOnTop = false
            w.shape = RoundRectangle2D.Double(0.0, 0.0, 420.0, 220.0, 28.0, 28.0)
            w.isVisible = true
            runCatching { NativeWinBridge.applyRoundedFrame(w, 18) }

            val animTimer = Timer(30) {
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

    private class SplashPanel(initialStage: String) : JPanel() {
        @Volatile private var stageText: String = initialStage
        private var angleDeg: Float = 0f

        private val brandFont: Font = loadFont("/fonts/Unbounded-Bold.ttf", 34f, Font.BOLD)
        private val coreFont: Font = loadFont("/fonts/Unbounded-SemiBold.ttf", 11.5f, Font.BOLD)
        private val stageFont: Font = loadFont("/fonts/Inter-Medium.ttf", 12.5f, Font.PLAIN)

        init {
            isOpaque = true
            background = Color(6, 10, 19)
        }

        fun setStage(stage: String) {
            if (stageText == stage) return
            stageText = stage
            repaint()
        }

        fun tick() {
            angleDeg = (angleDeg + 6.5f) % 360f
            repaint()
        }

        override fun paintComponent(g: Graphics) {
            super.paintComponent(g)
            val g2 = g.create() as Graphics2D
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON)
                g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE)

                val w = width.toFloat()
                val h = height.toFloat()

                // Deep obsidian gradient backdrop
                g2.paint = GradientPaint(0f, 0f, Color(9, 14, 26), w, h, Color(5, 7, 13))
                g2.fillRect(0, 0, width, height)

                // Soft sapphire upper-right sheen
                g2.composite = AlphaComposite.getInstance(AlphaComposite.SRC_OVER, 0.24f)
                g2.paint = GradientPaint(w * 0.35f, 0f, Color(28, 122, 232), w * 0.9f, h * 0.85f, Color(6, 10, 19))
                g2.fillOval((w * 0.42f).toInt(), (-h * 0.35f).toInt(), (w * 0.78f).toInt(), (h * 1.15f).toInt())
                g2.composite = AlphaComposite.SrcOver

                // Subtle glass outer rim
                g2.color = Color(255, 255, 255, 32)
                g2.stroke = BasicStroke(1.2f)
                g2.draw(RoundRectangle2D.Double(1.0, 1.0, width - 2.0, height - 2.0, 28.0, 28.0))

                // Centered "astat^core" wordmark
                g2.font = brandFont
                val fmBrand = g2.fontMetrics
                val mainW = fmBrand.stringWidth("astat")
                g2.font = coreFont
                val fmCore = g2.fontMetrics
                val subW = fmCore.stringWidth("core")
                val gap = 4
                val totalW = mainW + gap + subW
                val startX = ((width - totalW) / 2f)
                val baselineY = 104f

                g2.font = brandFont
                g2.color = Color(238, 243, 250)
                g2.drawString("astat", startX, baselineY)

                g2.font = coreFont
                g2.color = Color(188, 200, 218, 210)
                g2.drawString("core", startX + mainW + gap, baselineY - 19f)

                // Smooth optical arc spinner + real live bootStage label
                val rowY = 152f
                val spinSize = 18.0
                val spinX = 34.0
                val spinY = rowY - 13.0
                g2.color = Color(255, 255, 255, 32)
                g2.stroke = BasicStroke(2.0f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND)
                g2.draw(Arc2D.Double(spinX, spinY, spinSize, spinSize, 0.0, 360.0, Arc2D.OPEN))
                g2.color = Color(92, 200, 255, 230)
                g2.draw(Arc2D.Double(spinX, spinY, spinSize, spinSize, -angleDeg.toDouble(), 110.0, Arc2D.OPEN))

                g2.font = stageFont
                g2.color = Color(204, 214, 228, 225)
                val text = stageText.take(44)
                g2.drawString(text, 64f, rowY)
            } finally {
                g2.dispose()
            }
        }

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
}
