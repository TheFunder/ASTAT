package app.astat.liquid

import androidx.compose.foundation.window.WindowDraggableArea
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.type
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.WindowPosition
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import app.astat.liquid.core.CitrusCoreEngine
import app.astat.liquid.engine.ShaderLibrary
import app.astat.liquid.model.VpnStatus
import app.astat.liquid.ui.LiquidVpnScreen
import kotlinx.coroutines.delay
import java.awt.Color
import java.awt.Dimension
import java.awt.Image
import java.awt.MenuItem
import java.awt.PopupMenu
import java.awt.SystemTray
import java.awt.TrayIcon
import java.awt.event.ComponentAdapter
import java.awt.event.ComponentEvent
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import java.awt.event.WindowEvent
import java.awt.event.WindowFocusListener
import java.awt.image.BufferedImage
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.imageio.ImageIO
import javax.swing.SwingUtilities

private fun loadAppIconBuffered(): BufferedImage? = try {
    Thread.currentThread().contextClassLoader.getResourceAsStream("icons/app_icon.png")?.use { ImageIO.read(it) }
} catch (_: Throwable) {
    null
}

private fun scaleIcon(src: BufferedImage, width: Int, height: Int): BufferedImage {
    val w = width.coerceAtLeast(16)
    val h = height.coerceAtLeast(16)
    val dst = BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB)
    val g = dst.createGraphics()
    try {
        g.setRenderingHint(java.awt.RenderingHints.KEY_INTERPOLATION, java.awt.RenderingHints.VALUE_INTERPOLATION_BICUBIC)
        g.setRenderingHint(java.awt.RenderingHints.KEY_RENDERING, java.awt.RenderingHints.VALUE_RENDER_QUALITY)
        g.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING, java.awt.RenderingHints.VALUE_ANTIALIAS_ON)
        g.drawImage(src, 0, 0, w, h, null)
    } finally {
        g.dispose()
    }
    return dst
}

private fun buildScaledIcons(src: BufferedImage): List<Image> =
    listOf(16, 24, 32, 48, 64, 128).map { size -> scaleIcon(src, size, size) }

private fun buildFallbackTrayIcon(): BufferedImage {
    val img = BufferedImage(16, 16, BufferedImage.TYPE_INT_ARGB)
    val g = img.createGraphics()
    try {
        g.setRenderingHint(java.awt.RenderingHints.KEY_ANTIALIASING, java.awt.RenderingHints.VALUE_ANTIALIAS_ON)
        g.color = Color(20, 26, 38)
        g.fillRoundRect(0, 0, 16, 16, 4, 4)
        g.color = Color(78, 224, 180)
        g.fillOval(4, 4, 8, 8)
    } finally {
        g.dispose()
    }
    return img
}

fun main() {
    // 1. Official JetBrains Skiko flag fixing Direct3D 12 live-resize stalls/deadlocks on Windows.
    //    Disable legacy Java2D D3D/DirectDraw so AWT never contends with Skiko on older Win10 GPUs,
    //    and leave skiko.renderApi unset by default so Skiko can fall back cleanly (DIRECT3D -> OPENGL -> SOFTWARE).
    System.setProperty("sun.java2d.d3d", "false")
    System.setProperty("sun.java2d.noddraw", "true")
    System.setProperty("skiko.rendering.windows.direct3DSynchronousLiveResize", "true")
    System.setProperty("skiko.vsync.enabled", "true")

    val shaders = ShaderLibrary.load()
    val appIconBuffered = loadAppIconBuffered()
    val appIconPainter = appIconBuffered?.let { BitmapPainter(it.toComposeImageBitmap()) }
    val frameCounter = AtomicInteger(0)
    val lastResizeNanos = AtomicLong(0L)

    println("[ASTAT 6.2.0] JVM=${System.getProperty("java.version")} OS=${System.getProperty("os.name")} RenderAPI=${System.getProperty("skiko.renderApi") ?: "AUTO"} SyncLiveResize=${System.getProperty("skiko.rendering.windows.direct3DSynchronousLiveResize")}")

    application {
        val engine = remember { CitrusCoreEngine() }
        val vpnState by engine.state.collectAsState()
        val windowState = rememberWindowState(
            size = DpSize(1260.dp, 780.dp),
            position = WindowPosition.Aligned(Alignment.Center),
        )
        var isWindowVisible by remember { mutableStateOf(true) }
        var showDiagnostics by remember { mutableStateOf(false) }
        var isFocused by remember { mutableStateOf(true) }
        var fpsValue by remember { mutableFloatStateOf(60f) }
        var ramMb by remember { mutableLongStateOf(0L) }
        var trayInstalled by remember { mutableStateOf(false) }
        var awtWindowRef by remember { mutableStateOf<java.awt.Window?>(null) }
        val renderApiLabel = remember { System.getProperty("skiko.renderApi") ?: "AUTO" }

        val restoreFromTray = remember {
            {
                isWindowVisible = true
                windowState.isMinimized = false
                SwingUtilities.invokeLater {
                    awtWindowRef?.let { w ->
                        w.isVisible = true
                        w.toFront()
                        w.requestFocus()
                    }
                }
            }
        }

        val trayToggleItem = remember { MenuItem("Подключить") }
        val trayIconRef = remember { mutableStateOf<TrayIcon?>(null) }

        val fullExit = remember {
            {
                trayIconRef.value?.let { icon ->
                    try { SystemTray.getSystemTray().remove(icon) } catch (_: Throwable) {}
                    trayIconRef.value = null
                }
                engine.close()
                exitApplication()
            }
        }

        val hideToTrayOrExit = remember {
            {
                if (trayInstalled) {
                    isWindowVisible = false
                    isFocused = false
                } else {
                    fullExit()
                }
            }
        }

        DisposableEffect(Unit) {
            if (SystemTray.isSupported()) {
                runCatching {
                    val tray = SystemTray.getSystemTray()
                    val size = tray.trayIconSize
                    val trayImg = appIconBuffered?.let { scaleIcon(it, size.width, size.height) } ?: buildFallbackTrayIcon()
                    val popup = PopupMenu().apply {
                        add(MenuItem("Открыть ASTAT").apply {
                            addActionListener { restoreFromTray() }
                        })
                        trayToggleItem.addActionListener { engine.toggleConnect() }
                        add(trayToggleItem)
                        addSeparator()
                        add(MenuItem("Выход").apply {
                            addActionListener { fullExit() }
                        })
                    }
                    val icon = TrayIcon(trayImg, "ASTAT 6.2.0 — Не подключён", popup).apply {
                        isImageAutoSize = true
                        addMouseListener(object : MouseAdapter() {
                            override fun mouseClicked(e: MouseEvent) {
                                if (e.button == MouseEvent.BUTTON1) {
                                    restoreFromTray()
                                }
                            }
                        })
                    }
                    tray.add(icon)
                    trayIconRef.value = icon
                    trayInstalled = true
                }.onFailure { err ->
                    println("[ASTAT 6.2.0][Tray] Unavailable: ${err.message}")
                }
            }
            onDispose {
                trayIconRef.value?.let { icon ->
                    try { SystemTray.getSystemTray().remove(icon) } catch (_: Throwable) {}
                    trayIconRef.value = null
                }
                engine.close()
            }
        }

        LaunchedEffect(vpnState.status, trayInstalled) {
            if (!trayInstalled) return@LaunchedEffect
            val (toggleLabel, tooltip) = when (vpnState.status) {
                VpnStatus.Connected -> "Отключить" to "ASTAT 6.2.0 — Подключён"
                VpnStatus.Connecting -> "Отменить подключение" to "ASTAT 6.2.0 — Подключение…"
                VpnStatus.Disconnected -> "Подключить" to "ASTAT 6.2.0 — Не подключён"
            }
            SwingUtilities.invokeLater {
                trayToggleItem.label = toggleLabel
                trayIconRef.value?.toolTip = tooltip
            }
        }

        LaunchedEffect(isWindowVisible, windowState.isMinimized) {
            if (!isWindowVisible || windowState.isMinimized) return@LaunchedEffect
            var lastNs = System.nanoTime()
            while (isWindowVisible && !windowState.isMinimized) {
                delay(2000L)
                val now = System.nanoTime()
                val elapsed = (now - lastNs) / 1_000_000_000.0
                lastNs = now
                val frames = frameCounter.getAndSet(0)
                val measuredFps = if (elapsed > 0.1) (frames / elapsed).toFloat() else 0f
                fpsValue = measuredFps
                val rt = Runtime.getRuntime()
                val usedHeapMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024)
                ramMb = usedHeapMb
                println("[ASTAT 6.2.0][Perf] FPS=%.1f HeapUsed=%dMB HeapTotal=%dMB".format(measuredFps, usedHeapMb, rt.totalMemory() / (1024 * 1024)))
                System.out.flush()
            }
        }

        Window(
            onCloseRequest = hideToTrayOrExit,
            visible = isWindowVisible,
            state = windowState,
            title = "ASTAT",
            icon = appIconPainter,
            undecorated = true,
            resizable = true,
            transparent = false,
            onKeyEvent = { event ->
                if (event.type == KeyEventType.KeyDown && event.key == Key.F3) {
                    showDiagnostics = !showDiagnostics
                    true
                } else {
                    false
                }
            },
        ) {
            LaunchedEffect(window) {
                awtWindowRef = window
                window.minimumSize = Dimension(980, 640)
                window.background = Color(6, 10, 19)
                appIconBuffered?.let { window.iconImages = buildScaledIcons(it) }
                isFocused = window.isFocused
                window.addWindowFocusListener(object : WindowFocusListener {
                    override fun windowGainedFocus(e: WindowEvent?) {
                        isFocused = true
                    }
                    override fun windowLostFocus(e: WindowEvent?) {
                        isFocused = false
                    }
                })
                window.addComponentListener(object : ComponentAdapter() {
                    override fun componentResized(e: ComponentEvent?) {
                        lastResizeNanos.set(System.nanoTime())
                    }
                })
            }

            LiquidVpnScreen(
                engine = engine,
                shaders = shaders,
                showDiagnostics = showDiagnostics,
                isMinimized = windowState.isMinimized || !isWindowVisible,
                isFocused = isFocused && isWindowVisible,
                renderApiLabel = renderApiLabel,
                fpsValue = fpsValue,
                ramMb = ramMb,
                lastResizeNanos = lastResizeNanos,
                onMinimize = { windowState.isMinimized = true },
                onClose = hideToTrayOrExit,
                draggableChrome = { content ->
                    WindowDraggableArea {
                        content()
                    }
                },
                onFrameRendered = {
                    frameCounter.incrementAndGet()
                },
            )
        }
    }
}
