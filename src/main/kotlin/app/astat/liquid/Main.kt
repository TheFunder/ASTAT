package app.astat.liquid

import androidx.compose.foundation.window.WindowDraggableArea
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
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
import app.astat.liquid.core.NativeWinBridge
import app.astat.liquid.core.ServiceIpcClient
import app.astat.liquid.core.WindowsKillSwitch
import app.astat.liquid.core.WindowsSystemBridge
import app.astat.liquid.engine.ShaderLibrary
import app.astat.liquid.model.GraphicsMode
import app.astat.liquid.model.VpnStatus
import app.astat.liquid.ui.LiquidVpnScreen
import app.astat.liquid.ui.StartupSplash
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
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
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.file.StandardOpenOption
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.imageio.ImageIO
import javax.swing.SwingUtilities
import kotlin.math.roundToInt
import kotlin.system.exitProcess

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

private fun acquireSingleInstanceLock(): Pair<FileChannel, FileLock>? = runCatching {
    // WIN-L3: elevated instance.lock lives inside ACL-protected %ProgramData%\ASTAT\runtime\
    WindowsSystemBridge.prepareRuntimeDir()
    val lockPath = WindowsSystemBridge.instanceLockFile()
    WindowsSystemBridge.rejectReparsePoint(lockPath)
    val channel = FileChannel.open(
        lockPath,
        StandardOpenOption.CREATE,
        StandardOpenOption.WRITE,
    )
    val lock = channel.tryLock()
    if (lock == null) {
        channel.close()
        null
    } else {
        channel to lock
    }
}.getOrNull()

fun main(args: Array<String>) {
    // Uninstall / emergency recovery hook: remove ASTAT persistent WFP Kill Switch filters
    // cleanly BEFORE acquiring single-instance lock or initializing Swing/Skiko UI.
    if (args.any { it.equals("--disengage-ks", ignoreCase = true) }) {
        val svcRes = if (ServiceIpcClient.shared.isAvailable(forceRefresh = true)) {
            ServiceIpcClient.shared.disengageKillSwitch()
        } else null
        val res = if (svcRes != null && svcRes.isSuccess) Result.success(Unit) else WindowsKillSwitch.disengage()
        if (res.isSuccess) {
            println("[ASTAT] Kill Switch (WFP) disengaged.")
            exitProcess(0)
        } else {
            System.err.println("[ASTAT] Kill Switch disengage failed: ${res.exceptionOrNull()?.message}")
            exitProcess(1)
        }
    }

    // Enforce single running instance BEFORE CitrusCoreEngine cleans up stale proxy/WinDivert state.
    val instanceGuard = acquireSingleInstanceLock()
    if (instanceGuard == null) {
        println("[ASTAT ${CitrusCoreEngine.APP_VERSION}] Another instance is already running — exiting.")
        exitProcess(0)
    }
    Runtime.getRuntime().addShutdownHook(Thread {
        runCatching { instanceGuard.second.release() }
        runCatching { instanceGuard.first.close() }
    })

    val startMinimized = args.any {
        it.equals("--minimized", ignoreCase = true) || it.equals("--autostart", ignoreCase = true)
    }

    System.setProperty("sun.java2d.d3d", "false")
    System.setProperty("sun.java2d.noddraw", "true")
    // Keep Skiko 0.156.1 default async D3D12 live resize (false): forcing true installs a
    // second GWLP_WNDPROC hook alongside astat_win.c and blocks the modal Win32 drag loop
    // via WinApiEdtInvoker.invokeAndWaitWhilePumping + waitForComposition on every pixel.
    System.setProperty("skiko.rendering.windows.direct3DSynchronousLiveResize", "false")
    System.setProperty("skiko.vsync.enabled", "true")

    // Load verified core/astat_win.dll early so splash & window frame get rounded corners + GPU hint
    val nativeLoaded = NativeWinBridge.ensureLoaded()
    val weakGpuDetected = if (nativeLoaded) NativeWinBridge.isWeakGpuDetected() else false
    if (nativeLoaded) {
        val adapter = NativeWinBridge.gpuAdapterName() ?: "unknown"
        println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][GPU] Adapter='$adapter' weakHint=$weakGpuDetected")
    }

    // Show instant (<200ms) pure Java2D rounded obsidian StartupSplash ONLY on normal launch
    val splash = if (!startMinimized) StartupSplash("Проверка окружения…").also { it.show() } else null

    val engine = CitrusCoreEngine().apply {
        setWindowMinimized(startMinimized)
    }

    val shaderState = MutableStateFlow<ShaderLibrary?>(null)
    val shaderCompilingState = MutableStateFlow(false)
    val shaderAutoLiteState = MutableStateFlow(weakGpuDetected)
    val shaderWarmupStarted = AtomicBoolean(false)
    val appClosing = AtomicBoolean(false)
    val splashDismissed = AtomicBoolean(false)

    fun dismissSplashOnce() {
        if (splashDismissed.compareAndSet(false, true)) {
            engine.setBootStage("Готово")
            splash?.dismiss()
        }
    }

    fun ensureShaderWarmup(forceOptical: Boolean = false) {
        if (appClosing.get()) return
        if (!forceOptical && engine.state.value.graphicsMode == GraphicsMode.Lite) return
        if (!forceOptical && engine.state.value.graphicsMode == GraphicsMode.Auto && weakGpuDetected) {
            println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][Shaders] Auto -> Lite (weak/software GPU detected)")
            shaderAutoLiteState.value = true
            return
        }
        if (!shaderWarmupStarted.compareAndSet(false, true)) return
        shaderCompilingState.value = true
        Thread({
            val t0 = System.nanoTime()
            val compiled = runCatching { ShaderLibrary.load() }
                .onFailure { err ->
                    println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][Shaders] Failed to compile: ${err.message}")
                    if (engine.state.value.graphicsMode == GraphicsMode.Auto) {
                        shaderAutoLiteState.value = true
                    }
                }
                .getOrNull()
            val elapsedMs = (System.nanoTime() - t0) / 1_000_000L
            shaderCompilingState.value = false
            if (compiled != null) {
                if (appClosing.get()) {
                    compiled.close()
                } else {
                    println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][Shaders] Warmup completed in ${elapsedMs}ms")
                    val mode = engine.state.value.graphicsMode
                    if (mode == GraphicsMode.Auto && NativeWinBridge.shouldAutoSwitchToLite(
                            compileMs = elapsedMs,
                            compileFailed = false,
                            weakGpu = weakGpuDetected,
                        )
                    ) {
                        println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][Shaders] Auto -> Lite (compile took ${elapsedMs}ms > ${NativeWinBridge.AUTO_LITE_COMPILE_THRESHOLD_MS}ms)")
                        shaderAutoLiteState.value = true
                    }
                    shaderState.value = compiled
                    if (appClosing.get()) {
                        val prev = shaderState.value
                        shaderState.value = null
                        prev?.close()
                    }
                }
            }
        }, "astat-shader-warmup").apply {
            isDaemon = true
            priority = Thread.NORM_PRIORITY + 1
            start()
        }
    }

    if (!startMinimized && !weakGpuDetected) {
        ensureShaderWarmup()
    }

    val frameCounter = AtomicInteger(0)
    val lastResizeNanos = AtomicLong(0L)

    println("[ASTAT ${CitrusCoreEngine.APP_VERSION}] JVM=${System.getProperty("java.version")} OS=${System.getProperty("os.name")} StartMinimized=$startMinimized RenderAPI=${System.getProperty("skiko.renderApi") ?: "AUTO"} SyncLiveResize=${System.getProperty("skiko.rendering.windows.direct3DSynchronousLiveResize")}")

    application {
        val vpnState by engine.state.collectAsState()
        val windowState = rememberWindowState(
            size = DpSize(1260.dp, 780.dp),
            position = WindowPosition.Aligned(Alignment.Center),
        )
        var windowEverShown by remember { mutableStateOf(!startMinimized) }
        var isWindowVisible by remember { mutableStateOf(!startMinimized) }
        val shaders by shaderState.collectAsState()
        val shadersCompiling by shaderCompilingState.collectAsState()
        val autoLiteFallback by shaderAutoLiteState.collectAsState()
        var renderFailedFallbackToLite by remember { mutableStateOf(false) }
        val effectiveLiteMode = when (vpnState.graphicsMode) {
            GraphicsMode.Lite -> true
            GraphicsMode.Optical -> renderFailedFallbackToLite
            GraphicsMode.Auto -> autoLiteFallback || renderFailedFallbackToLite
        }
        var wakeEpoch by remember { mutableIntStateOf(0) }
        var appIconBuffered by remember { mutableStateOf<BufferedImage?>(null) }
        val appIconPainter = remember(appIconBuffered) {
            appIconBuffered?.let { BitmapPainter(it.toComposeImageBitmap()) }
        }
        var showDiagnostics by remember { mutableStateOf(false) }
        var isFocused by remember { mutableStateOf(!startMinimized) }
        var fpsValue by remember { mutableFloatStateOf(60f) }
        var ramMb by remember { mutableLongStateOf(0L) }
        var trayInstalled by remember { mutableStateOf(false) }
        var awtWindowRef by remember { mutableStateOf<java.awt.Window?>(null) }
        val renderApiLabel = remember { System.getProperty("skiko.renderApi") ?: "AUTO" }

        // Keep StartupSplash live with real engine bootStage
        LaunchedEffect(vpnState.bootStage) {
            splash?.updateStage(vpnState.bootStage)
        }

        // Start shader warmup when window is shown or user explicitly switches to Optical mode
        LaunchedEffect(windowEverShown, vpnState.graphicsMode) {
            if (windowEverShown && vpnState.graphicsMode != GraphicsMode.Lite) {
                ensureShaderWarmup(forceOptical = vpnState.graphicsMode == GraphicsMode.Optical)
            }
        }

        // Load and scale app icon asynchronously so startup never waits on ImageIO.
        LaunchedEffect(Unit) {
            val loaded = withContext(Dispatchers.IO) { loadAppIconBuffered() }
            if (loaded != null) {
                appIconBuffered = loaded
            }
        }

        val restoreFromTray = remember {
            {
                windowEverShown = true
                isWindowVisible = true
                windowState.isMinimized = false
                engine.setWindowMinimized(false)
                lastResizeNanos.set(0L)
                wakeEpoch++
                SwingUtilities.invokeLater {
                    awtWindowRef?.let { w ->
                        w.isVisible = true
                        w.toFront()
                        w.requestFocus()
                        w.invalidate()
                        w.repaint()
                        val sc = runCatching { w.graphicsConfiguration?.defaultTransform?.scaleX ?: 1.0 }.getOrDefault(1.0)
                        NativeWinBridge.applyRoundedFrame(w, (18.0 * sc).roundToInt())
                    }
                }
            }
        }

        val trayToggleItem = remember { MenuItem("Подключить") }
        val trayIconRef = remember { mutableStateOf<TrayIcon?>(null) }

        val fullExit = remember {
            {
                appClosing.set(true)
                dismissSplashOnce()
                trayIconRef.value?.let { icon ->
                    runCatching { SystemTray.getSystemTray().remove(icon) }
                    trayIconRef.value = null
                }
                val loadedShaders = shaderState.value
                shaderState.value = null
                loadedShaders?.close()
                engine.close()
                exitApplication()
            }
        }

        val hideToTrayOrExit = remember {
            {
                if (trayInstalled) {
                    isWindowVisible = false
                    isFocused = false
                    engine.setWindowMinimized(true)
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
                    val icon = TrayIcon(trayImg, "ASTAT ${CitrusCoreEngine.APP_VERSION} — ${vpnState.bootStage}", popup).apply {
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
                    println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][Tray] Unavailable: ${err.message}")
                    windowEverShown = true
                    isWindowVisible = true
                }
            } else if (!windowEverShown) {
                windowEverShown = true
                isWindowVisible = true
            }
            onDispose {
                appClosing.set(true)
                dismissSplashOnce()
                trayIconRef.value?.let { icon ->
                    runCatching { SystemTray.getSystemTray().remove(icon) }
                    trayIconRef.value = null
                }
                val loadedShaders = shaderState.value
                shaderState.value = null
                loadedShaders?.close()
                engine.close()
            }
        }

        // Swap in high-res app icon for tray once async load finishes
        LaunchedEffect(appIconBuffered, trayInstalled) {
            val img = appIconBuffered ?: return@LaunchedEffect
            val icon = trayIconRef.value ?: return@LaunchedEffect
            if (!trayInstalled) return@LaunchedEffect
            val size = runCatching { SystemTray.getSystemTray().trayIconSize }.getOrNull() ?: return@LaunchedEffect
            val scaled = withContext(Dispatchers.Default) { scaleIcon(img, size.width, size.height) }
            SwingUtilities.invokeLater { icon.image = scaled }
        }

        LaunchedEffect(vpnState.status, vpnState.bootStage, trayInstalled) {
            if (!trayInstalled) return@LaunchedEffect
            val (toggleLabel, tooltip) = when {
                vpnState.status == VpnStatus.Connected -> "Отключить" to "ASTAT ${CitrusCoreEngine.APP_VERSION} — Подключён"
                vpnState.status == VpnStatus.Connecting -> "Отменить подключение" to "ASTAT ${CitrusCoreEngine.APP_VERSION} — Подключение…"
                vpnState.bootStage != "Готово" && startMinimized -> "Подключить" to "ASTAT ${CitrusCoreEngine.APP_VERSION} — ${vpnState.bootStage}"
                else -> "Подключить" to "ASTAT ${CitrusCoreEngine.APP_VERSION} — Не подключён"
            }
            SwingUtilities.invokeLater {
                trayToggleItem.label = toggleLabel
                trayIconRef.value?.toolTip = tooltip
            }
        }

        LaunchedEffect(windowEverShown, isWindowVisible, windowState.isMinimized) {
            if (!windowEverShown || !isWindowVisible || windowState.isMinimized) return@LaunchedEffect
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
                println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][Perf] FPS=%.1f HeapUsed=%dMB HeapTotal=%dMB Lite=%b".format(measuredFps, usedHeapMb, rt.totalMemory() / (1024 * 1024), effectiveLiteMode))
                System.out.flush()
            }
        }

        if (windowEverShown) {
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
                LaunchedEffect(window, appIconBuffered) {
                    awtWindowRef = window
                    window.minimumSize = Dimension(1140, 720)
                    window.background = Color(6, 10, 19)
                    SwingUtilities.invokeLater {
                        val sc = runCatching { window.graphicsConfiguration?.defaultTransform?.scaleX ?: 1.0 }.getOrDefault(1.0)
                        NativeWinBridge.applyRoundedFrame(window, (18.0 * sc).roundToInt())
                    }
                    appIconBuffered?.let { img ->
                        val icons = withContext(Dispatchers.Default) { buildScaledIcons(img) }
                        window.iconImages = icons
                    }
                }
                DisposableEffect(window) {
                    isFocused = window.isFocused
                    val focusListener = object : WindowFocusListener {
                        override fun windowGainedFocus(e: WindowEvent?) {
                            isFocused = true
                            lastResizeNanos.set(0L)
                            wakeEpoch++
                        }
                        override fun windowLostFocus(e: WindowEvent?) {
                            isFocused = false
                        }
                    }
                    val resizeListener = object : ComponentAdapter() {
                        override fun componentResized(e: ComponentEvent?) {
                            lastResizeNanos.set(System.nanoTime())
                            // DWM maintains hardware DWMWCP_ROUND automatically during resize;
                            // calling applyRoundedFrame/JAWT_Lock on every resize tick stalls EDT+D3D12.
                        }
                    }
                    window.addWindowFocusListener(focusListener)
                    window.addComponentListener(resizeListener)
                    onDispose {
                        window.removeWindowFocusListener(focusListener)
                        window.removeComponentListener(resizeListener)
                    }
                }

                LiquidVpnScreen(
                    engine = engine,
                    shaders = shaders,
                    shadersCompiling = shadersCompiling,
                    effectiveLiteMode = effectiveLiteMode,
                    appIconPainter = appIconPainter,
                    wakeEpoch = wakeEpoch,
                    showDiagnostics = showDiagnostics,
                    isMinimized = windowState.isMinimized || !isWindowVisible,
                    isFocused = isFocused && isWindowVisible,
                    renderApiLabel = renderApiLabel,
                    fpsValue = fpsValue,
                    ramMb = ramMb,
                    lastResizeNanos = lastResizeNanos,
                    onMinimize = {
                        val w = awtWindowRef
                        if (w == null || !NativeWinBridge.minimizeWindowAnimated(w)) {
                            windowState.isMinimized = true
                        }
                    },
                    onClose = hideToTrayOrExit,
                    onForceLiteMode = {
                        engine.setGraphicsMode(GraphicsMode.Lite)
                    },
                    onSelectGraphicsMode = { mode ->
                        if (mode == GraphicsMode.Optical) {
                            renderFailedFallbackToLite = false
                        }
                        engine.setGraphicsMode(mode)
                    },
                    onRenderError = { err ->
                        println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][Render] Error -> Lite fallback: ${err.message}")
                        if (!renderFailedFallbackToLite) {
                            renderFailedFallbackToLite = true
                            shaderAutoLiteState.value = true
                            engine.updateUi { it.copy(statusNotice = "Сбой рендера GPU — включён лёгкий режим") }
                        }
                    },
                    onFirstFrameReady = {
                        dismissSplashOnce()
                    },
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
}
