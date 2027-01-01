package app.astat.liquid.core

import java.awt.Window
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Verified JNI bridge to `core/astat_win.dll`:
 * - Frameless Win11 hardware anti-aliased rounded corners (`DWMWCP_ROUND`), `DWMWA_COLOR_NONE`,
 *   and `WM_NCCALCSIZE` / `WM_NCHITTEST` HWND subclassing (zero jagged GDI `SetWindowRgn` mask)
 * - Native Windows minimize/restore animation & Alt+Space (`WS_MINIMIZEBOX | WS_SYSMENU`, `ShowWindow(SW_MINIMIZE)`)
 * - In-process `InternetSetOptionW` WinINET proxy refresh (zero child process / zero PowerShell)
 * - Display adapter hint to flag genuinely weak/software GPUs for `GraphicsMode.Auto` -> `Lite`
 *
 * Security: `core/astat_win.dll` is ALWAYS SHA-256 verified via [AssetIntegrity.verifyFile]
 * against `/integrity/asset-sha256.txt` before calling `System.load()`.
 */
object NativeWinBridge {
    private val loadAttempted = AtomicBoolean(false)
    @Volatile
    private var loaded: Boolean = false
    @Volatile
    private var cachedGpuAdapter: String? = null
    @Volatile
    private var cachedWeakGpu: Boolean? = null

    private val weakGpuMarkers = listOf(
        "microsoft basic render",
        "warp",
        "llvmpipe",
        "swiftshader",
        "standard vga",
    )

    private val weakIntelHdRegex = Regex(
        """intel(?:\(r\))?\s+hd\s+graphics\s+(2000|3000|4000|4200|4400|4600|500|510|515|520)\b""",
        RegexOption.IGNORE_CASE,
    )

    /**
     * Pure adapter-name classifier (unit-tested): flags ONLY software renderers and genuinely
     * old/weak Intel HD iGPUs (<= 4600 / 500-520). Modern Iris Xe, UHD 620+, UHD 730/770,
     * Vega 3/8, Radeon, GeForce, RTX, and Arc stay in Optical mode.
     */
    fun isWeakGpuAdapter(adapterName: String?): Boolean {
        val raw = adapterName?.trim().orEmpty()
        if (raw.isEmpty()) return false
        val lower = raw.lowercase(Locale.ROOT)
        if (weakGpuMarkers.any { lower.contains(it) }) return true
        return weakIntelHdRegex.containsMatchIn(raw)
    }

    /**
     * Pure `GraphicsMode.Auto` -> `Lite` decision helper (unit-tested).
     * Threshold defaults to `8000L` ms so Lite only engages on genuinely weak hardware.
     */
    fun shouldAutoSwitchToLite(
        compileMs: Long?,
        compileFailed: Boolean,
        weakGpu: Boolean,
        thresholdMs: Long = AUTO_LITE_COMPILE_THRESHOLD_MS,
    ): Boolean = compileFailed || weakGpu || (compileMs != null && compileMs > thresholdMs)

    const val AUTO_LITE_COMPILE_THRESHOLD_MS = 8_000L

    fun ensureLoaded(coreDir: Path? = WindowsSystemBridge.findCoreDir()): Boolean {
        if (loaded) return true
        if (!System.getProperty("os.name").orEmpty().contains("win", ignoreCase = true)) return false
        if (!loadAttempted.compareAndSet(false, true)) return loaded
        val dir = coreDir ?: return false
        val dll = dir.resolve("astat_win.dll")
        if (!AssetIntegrity.isRegularNonReparseFile(dll)) return false
        return try {
            AssetIntegrity.verifyFile("core/astat_win.dll", dll)
            val realDll = dll.toRealPath(LinkOption.NOFOLLOW_LINKS)
            runCatching { System.loadLibrary("jawt") }
            System.load(realDll.toString())
            loaded = true
            true
        } catch (err: Throwable) {
            println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][NativeWin] Failed to verify/load astat_win.dll: ${err.message}")
            false
        }
    }

    fun isAvailable(): Boolean = loaded || ensureLoaded()

    fun applyRoundedFrame(window: Window, radiusPx: Int): Boolean {
        if (!isAvailable()) return false
        return runCatching { configureRoundedFrameForWindow(window, radiusPx.coerceAtLeast(0)) }.getOrDefault(false)
    }

    fun minimizeWindowAnimated(window: Window): Boolean {
        if (!isAvailable()) return false
        return runCatching { minimizeAnimatedForWindow(window) }.getOrDefault(false)
    }

    fun tryRefreshWinInet(): Boolean {
        if (!isAvailable()) return false
        return runCatching { refreshWinInet() }.getOrDefault(false)
    }

    fun gpuAdapterName(): String? {
        cachedGpuAdapter?.let { return it }
        if (!isAvailable()) return null
        val name = runCatching { getGpuAdapterName() }.getOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        if (name != null) cachedGpuAdapter = name
        return name
    }

    fun isWeakGpuDetected(): Boolean {
        cachedWeakGpu?.let { return it }
        if (!isAvailable()) return false
        val detected = runCatching {
            val adapter = gpuAdapterName()
            if (!adapter.isNullOrEmpty()) {
                isWeakGpuAdapter(adapter)
            } else {
                detectGpuHint() != 0
            }
        }.getOrDefault(false)
        cachedWeakGpu = detected
        return detected
    }

    @JvmStatic
    private external fun configureRoundedFrameForWindow(window: Window, radiusPx: Int): Boolean

    @JvmStatic
    private external fun configureRoundedFrame(hwnd: Long, radiusPx: Int): Boolean

    @JvmStatic
    private external fun minimizeAnimatedForWindow(window: Window): Boolean

    @JvmStatic
    private external fun minimizeAnimated(hwnd: Long): Boolean

    @JvmStatic
    private external fun refreshWinInet(): Boolean

    @JvmStatic
    private external fun detectGpuHint(): Int

    @JvmStatic
    private external fun getGpuAdapterName(): String?
}
