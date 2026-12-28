package app.astat.liquid.core

import app.astat.liquid.model.ZapretPreset
import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.util.Locale
import java.util.Timer
import java.util.TimerTask
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.TimeUnit
import kotlin.io.path.exists
import kotlin.io.path.isRegularFile
import kotlin.io.path.name
import kotlin.io.path.nameWithoutExtension

/**
 * Windows OS integration bridge:
 * - Locates bundled `core/citrus.exe` and `zapret/bin/winws2.exe`.
 * - Safely manages HKCU System Proxy with save/restore & stale cleanup.
 * - Handles graceful Citrus TUN teardown (`PATCH /configs` + `DELETE /connections`).
 * - Checks elevation status, discovers Zapret `.bat` strategies, and copies text to clipboard.
 */
object WindowsSystemBridge {
    private const val REG_INET_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    private const val PROXY_BYPASS = "localhost;127.*;10.*;172.16.*;192.168.*;*.local;<local>"
    private const val LEGACY_PROXY_PORT = 17890
    private val allowedProxyRegNames = setOf("ProxyEnable", "ProxyServer", "ProxyOverride")
    private const val MAX_BAT_BYTES = 256L * 1024L
    private const val MAX_WINWS_ARGS = 256
    private const val MAX_ARG_LENGTH = 4096
    private const val CLIPBOARD_CLEAR_DELAY_MS = 45_000L

    private const val SID_SYSTEM = "*S-1-5-18"
    private const val SID_ADMINS = "*S-1-5-32-544"
    private val sidRegex = Regex("""^S-1-\d+(?:-\d+)+$""")
    private val unexpandedVarRegex = Regex("""%[A-Za-z_][A-Za-z0-9_]*%""")
    private val blobHexRegex = Regex("""^[A-Za-z0-9_]+:0x[0-9a-fA-F]{2,512}$""")
    private const val ALLOWED_ZERO256_LUA_INIT = "zero256=string.rep(string.char(0),256)"

    private val allowedWinwsFlags = setOf(
        "--blob", "--filter-l7", "--filter-tcp", "--filter-udp",
        "--hostlist", "--hostlist-domains", "--hostlist-exclude", "--hostlist-exclude-domains",
        "--import", "--ipcache-hostname", "--ipcache-lifetime", "--ipset", "--ipset-exclude",
        "--lua-desync", "--lua-init", "--name", "--new", "--out-range",
        "--payload", "--template", "--wf-tcp-out", "--wf-udp-out",
    )

    private val forbiddenLuaDesyncPatterns = listOf(
        "cond_code", "load(", "loadstring", "os.execute", "io.popen", "dofile", "loadfile", "require(",
    )

    private val clipboardTimer = Timer("astat-clipboard-clear", true)
    private val ownedZapretPids = CopyOnWriteArraySet<Long>()
    @Volatile private var cachedUserSid: String? = null
    @Volatile private var cachedIsElevated: Boolean? = null
    @Volatile private var lastClipboardSecret: String? = null

    private data class SavedProxy(val enabled: Int, val server: String?, val override: String?)

    @Volatile
    private var savedProxy: SavedProxy? = null

    @Volatile
    private var proxyAppliedByUs: Boolean = false

    @Volatile
    private var appliedProxyServer: String? = null

    private inline fun runQuietly(block: () -> Unit) {
        try {
            block()
        } catch (_: Throwable) {
        }
    }

    private fun systemRoot(): Path {
        val env = System.getenv("SystemRoot")?.takeIf { it.isNotBlank() } ?: "C:\\Windows"
        return Paths.get(env)
    }

    private fun system32Exe(relativeName: String): String =
        systemRoot().resolve("System32").resolve(relativeName).toString()

    private fun proxyMarkerFile(): Path = runtimeDir().resolve("proxy.marker")

    private fun legacyProxyMarkerFile(): Path = appDataDir().resolve("runtime").resolve("proxy.marker")

    private fun legacyRuntimeConfigFile(): Path = appDataDir().resolve("runtime").resolve("citrus.json")

    private fun zapretPidFile(): Path = runtimeDir().resolve("winws.pid")

    fun appDataDir(): Path {
        val base = System.getenv("APPDATA")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")
        return Paths.get(base, "ASTAT-Liquid")
    }

    /**
     * When elevated, isolate privileged runtime config (`citrus.json`, `proxy.marker`,
     * `winws.pid`) under `%ProgramData%\ASTAT\runtime` protected by a SYSTEM+Admins-only
     * DACL so medium-integrity processes of the same user cannot tamper with them.
     * Falls back to `%APPDATA%\ASTAT-Liquid\runtime` when running unelevated (dev mode).
     */
    fun runtimeDir(): Path {
        if (isElevated()) {
            val programData = System.getenv("ProgramData")?.takeIf { it.isNotBlank() } ?: "C:\\ProgramData"
            return Paths.get(programData, "ASTAT", "runtime")
        }
        return appDataDir().resolve("runtime")
    }

    fun stateFile(): Path = appDataDir().resolve("state.json")

    fun instanceLockFile(): Path = appDataDir().resolve("instance.lock")

    fun runtimeConfigFile(): Path = runtimeDir().resolve("citrus.json")

    fun legacyRemontyashConfigFile(): Path {
        val base = System.getenv("APPDATA")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")
        return Paths.get(base, "RemontyashConnect", "config.json")
    }

    private fun searchRoots(): List<Path> {
        val roots = linkedSetOf<Path>()
        System.getProperty("compose.application.resources.dir")?.let { roots.add(Paths.get(it)) }
        runQuietly {
            val codeSrc = WindowsSystemBridge::class.java.protectionDomain.codeSource?.location?.toURI()
            if (codeSrc != null) {
                var p: Path? = Paths.get(codeSrc).toAbsolutePath()
                var steps = 0
                while (p != null && steps < 5) {
                    roots.add(p)
                    p = p.parent
                    steps++
                }
            }
        }
        val cwd = Paths.get(System.getProperty("user.dir") ?: ".").toAbsolutePath()
        roots.add(cwd)
        cwd.parent?.let(roots::add)
        ProcessHandle.current().info().command().orElse(null)?.let { cmd ->
            Paths.get(cmd).toAbsolutePath().parent?.let(roots::add)
        }
        return roots.toList()
    }

    fun findCoreDir(): Path? {
        for (root in searchRoots()) {
            val candidate = root.resolve("core")
            if (candidate.resolve("citrus.exe").isRegularFile()) return candidate
        }
        return null
    }

    fun findZapretDir(): Path? {
        for (root in searchRoots()) {
            val candidate = root.resolve("zapret")
            if (candidate.resolve("bin").resolve("winws2.exe").isRegularFile()) return candidate
        }
        return null
    }

    fun findFreeLoopbackPort(preferred: Int = 0): Int {
        val lo = InetAddress.getLoopbackAddress()
        if (preferred in 1024..65535) {
            try {
                ServerSocket(preferred, 1, lo).use { return preferred }
            } catch (_: Throwable) {
            }
        }
        return ServerSocket(0, 1, lo).use { it.localPort }
    }

    fun findFreeLoopbackTcpUdpPort(preferred: Int = 0): Int {
        val lo = InetAddress.getLoopbackAddress()
        fun canBind(port: Int): Boolean = try {
            ServerSocket(port, 1, lo).use {
                DatagramSocket(port, lo).use { true }
            }
        } catch (_: Throwable) {
            false
        }
        if (preferred in 1024..65535 && canBind(preferred)) return preferred
        repeat(16) {
            val candidate = runCatching { ServerSocket(0, 1, lo).use { it.localPort } }.getOrNull() ?: return@repeat
            if (canBind(candidate)) return candidate
        }
        return findFreeLoopbackPort(preferred)
    }

    /**
     * Verifies via `System32\netstat.exe` that `127.0.0.1:<port>` is LISTENING and owned
     * by [expectedPid] before sending the controller Bearer secret (mitigates port TOCTOU).
     */
    fun isLoopbackTcpPortOwnedByPid(port: Int, expectedPid: Long): Boolean {
        if (port !in 1..65535 || expectedPid <= 0L) return false
        return runCatching {
            val p = ProcessBuilder(system32Exe("netstat.exe"), "-ano", "-p", "tcp")
                .redirectErrorStream(true)
                .start()
            val out = BufferedReader(InputStreamReader(p.inputStream, StandardCharsets.UTF_8)).use { it.readText() }
            if (!p.waitFor(2, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                return@runCatching false
            }
            val needle = "127.0.0.1:$port"
            val pidStr = expectedPid.toString()
            out.lineSequence().any { raw ->
                val parts = raw.trim().split(Regex("\\s+"))
                parts.size >= 5 &&
                    parts[0].equals("TCP", ignoreCase = true) &&
                    parts[1] == needle &&
                    parts[3].equals("LISTENING", ignoreCase = true) &&
                    parts[4] == pidStr
            }
        }.getOrDefault(false)
    }

    private fun isProcessRunning(imageName: String): Boolean = runCatching {
        val p = ProcessBuilder(system32Exe("tasklist.exe"), "/FI", "IMAGENAME eq $imageName", "/NH")
            .redirectErrorStream(true)
            .start()
        val out = BufferedReader(InputStreamReader(p.inputStream, StandardCharsets.UTF_8)).use { it.readText() }
        if (!p.waitFor(2, TimeUnit.SECONDS)) {
            p.destroyForcibly()
            false
        } else {
            out.contains(imageName, ignoreCase = true)
        }
    }.getOrDefault(false)

    private fun runSystemExeQuiet(exeName: String, vararg args: String, timeoutSec: Long = 3L) {
        runQuietly {
            val p = ProcessBuilder(listOf(system32Exe(exeName)) + args)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
            if (!p.waitFor(timeoutSec, TimeUnit.SECONDS)) p.destroyForcibly()
        }
    }

    /**
     * Stops and removes stale WinDivert kernel driver services (`WinDivert` / `WinDivert14`)
     * that can remain in RUNNING / STOP_PENDING state after an abrupt `winws2.exe` exit.
     */
    fun cleanupStaleWinDivertIfNoWinws() {
        if (!isElevated()) return
        if (isProcessRunning("winws2.exe") || isProcessRunning("winws.exe")) return
        runSystemExeQuiet("sc.exe", "stop", "WinDivert", timeoutSec = 3L)
        runSystemExeQuiet("sc.exe", "delete", "WinDivert", timeoutSec = 3L)
        runSystemExeQuiet("sc.exe", "stop", "WinDivert14", timeoutSec = 3L)
        runSystemExeQuiet("sc.exe", "delete", "WinDivert14", timeoutSec = 3L)
    }

    fun trackZapretPid(pid: Long) {
        if (pid <= 0L) return
        ownedZapretPids.add(pid)
        runQuietly {
            writeProtectedFile(
                zapretPidFile(),
                ownedZapretPids.joinToString("\n").toByteArray(StandardCharsets.UTF_8),
                adminOnlyWhenElevated = true,
            )
        }
    }

    fun untrackZapretPid(pid: Long) {
        ownedZapretPids.remove(pid)
        runQuietly {
            val pf = zapretPidFile()
            if (ownedZapretPids.isEmpty()) {
                Files.deleteIfExists(pf)
            } else {
                writeProtectedFile(
                    pf,
                    ownedZapretPids.joinToString("\n").toByteArray(StandardCharsets.UTF_8),
                    adminOnlyWhenElevated = true,
                )
            }
        }
    }

    private fun readPersistedZapretPids(): Set<Long> {
        val pf = zapretPidFile()
        if (!AssetIntegrity.isRegularNonReparseFile(pf)) return emptySet()
        return runCatching {
            Files.readString(pf, StandardCharsets.UTF_8)
                .lineSequence()
                .mapNotNull { it.trim().toLongOrNull() }
                .filter { it > 0L }
                .toSet()
        }.getOrDefault(emptySet())
    }

    fun cleanupZapretAndWinDivert(killAllWinws: Boolean = false) {
        if (!isElevated()) return
        val pidsToKill = (ownedZapretPids + readPersistedZapretPids()).toSet()
        for (pid in pidsToKill) {
            // Only kill the PID if it is actually a winws2/winws process
            val isWinws = runCatching {
                val p = ProcessBuilder(system32Exe("tasklist.exe"), "/FI", "PID eq $pid", "/NH")
                    .redirectErrorStream(true)
                    .start()
                val out = BufferedReader(InputStreamReader(p.inputStream, StandardCharsets.UTF_8)).use { it.readText() }
                if (!p.waitFor(2, TimeUnit.SECONDS)) {
                    p.destroyForcibly()
                    false
                } else {
                    out.contains("winws2.exe", ignoreCase = true) || out.contains("winws.exe", ignoreCase = true)
                }
            }.getOrDefault(false)
            if (isWinws) {
                runSystemExeQuiet("taskkill.exe", "/F", "/PID", pid.toString(), timeoutSec = 3L)
            }
            ownedZapretPids.remove(pid)
        }
        runQuietly { Files.deleteIfExists(zapretPidFile()) }
        if (killAllWinws && pidsToKill.isEmpty()) {
            // Only fall back to legacy global cleanup when explicitly requested and no PID was tracked
            runSystemExeQuiet("taskkill.exe", "/F", "/IM", "winws2.exe", timeoutSec = 3L)
            runSystemExeQuiet("taskkill.exe", "/F", "/IM", "winws.exe", timeoutSec = 3L)
            runQuietly { Thread.sleep(150L) }
        }
        if (pidsToKill.isNotEmpty()) {
            runQuietly { Thread.sleep(150L) }
        }
        cleanupStaleWinDivertIfNoWinws()
    }

    /**
     * Checks process token elevation via `whoami.exe /groups` looking for High (`S-1-16-12288`)
     * or System (`S-1-16-16384`) Mandatory Level SIDs. Works reliably even when `LanmanServer`
     * is disabled on hardened Windows 10/11 systems.
     */
    fun isElevated(): Boolean {
        cachedIsElevated?.let { return it }
        val result = runCatching {
            val p = ProcessBuilder(system32Exe("whoami.exe"), "/groups", "/fo", "csv", "/nh")
                .redirectErrorStream(true)
                .start()
            val out = BufferedReader(InputStreamReader(p.inputStream, StandardCharsets.UTF_8)).use { it.readText() }
            val finished = p.waitFor(3, TimeUnit.SECONDS)
            if (!finished) {
                p.destroyForcibly()
                false
            } else {
                p.exitValue() == 0 && (out.contains("S-1-16-12288") || out.contains("S-1-16-16384"))
            }
        }.getOrDefault(false)
        cachedIsElevated = result
        return result
    }

    fun currentUserSid(): String? {
        cachedUserSid?.let { return it }
        val resolved = runCatching {
            val p = ProcessBuilder(system32Exe("whoami.exe"), "/user", "/fo", "csv", "/nh")
                .redirectErrorStream(true)
                .start()
            val out = BufferedReader(InputStreamReader(p.inputStream, StandardCharsets.UTF_8)).use { it.readText().trim() }
            if (!p.waitFor(3, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                return@runCatching null
            }
            if (p.exitValue() != 0 || out.isEmpty()) return@runCatching null
            val sid = out.substringAfterLast(',').trim().trim('"')
            sid.takeIf { sidRegex.matches(it) }
        }.getOrNull()
        if (resolved != null) cachedUserSid = resolved
        return resolved
    }

    /**
     * Copies text to the Windows clipboard. When [sensitive] is true, schedules a daemon
     * auto-clear after 45s if the clipboard contents still match the copied secret.
     * Note: Win32 `ExcludeClipboardContentFromMonitorProcessing` requires native API not
     * exposed in pure JDK 17 Swing.
     */
    fun copyToClipboard(text: String, sensitive: Boolean = false): Boolean = runCatching {
        val sel = StringSelection(text)
        Toolkit.getDefaultToolkit().systemClipboard.setContents(sel, sel)
        if (sensitive) {
            lastClipboardSecret = text
            clipboardTimer.schedule(object : TimerTask() {
                override fun run() {
                    runQuietly {
                        if (lastClipboardSecret != text) return@runQuietly
                        val cb = Toolkit.getDefaultToolkit().systemClipboard
                        val cur = runCatching { cb.getData(DataFlavor.stringFlavor) as? String }.getOrNull()
                        if (cur == text) {
                            val empty = StringSelection("")
                            cb.setContents(empty, empty)
                        }
                        if (lastClipboardSecret == text) lastClipboardSecret = null
                    }
                }
            }, CLIPBOARD_CLEAR_DELAY_MS)
        }
        true
    }.getOrDefault(false)

    fun readPacAutoConfigUrl(): String? = runCatching {
        val p = ProcessBuilder(system32Exe("reg.exe"), "query", REG_INET_KEY, "/v", "AutoConfigURL")
            .redirectErrorStream(true)
            .start()
        val out = BufferedReader(InputStreamReader(p.inputStream, StandardCharsets.UTF_8)).use { it.readText() }
        if (!p.waitFor(2, TimeUnit.SECONDS)) {
            p.destroyForcibly()
            return@runCatching null
        }
        if (p.exitValue() != 0) return@runCatching null
        out.lineSequence()
            .map { it.trim() }
            .firstOrNull { it.startsWith("AutoConfigURL", ignoreCase = true) }
            ?.split(Regex("\\s{2,}"))
            ?.lastOrNull()
            ?.trim()
            ?.takeIf { it.isNotBlank() }
    }.getOrNull()

    private fun readMarkerServer(path: Path): String? =
        if (Files.isRegularFile(path)) {
            runCatching { Files.readString(path, StandardCharsets.UTF_8).trim() }.getOrNull()?.takeIf { it.isNotBlank() }
        } else {
            null
        }

    private fun collectKnownProxyMarkers(): Set<String> = buildSet {
        appliedProxyServer?.takeIf { it.isNotBlank() }?.let(this::add)
        readMarkerServer(proxyMarkerFile())?.let(this::add)
        readMarkerServer(legacyProxyMarkerFile())?.let(this::add)
    }

    private fun isLoopbackPortListening(port: Int): Boolean = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 80)
            true
        }
    }.getOrDefault(false)

    internal fun isStaleAstatProxy(
        enabled: Int,
        server: String?,
        knownMarkers: Set<String>,
        legacyPortListening: Boolean,
    ): Boolean {
        if (enabled != 1) return false
        val srv = server?.trim().orEmpty()
        if (srv.isEmpty()) return false
        if (srv in knownMarkers) return true
        return srv == "127.0.0.1:$LEGACY_PROXY_PORT" && !legacyPortListening
    }

    fun cleanupOrphanCitrusProcesses(coreDir: Path, excludePid: Long = -1L): Int {
        val targetExe = runCatching { coreDir.resolve("citrus.exe").toRealPath() }
            .getOrElse { coreDir.resolve("citrus.exe").toAbsolutePath().normalize() }
        var killed = 0
        runQuietly {
            ProcessHandle.allProcesses().forEach { ph ->
                val pid = ph.pid()
                if (pid == excludePid) return@forEach
                val cmd = ph.info().command().orElse(null) ?: return@forEach
                val matches = runCatching {
                    val p = Paths.get(cmd)
                    val norm = runCatching { p.toRealPath() }.getOrElse { p.toAbsolutePath().normalize() }
                    norm.toString().equals(targetExe.toString(), ignoreCase = true)
                }.getOrDefault(false)
                if (matches) {
                    runQuietly { ph.destroyForcibly() }
                    killed++
                }
            }
        }
        return killed
    }

    fun cleanupStaleProxyIfOurs() {
        val marker = proxyMarkerFile()
        val legacyMarker = legacyProxyMarkerFile()
        val markers = collectKnownProxyMarkers()
        val cur = readCurrentProxy()
        if (cur != null) {
            val legacyListening = if (cur.server?.trim() == "127.0.0.1:$LEGACY_PROXY_PORT") {
                isLoopbackPortListening(LEGACY_PROXY_PORT)
            } else {
                true
            }
            if (isStaleAstatProxy(cur.enabled, cur.server, markers, legacyListening)) {
                regAddDword("ProxyEnable", 0)
                regDelete("ProxyServer")
                refreshWinInet()
            }
        }
        runQuietly { Files.deleteIfExists(marker) }
        if (legacyMarker != marker) {
            runQuietly { Files.deleteIfExists(legacyMarker) }
        }
        if (isElevated()) {
            val legacyCfg = legacyRuntimeConfigFile()
            if (legacyCfg != runtimeConfigFile()) {
                runQuietly { Files.deleteIfExists(legacyCfg) }
            }
        }
    }

    fun enableSystemProxy(port: Int) {
        if (port !in 1..65535) return
        val target = "127.0.0.1:$port"
        if (!proxyAppliedByUs) {
            val cur = readCurrentProxy()
            val markers = collectKnownProxyMarkers()
            val legacyListening = if (cur?.server?.trim() == "127.0.0.1:$LEGACY_PROXY_PORT") {
                isLoopbackPortListening(LEGACY_PROXY_PORT)
            } else {
                true
            }
            // Never save our own stale/legacy proxy as the "user's previous proxy", otherwise
            // switching to TUN later would resurrect a dead loopback proxy (e.g. 127.0.0.1:17890).
            savedProxy = if (cur != null && isStaleAstatProxy(cur.enabled, cur.server, markers, legacyListening)) {
                SavedProxy(0, null, null)
            } else {
                cur
            }
        }
        regAddDword("ProxyEnable", 1)
        regAddString("ProxyServer", target)
        regAddString("ProxyOverride", PROXY_BYPASS)
        appliedProxyServer = target
        proxyAppliedByUs = true
        runQuietly {
            writeProtectedFile(
                proxyMarkerFile(),
                target.toByteArray(StandardCharsets.UTF_8),
                adminOnlyWhenElevated = true,
            )
        }
        refreshWinInet()
    }

    fun restoreSystemProxy() {
        if (!proxyAppliedByUs) return
        val prev = savedProxy
        val applied = appliedProxyServer
        val markers = collectKnownProxyMarkers()
        savedProxy = null
        proxyAppliedByUs = false
        appliedProxyServer = null
        val cur = readCurrentProxy()
        // Only restore if the active proxy is still ours (don't clobber unrelated user changes!)
        if (cur == null || applied == null || cur.server.orEmpty() == applied) {
            val prevIsStale = prev != null && isStaleAstatProxy(
                prev.enabled,
                prev.server,
                markers,
                legacyPortListening = if (prev.server?.trim() == "127.0.0.1:$LEGACY_PROXY_PORT") {
                    isLoopbackPortListening(LEGACY_PROXY_PORT)
                } else {
                    true
                },
            )
            if (prev != null && !prevIsStale) {
                regAddDword("ProxyEnable", prev.enabled)
                if (!prev.server.isNullOrBlank()) regAddString("ProxyServer", prev.server)
                else regDelete("ProxyServer")
                if (!prev.override.isNullOrBlank()) regAddString("ProxyOverride", prev.override)
                else regDelete("ProxyOverride")
            } else {
                regAddDword("ProxyEnable", 0)
                regDelete("ProxyServer")
            }
            refreshWinInet()
        }
        runQuietly { Files.deleteIfExists(proxyMarkerFile()) }
        val legacyMarker = legacyProxyMarkerFile()
        if (legacyMarker != proxyMarkerFile()) {
            runQuietly { Files.deleteIfExists(legacyMarker) }
        }
    }

    private fun readCurrentProxy(): SavedProxy? = runCatching {
        val p = ProcessBuilder(system32Exe("reg.exe"), "query", REG_INET_KEY)
            .redirectErrorStream(true)
            .start()
        val out = BufferedReader(InputStreamReader(p.inputStream, StandardCharsets.UTF_8)).use { it.readText() }
        if (!p.waitFor(3, TimeUnit.SECONDS)) {
            p.destroyForcibly()
            return@runCatching null
        }
        var enabled = 0
        var server: String? = null
        var override: String? = null
        for (line in out.lineSequence()) {
            val t = line.trim()
            when {
                t.startsWith("ProxyEnable", true) -> {
                    enabled = t.substringAfterLast(' ').removePrefix("0x").toIntOrNull(16) ?: 0
                }
                t.startsWith("ProxyServer", true) -> {
                    server = t.split(Regex("\\s{2,}")).lastOrNull()?.trim()
                }
                t.startsWith("ProxyOverride", true) -> {
                    override = t.split(Regex("\\s{2,}")).lastOrNull()?.trim()
                }
            }
        }
        SavedProxy(enabled, server, override)
    }.getOrNull()

    private fun sanitizeRegValue(value: String): String =
        value.filter { it.code >= 0x20 && it.code != 0x7F }.take(512)

    private fun regAddDword(name: String, value: Int) {
        if (name !in allowedProxyRegNames) return
        runQuietly {
            val p = ProcessBuilder(system32Exe("reg.exe"), "add", REG_INET_KEY, "/v", name, "/t", "REG_DWORD", "/d", value.toString(), "/f")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
            if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroyForcibly()
        }
    }

    private fun regAddString(name: String, value: String) {
        if (name !in allowedProxyRegNames) return
        val clean = sanitizeRegValue(value)
        runQuietly {
            val p = ProcessBuilder(system32Exe("reg.exe"), "add", REG_INET_KEY, "/v", name, "/t", "REG_SZ", "/d", clean, "/f")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
            if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroyForcibly()
        }
    }

    private fun regDelete(name: String) {
        if (name !in allowedProxyRegNames) return
        runQuietly {
            val p = ProcessBuilder(system32Exe("reg.exe"), "delete", REG_INET_KEY, "/v", name, "/f")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
            if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroyForcibly()
        }
    }

    private fun refreshWinInet() {
        // Note: pure JDK 17 lacks built-in WinInet / Foreign Function & Memory bindings.
        // Invokes System32 PowerShell with absolute path and minimal flags to broadcast
        // INTERNET_OPTION_SETTINGS_CHANGED (39) and INTERNET_OPTION_REFRESH (37).
        runQuietly {
            val script = """
                Add-Type -Namespace Win -Name Inet -MemberDefinition '[DllImport("wininet.dll")] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);';
                [Win.Inet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null;
                [Win.Inet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null;
            """.trimIndent()
            val psExe = system32Exe("WindowsPowerShell\\v1.0\\powershell.exe")
            val p = ProcessBuilder(psExe, "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
            if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroyForcibly()
        }
    }

    fun rejectReparsePoint(path: Path) {
        if (Files.isSymbolicLink(path)) {
            throw SecurityException("Refusing symbolic link path: ${path.fileName}")
        }
        if (Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            if (attrs.isSymbolicLink || attrs.isOther) {
                throw SecurityException("Refusing reparse point/special file: ${path.fileName}")
            }
        }
    }

    private fun applySidAclOrThrow(path: Path, isDirectory: Boolean, adminOnlyWhenElevated: Boolean) {
        val inherit = if (isDirectory) "(OI)(CI)(F)" else "(F)"
        val grants = mutableListOf(
            "$SID_SYSTEM:$inherit",
            "$SID_ADMINS:$inherit",
        )
        if (!adminOnlyWhenElevated || !isElevated()) {
            val userSid = currentUserSid()
                ?: throw SecurityException("Unable to resolve current user SID for ACL hardening")
            grants.add("*$userSid:$inherit")
        }
        val cmd = mutableListOf(
            system32Exe("icacls.exe"),
            path.toAbsolutePath().toString(),
            "/inheritance:r",
            "/grant:r",
        )
        cmd.addAll(grants)
        val p = ProcessBuilder(cmd)
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
        if (!p.waitFor(3, TimeUnit.SECONDS)) {
            p.destroyForcibly()
            throw SecurityException("Timed out applying SID ACL to ${path.fileName}")
        }
        if (p.exitValue() != 0) {
            throw SecurityException("icacls failed (exit=${p.exitValue()}) on ${path.fileName}")
        }
    }

    /**
     * Atomically writes [bytes] to [path] inside a protected directory:
     * 1. Rejects symlinks/junctions on directory and target.
     * 2. Creates a randomized temp file (`Files.createTempFile`).
     * 3. Applies strict SID-based ACLs *before* writing any bytes (fails closed on error).
     * 4. Atomically moves into place.
     */
    fun writeProtectedFile(path: Path, bytes: ByteArray, adminOnlyWhenElevated: Boolean = true) {
        val parent = path.toAbsolutePath().parent
            ?: throw SecurityException("Missing parent directory for ${path.fileName}")
        if (!Files.exists(parent, LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectories(parent)
        }
        rejectReparsePoint(parent)
        if (adminOnlyWhenElevated && isElevated()) {
            applySidAclOrThrow(parent, isDirectory = true, adminOnlyWhenElevated = true)
        }
        rejectReparsePoint(path)
        val tmp = Files.createTempFile(parent, "astat-", ".tmp")
        try {
            rejectReparsePoint(tmp)
            applySidAclOrThrow(tmp, isDirectory = false, adminOnlyWhenElevated = adminOnlyWhenElevated)
            Files.newOutputStream(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).use { out ->
                out.write(bytes)
                out.flush()
            }
            rejectReparsePoint(path)
            runCatching {
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            }.onFailure {
                Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (t: Throwable) {
            runQuietly { Files.deleteIfExists(tmp) }
            throw t
        }
    }

    fun restrictFileToCurrentUser(path: Path, adminOnlyWhenElevated: Boolean = false): Boolean = runCatching {
        rejectReparsePoint(path)
        applySidAclOrThrow(path, isDirectory = false, adminOnlyWhenElevated = adminOnlyWhenElevated)
        true
    }.getOrDefault(false)

    fun emergencySyncDisableTun(controllerPort: Int, secret: String) {
        if (controllerPort !in 1..65535 || secret.isEmpty() || secret.any { it == '\r' || it == '\n' || it.code < 0x20 }) return
        runQuietly {
            val body = """{"tun":{"enable":false}}"""
            val req = "PATCH /configs HTTP/1.1\r\nHost: 127.0.0.1:$controllerPort\r\nAuthorization: Bearer $secret\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", controllerPort), 200)
                s.soTimeout = 450
                s.getOutputStream().write(req.toByteArray(StandardCharsets.UTF_8))
                s.getOutputStream().flush()
                s.getInputStream().read(ByteArray(256))
            }
        }
        runQuietly {
            val req = "DELETE /connections HTTP/1.1\r\nHost: 127.0.0.1:$controllerPort\r\nAuthorization: Bearer $secret\r\nConnection: close\r\n\r\n"
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", controllerPort), 160)
                s.soTimeout = 250
                s.getOutputStream().write(req.toByteArray(StandardCharsets.UTF_8))
                s.getOutputStream().flush()
                s.getInputStream().read(ByteArray(128))
            }
        }
    }

    fun removeRuntimeConfig() {
        val cfg = runtimeConfigFile()
        runQuietly { Files.deleteIfExists(cfg) }
        runQuietly { Files.deleteIfExists(cfg.resolveSibling("citrus.json.tmp")) }
    }

    fun discoverZapretPresets(): List<ZapretPreset> {
        val dir = findZapretDir() ?: return emptyList()
        return runCatching {
            Files.list(dir).use { stream ->
                stream.filter { it.isRegularFile() && it.name.endsWith(".bat", true) && !it.name.equals("service.bat", true) }
                    .sorted(Comparator.comparing { it.name.lowercase() })
                    .map { p ->
                        val name = p.nameWithoutExtension
                        val note = when {
                            name.contains("FAKE TLS", true) -> "TLS ClientHello десинхр."
                            name.contains("MULTISPLIT", true) -> "Мультифрагментация"
                            name.contains("SIMPLE", true) -> "Минимальная задержка"
                            name.contains("EXP", true) -> "Экспериментальный профиль"
                            else -> "Профиль zapret (${p.name})"
                        }
                        ZapretPreset(id = name, name = name, note = note)
                    }
                    .toList()
            }
        }.getOrDefault(emptyList())
    }

    internal fun isSafeZapretPresetId(presetId: String): Boolean =
        presetId.isNotBlank() &&
            !presetId.contains('/') &&
            !presetId.contains('\\') &&
            !presetId.contains("..") &&
            !presetId.contains(':') &&
            !presetId.equals("service", ignoreCase = true) &&
            presetId.none { it.code < 0x20 || it.code == 0x7F }

    fun launchZapret(presetId: String, onLog: (String) -> Unit): Process? {
        if (!isSafeZapretPresetId(presetId)) {
            onLog("Недопустимое имя профиля Zapret")
            return null
        }
        val dir = findZapretDir() ?: run {
            onLog("zapret/bin/winws2.exe не найден")
            return null
        }
        if (!isElevated()) {
            onLog("Zapret DPI требует запуска от имени администратора")
            return null
        }
        val realDir = runCatching { dir.toRealPath() }.getOrElse { dir.toAbsolutePath().normalize() }
        val batPath = realDir.resolve("$presetId.bat").normalize()
        if (!batPath.startsWith(realDir) || !batPath.exists() || !batPath.isRegularFile()) {
            onLog("Профиль не найден: $presetId.bat")
            return null
        }
        val realBat = runCatching { batPath.toRealPath() }.getOrNull() ?: return null
        if (!realBat.startsWith(realDir) || !realBat.name.endsWith(".bat", true) || realBat.name.equals("service.bat", true)) {
            onLog("Профиль выходит за пределы каталога zapret")
            return null
        }
        val winwsExe = runCatching { realDir.resolve("bin").resolve("winws2.exe").toRealPath() }.getOrNull()
        if (winwsExe == null || !winwsExe.startsWith(realDir.resolve("bin"))) {
            onLog("zapret/bin/winws2.exe не найден или недоступен")
            return null
        }
        val binDir = realDir.resolve("bin")
        val luaDir = realDir.resolve("lua")
        // Fail-closed SHA-256 verification of Zapret binaries, target preset, and all Lua scripts
        runCatching {
            AssetIntegrity.verifyFile("zapret/bin/winws2.exe", winwsExe)
            AssetIntegrity.verifyFile("zapret/bin/WinDivert.dll", binDir.resolve("WinDivert.dll"))
            AssetIntegrity.verifyFile("zapret/bin/WinDivert64.sys", binDir.resolve("WinDivert64.sys"))
            AssetIntegrity.verifyFile("zapret/bin/cygwin1.dll", binDir.resolve("cygwin1.dll"))
            AssetIntegrity.verifyFile("zapret/${realBat.name}", realBat)
            AssetIntegrity.verifyDirectoryFiles(luaDir, "zapret/lua", ".lua")
        }.onFailure { err ->
            onLog("Проверка целостности Zapret не пройдена: ${err.message}")
            return null
        }

        val args = extractWinwsArgs(realBat, realDir)
        if (args.isEmpty()) {
            onLog("Не удалось разобрать или проверить параметры winws2.exe из $presetId.bat")
            return null
        }
        return runCatching {
            ProcessBuilder(listOf(winwsExe.toString()) + args)
                .directory(binDir.toFile())
                .redirectErrorStream(true)
                .start()
                .also { trackZapretPid(it.pid()) }
        }.onFailure {
            onLog("Ошибка запуска winws2.exe: ${it.message}")
        }.getOrNull()
    }

    internal fun extractWinwsArgs(batPath: Path, zapretDir: Path): List<String> {
        val size = runCatching { Files.size(batPath) }.getOrDefault(Long.MAX_VALUE)
        if (size <= 0L || size > MAX_BAT_BYTES) return emptyList()
        val content = runCatching { Files.readString(batPath, StandardCharsets.UTF_8) }.getOrNull() ?: return emptyList()
        val unfolded = content.replace(Regex("""\^[ \t]*(\r?\n)+"""), " ")
        val line = unfolded.lineSequence().firstOrNull { it.contains("winws", true) && it.contains("--") } ?: return emptyList()
        val afterExe = line.substringAfter("winws2.exe", missingDelimiterValue = "")
            .ifEmpty { line.substringAfter("winws.exe", missingDelimiterValue = "") }
            .trim()
            .removePrefix("\"")
            .trim()
        val normZapret = zapretDir.toAbsolutePath().normalize()
        val binDir = normZapret.resolve("bin")
        val listsDir = normZapret.resolve("lists")
        val luaDir = normZapret.resolve("lua")
        val expanded = afterExe
            .replace("%BIN%", binDir.toString() + "\\", true)
            .replace("%LISTS%", listsDir.toString() + "\\", true)
            .replace("%LUA%", luaDir.toString() + "\\", true)
            .replace("%~dp0", normZapret.toString() + "\\", true)
            .replace("%GameFilter%", "1024-65535", true)
            .replace("%GameFilterTCP%", "1024-65535", true)
            .replace("%GameFilterUDP%", "1024-65535", true)
            .replace("%YoutubeWSOptions%", "", true)
            .replace("%YoutubeWSProfile%", "", true)

        val tokens = mutableListOf<String>()
        val cur = StringBuilder()
        var inQuote = false
        for (ch in expanded) {
            if (ch.code < 0x20 && !ch.isWhitespace()) return emptyList()
            when {
                ch == '"' -> inQuote = !inQuote
                ch.isWhitespace() && !inQuote -> if (cur.isNotEmpty()) {
                    val tok = cur.toString()
                    if (tok.length > MAX_ARG_LENGTH || tok.contains('\u0000')) return emptyList()
                    tokens += tok
                    cur.clear()
                    if (tokens.size >= MAX_WINWS_ARGS) break
                }
                else -> cur.append(ch)
            }
        }
        if (cur.isNotEmpty() && tokens.size < MAX_WINWS_ARGS) {
            val tok = cur.toString()
            if (tok.length <= MAX_ARG_LENGTH && !tok.contains('\u0000')) {
                tokens += tok
            }
        }
        val filtered = mutableListOf<String>()
        for (tok in tokens) {
            // Drop standalone unexpanded %VAR% placeholders (compatibility with optional env vars)
            if (unexpandedVarRegex.matches(tok)) continue
            // Reject shell redirection/operators and embedded unexpanded %VAR% inside flags (e.g. --arg=%VAR%)
            if (tok.startsWith(">") || tok.startsWith("<") || tok == "|" || tok == "&" || tok == "&&") continue
            if (unexpandedVarRegex.containsMatchIn(tok)) return emptyList()
            // Strict CLI flag allowlist
            val flagName = tok.substringBefore('=').lowercase(Locale.ROOT)
            if (flagName !in allowedWinwsFlags) return emptyList()
            val hasValue = tok.contains('=')
            val value = if (hasValue) tok.substringAfter('=') else ""
            when (flagName) {
                "--lua-init" -> {
                    if (!hasValue) return emptyList()
                    if (value == ALLOWED_ZERO256_LUA_INIT) {
                        // Benign static buffer initializer used in bundled presets
                    } else if (value.startsWith("@")) {
                        val refPath = runCatching { Paths.get(value.substring(1)).toAbsolutePath().normalize() }.getOrNull()
                            ?: return emptyList()
                        if (!refPath.startsWith(luaDir) || !refPath.name.endsWith(".lua", true)) return emptyList()
                    } else {
                        // Reject arbitrary inline Lua code execution
                        return emptyList()
                    }
                }
                "--lua-desync" -> {
                    val lowerVal = value.lowercase(Locale.ROOT)
                    if (forbiddenLuaDesyncPatterns.any { lowerVal.contains(it) }) return emptyList()
                }
                "--hostlist", "--hostlist-exclude", "--ipset", "--ipset-exclude" -> {
                    if (!hasValue) return emptyList()
                    val refPath = runCatching { Paths.get(value).toAbsolutePath().normalize() }.getOrNull()
                        ?: return emptyList()
                    if (!refPath.startsWith(listsDir)) return emptyList()
                }
                "--blob" -> {
                    if (!hasValue) return emptyList()
                    if (!blobHexRegex.matches(value)) {
                        val rawRef = value.substringAfter(':', missingDelimiterValue = "")
                        if (!rawRef.startsWith("@")) return emptyList()
                        val refPath = runCatching { Paths.get(rawRef.substring(1)).toAbsolutePath().normalize() }.getOrNull()
                            ?: return emptyList()
                        if (!refPath.startsWith(binDir)) return emptyList()
                    }
                }
            }
            filtered += tok
        }
        return filtered
    }
}
