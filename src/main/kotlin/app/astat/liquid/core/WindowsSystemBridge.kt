package app.astat.liquid.core

import app.astat.liquid.model.ZapretPreset
import java.awt.Toolkit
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
import java.nio.file.Path
import java.nio.file.Paths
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
    private val allowedProxyRegNames = setOf("ProxyEnable", "ProxyServer", "ProxyOverride")
    private const val MAX_BAT_BYTES = 256L * 1024L
    private const val MAX_WINWS_ARGS = 256
    private const val MAX_ARG_LENGTH = 4096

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

    private fun proxyMarkerFile(): Path = appDataDir().resolve("runtime").resolve("proxy.marker")

    fun appDataDir(): Path {
        val base = System.getenv("APPDATA")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")
        return Paths.get(base, "ASTAT-Liquid")
    }

    fun stateFile(): Path = appDataDir().resolve("state.json")

    fun runtimeConfigFile(): Path = appDataDir().resolve("runtime").resolve("citrus.json")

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

    fun findFreeLoopbackPort(preferred: Int): Int {
        if (preferred in 1024..65535) {
            try {
                ServerSocket(preferred, 1, InetAddress.getLoopbackAddress()).use { return preferred }
            } catch (_: Throwable) {
            }
        }
        return ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { it.localPort }
    }

    fun findFreeLoopbackTcpUdpPort(preferred: Int): Int {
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

    fun cleanupZapretAndWinDivert(killAllWinws: Boolean = true) {
        if (!isElevated()) return
        if (killAllWinws) {
            runSystemExeQuiet("taskkill.exe", "/F", "/IM", "winws2.exe", timeoutSec = 3L)
            runSystemExeQuiet("taskkill.exe", "/F", "/IM", "winws.exe", timeoutSec = 3L)
            runQuietly { Thread.sleep(150L) }
        }
        cleanupStaleWinDivertIfNoWinws()
    }

    fun isElevated(): Boolean = runCatching {
        val p = ProcessBuilder(system32Exe("net.exe"), "session")
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
        val finished = p.waitFor(2, TimeUnit.SECONDS)
        if (!finished) {
            p.destroyForcibly()
            false
        } else {
            p.exitValue() == 0
        }
    }.getOrDefault(false)

    fun copyToClipboard(text: String): Boolean = runCatching {
        val sel = StringSelection(text)
        Toolkit.getDefaultToolkit().systemClipboard.setContents(sel, sel)
        true
    }.getOrDefault(false)

    fun cleanupStaleProxyIfOurs() {
        val marker = proxyMarkerFile()
        val markerServer = if (Files.isRegularFile(marker)) {
            runCatching { Files.readString(marker, StandardCharsets.UTF_8).trim() }.getOrNull()?.takeIf { it.isNotBlank() }
        } else {
            null
        }
        val expected = appliedProxyServer ?: markerServer ?: return
        val cur = readCurrentProxy() ?: return
        val srv = cur.server.orEmpty()
        if (cur.enabled == 1 && srv == expected) {
            regAddDword("ProxyEnable", 0)
            refreshWinInet()
        }
        runQuietly { Files.deleteIfExists(marker) }
    }

    fun enableSystemProxy(port: Int) {
        if (port !in 1..65535) return
        val target = "127.0.0.1:$port"
        if (!proxyAppliedByUs) {
            savedProxy = readCurrentProxy()
        }
        regAddDword("ProxyEnable", 1)
        regAddString("ProxyServer", target)
        regAddString("ProxyOverride", PROXY_BYPASS)
        appliedProxyServer = target
        proxyAppliedByUs = true
        runQuietly {
            val marker = proxyMarkerFile()
            Files.createDirectories(marker.parent)
            Files.writeString(marker, target, StandardCharsets.UTF_8)
            restrictFileToCurrentUser(marker)
        }
        refreshWinInet()
    }

    fun restoreSystemProxy() {
        if (!proxyAppliedByUs) return
        val prev = savedProxy
        val applied = appliedProxyServer
        savedProxy = null
        proxyAppliedByUs = false
        appliedProxyServer = null
        val cur = readCurrentProxy()
        // Only restore if the active proxy is still ours (don't clobber unrelated user changes!)
        if (cur == null || applied == null || cur.server.orEmpty() == applied) {
            if (prev != null) {
                regAddDword("ProxyEnable", prev.enabled)
                if (!prev.server.isNullOrBlank()) regAddString("ProxyServer", prev.server)
                else regDelete("ProxyServer")
                if (!prev.override.isNullOrBlank()) regAddString("ProxyOverride", prev.override)
                else regDelete("ProxyOverride")
            } else {
                regAddDword("ProxyEnable", 0)
            }
            refreshWinInet()
        }
        runQuietly { Files.deleteIfExists(proxyMarkerFile()) }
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

    fun restrictFileToCurrentUser(path: Path) {
        val user = System.getenv("USERNAME")?.takeIf { it.isNotBlank() && it.none { c -> c.code < 0x20 || c in charArrayOf('"', '/', '\\', ':') } }
            ?: return
        val domain = System.getenv("USERDOMAIN")?.takeIf { it.isNotBlank() && it.none { c -> c.code < 0x20 || c in charArrayOf('"', '/', '\\', ':') } }
        val principal = if (domain != null) "$domain\\$user" else user
        runQuietly {
            val p = ProcessBuilder(system32Exe("icacls.exe"), path.toAbsolutePath().toString(), "/inheritance:r", "/grant:r", "$principal:(F)")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
            if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroyForcibly()
        }
    }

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
        val args = extractWinwsArgs(realBat, realDir)
        if (args.isEmpty()) {
            onLog("Не удалось разобрать параметры winws2.exe из $presetId.bat")
            return null
        }
        val binDir = realDir.resolve("bin")
        return runCatching {
            ProcessBuilder(listOf(winwsExe.toString()) + args)
                .directory(binDir.toFile())
                .redirectErrorStream(true)
                .start()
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
        val binDir = zapretDir.resolve("bin").toString() + "\\"
        val listsDir = zapretDir.resolve("lists").toString() + "\\"
        val luaDir = zapretDir.resolve("lua").toString() + "\\"
        val expanded = afterExe
            .replace("%BIN%", binDir, true)
            .replace("%LISTS%", listsDir, true)
            .replace("%LUA%", luaDir, true)
            .replace("%~dp0", zapretDir.toString() + "\\", true)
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
        // Reject unexpanded %VAR% tokens or shell redirection characters outside quoted args
        val unexpandedVarRegex = Regex("""^%[A-Za-z_][A-Za-z0-9_]*%$""")
        return tokens.filterNot {
            it.startsWith(">") || it.startsWith("<") || it == "|" || it == "&" || it == "&&" || unexpandedVarRegex.matches(it)
        }
    }
}
