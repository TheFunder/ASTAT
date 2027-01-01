package app.astat.liquid.core

import app.astat.liquid.model.ZapretPreset
import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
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
import java.security.MessageDigest
import java.util.Locale
import java.util.Timer
import java.util.TimerTask
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.TimeUnit
import kotlin.io.path.exists
import kotlin.io.path.isRegularFile
import kotlin.io.path.name
import kotlin.io.path.nameWithoutExtension

data class RunningAppEntry(
    val exeName: String,
    val isProtectedCore: Boolean = false,
)

/**
 * Windows OS integration bridge:
 * - Locates bundled `core/citrus.exe`, `core/wininet-refresh.exe`, and `zapret/bin/winws2.exe`.
 * - Safely manages HKCU System Proxy with save/restore & stale cleanup (zero PowerShell/Add-Type).
 * - Handles graceful Citrus TUN teardown (`PATCH /configs` + `DELETE /connections`).
 * - Tracks Zapret (`winws.pid`) and VK TURN (`vkturn.pid`) PIDs with exact real-path orphan cleanup.
 * - Manages standard `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` autostart (no Admin needed).
 * - Performs one-time atomic migration from `%APPDATA%\ASTAT-Liquid` to `%APPDATA%\ASTAT`.
 * - Hashes clipboard secrets (SHA-256) so plaintext never lingers in JVM heap.
 */
object WindowsSystemBridge {
    private const val REG_INET_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
    private const val REG_RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    private const val AUTOSTART_REG_NAME = "ASTAT"
    private const val PROXY_BYPASS = "localhost;127.*;10.*;172.16.*;192.168.*;*.local;<local>"
    private val allowedProxyRegNames = setOf("ProxyEnable", "ProxyServer", "ProxyOverride")
    private const val MAX_BAT_BYTES = 256L * 1024L
    private const val MAX_WINWS_ARGS = 256
    private const val MAX_ARG_LENGTH = 4096
    private const val CLIPBOARD_CLEAR_DELAY_MS = 45_000L
    internal const val MIGRATED_V7_MARKER = ".migrated_v7"
    internal const val REMONTYASH_IMPORTED_MARKER = ".imported_remontyash_v7"

    data class LegacyMigrationResult(
        val migratedState: Boolean = false,
        val markerCreated: Boolean = false,
        val cleanedLegacyRuntime: Int = 0,
        val staleLegacyProxyServer: String? = null,
        val error: String? = null,
    )

    private const val SID_SYSTEM = "*S-1-5-18"
    private const val SID_ADMINS = "*S-1-5-32-544"
    private val sidRegex = Regex("""^S-1-\d+(?:-\d+)+$""")
    private val unexpandedVarRegex = Regex("""%[A-Za-z_][A-Za-z0-9_]*%""")
    private val blobHexRegex = Regex("""^[A-Za-z0-9_]+:0x[0-9a-fA-F]{2,512}$""")
    private val templateNameRegex = Regex("""^[A-Za-z0-9_-]{1,32}$""")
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
    private val ownedVkTurnPids = CopyOnWriteArraySet<Long>()
    @Volatile private var cachedUserSid: String? = null
    @Volatile private var cachedIsElevated: Boolean? = null
    @Volatile internal var lastClipboardSecretHash: String? = null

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

    private fun zapretPidFile(): Path = runtimeDir().resolve("winws.pid")

    private fun vkTurnPidFile(): Path = runtimeDir().resolve("vkturn.pid")

    fun ownTrackedZapretPids(): Set<Long> = ownedZapretPids.toSet()

    fun ownTrackedVkTurnPids(): Set<Long> = ownedVkTurnPids.toSet()

    fun appDataDir(): Path {
        val base = System.getenv("APPDATA")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")
        return Paths.get(base, "ASTAT")
    }

    fun legacyAppDataDir(): Path {
        val base = System.getenv("APPDATA")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")
        return Paths.get(base, "ASTAT-Liquid")
    }

    fun localAppDataDir(): Path {
        val base = System.getenv("LOCALAPPDATA")?.takeIf { it.isNotBlank() }
            ?: return appDataDir()
        return Paths.get(base, "ASTAT")
    }

    fun migratedV7MarkerFile(): Path = appDataDir().resolve(MIGRATED_V7_MARKER)

    fun remontyashImportMarkerFile(): Path = appDataDir().resolve(REMONTYASH_IMPORTED_MARKER)

    /**
     * When elevated, isolate privileged runtime state (`citrus.json`, `proxy.marker`,
     * `winws.pid`, `vkturn.pid`, `instance.lock`) under `%ProgramData%\ASTAT\runtime` protected
     * by a SYSTEM+Admins-only DACL so medium-integrity processes of the same user cannot tamper
     * with or lock out the elevated instance (WIN-L3).
     * For non-admin UI, store ephemeral runtime state under `%LOCALAPPDATA%\ASTAT\runtime`.
     */
    fun runtimeDir(): Path {
        if (isElevated()) {
            val programData = System.getenv("ProgramData")?.takeIf { it.isNotBlank() } ?: "C:\\ProgramData"
            return Paths.get(programData, "ASTAT", "runtime")
        }
        return localAppDataDir().resolve("runtime")
    }

    fun prepareRuntimeDir(): Path {
        val dir = runtimeDir()
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectories(dir)
        }
        rejectReparsePoint(dir)
        if (isElevated()) {
            applySidAclOrThrow(dir, isDirectory = true, adminOnlyWhenElevated = true)
        } else {
            runQuietly { applySidAclOrThrow(dir, isDirectory = true, adminOnlyWhenElevated = false) }
        }
        return dir
    }

    fun stateFile(): Path = appDataDir().resolve("state.json")

    fun instanceLockFile(): Path = runtimeDir().resolve("instance.lock")

    fun runtimeConfigFile(): Path = runtimeDir().resolve("citrus.json")

    fun legacyRemontyashConfigFile(): Path {
        val base = System.getenv("APPDATA")?.takeIf { it.isNotBlank() }
            ?: System.getProperty("user.home")
        return Paths.get(base, "RemontyashConnect", "config.json")
    }

    /**
     * Performs a safe, idempotent, one-time atomic migration from `%APPDATA%\ASTAT-Liquid`
     * to `%APPDATA%\ASTAT`, preserving DPAPI encryption bytes verbatim and never deleting
     * the legacy `state.json` backup. Cleans up stale legacy runtime files (proxy.marker,
     * citrus.json, probe.json, pid files) once.
     */
    fun migrateLegacyStateIfNeeded(
        targetDir: Path = appDataDir(),
        legacyDir: Path = legacyAppDataDir(),
        onVerifyReadable: (Path) -> Boolean = ::isMigratedStateReadable,
    ): LegacyMigrationResult {
        val marker = targetDir.resolve(MIGRATED_V7_MARKER)
        if (Files.exists(marker, LinkOption.NOFOLLOW_LINKS)) {
            return LegacyMigrationResult(migratedState = false, markerCreated = false)
        }
        return try {
            if (!Files.exists(targetDir, LinkOption.NOFOLLOW_LINKS)) {
                Files.createDirectories(targetDir)
            }
            rejectReparsePoint(targetDir)

            val targetState = targetDir.resolve("state.json")
            val legacyState = legacyDir.resolve("state.json")
            var migrated = false

            if (!Files.exists(targetState, LinkOption.NOFOLLOW_LINKS) &&
                AssetIntegrity.isRegularNonReparseFile(legacyState)
            ) {
                val srcSize = Files.size(legacyState)
                if (srcSize <= 0L) {
                    return LegacyMigrationResult(error = "Исходный state.json пуст")
                }
                val tmp = Files.createTempFile(targetDir, "astat-mig-", ".tmp")
                try {
                    rejectReparsePoint(tmp)
                    Files.copy(legacyState, tmp, StandardCopyOption.REPLACE_EXISTING)
                    if (Files.size(tmp) != srcSize) {
                        throw IllegalStateException("Размер скопированного state.json не совпадает")
                    }
                    if (!onVerifyReadable(tmp)) {
                        throw IllegalStateException("Скопированный state.json не прошёл проверку чтения")
                    }
                    if (System.getProperty("os.name").orEmpty().contains("win", ignoreCase = true)) {
                        runQuietly { applySidAclOrThrow(tmp, isDirectory = false, adminOnlyWhenElevated = false) }
                    }
                    rejectReparsePoint(targetState)
                    runCatching {
                        Files.move(tmp, targetState, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
                    }.onFailure {
                        Files.move(tmp, targetState, StandardCopyOption.REPLACE_EXISTING)
                    }
                    if (!onVerifyReadable(targetState)) {
                        throw IllegalStateException("Мигрированный state.json не читается после перемещения")
                    }
                    migrated = true
                } catch (t: Throwable) {
                    runQuietly { Files.deleteIfExists(tmp) }
                    return LegacyMigrationResult(error = t.message ?: "Ошибка миграции state.json")
                }
            }

            // One-time cleanup of stale legacy runtime files (never touches legacy state.json backup!)
            var staleProxyServer: String? = null
            var cleaned = 0
            val legacyRuntime = legacyDir.resolve("runtime")
            if (Files.exists(legacyRuntime, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(legacyRuntime)) {
                val oldMarker = legacyRuntime.resolve("proxy.marker")
                if (AssetIntegrity.isRegularNonReparseFile(oldMarker)) {
                    staleProxyServer = readMarkerServer(oldMarker)
                }
                for (name in listOf("proxy.marker", "citrus.json", "citrus.json.tmp", "probe.json", "winws.pid", "vkturn.pid")) {
                    val f = legacyRuntime.resolve(name)
                    if (AssetIntegrity.isRegularNonReparseFile(f)) {
                        runQuietly {
                            if (Files.deleteIfExists(f)) cleaned++
                        }
                    }
                }
            }
            // Also clean stale v6 runtime files placed under %APPDATA%\ASTAT\runtime when non-elevated moved to %LOCALAPPDATA%
            val appRuntime = targetDir.resolve("runtime")
            if (appRuntime != runtimeDir() && Files.exists(appRuntime, LinkOption.NOFOLLOW_LINKS) && !Files.isSymbolicLink(appRuntime)) {
                val oldMarker = appRuntime.resolve("proxy.marker")
                if (staleProxyServer == null && AssetIntegrity.isRegularNonReparseFile(oldMarker)) {
                    staleProxyServer = readMarkerServer(oldMarker)
                }
                for (name in listOf("proxy.marker", "citrus.json", "citrus.json.tmp", "probe.json")) {
                    val f = appRuntime.resolve(name)
                    if (AssetIntegrity.isRegularNonReparseFile(f)) {
                        runQuietly {
                            if (Files.deleteIfExists(f)) cleaned++
                        }
                    }
                }
            }

            // Mark migration complete atomically ONLY after state.json copy+verify succeeded
            writeFileAtomicSimple(marker, "v7\n".toByteArray(StandardCharsets.UTF_8))
            LegacyMigrationResult(
                migratedState = migrated,
                markerCreated = true,
                cleanedLegacyRuntime = cleaned,
                staleLegacyProxyServer = staleProxyServer,
            )
        } catch (t: Throwable) {
            LegacyMigrationResult(error = t.message ?: "Ошибка миграции данных")
        }
    }

    private fun isMigratedStateReadable(path: Path): Boolean = runCatching {
        if (!AssetIntegrity.isRegularNonReparseFile(path)) return@runCatching false
        val size = Files.size(path)
        if (size <= 0L) return@runCatching false
        val raw = Files.readString(path, StandardCharsets.UTF_8)
        if (raw.isBlank()) return@runCatching false
        if (WindowsDpapiStorage.isEncrypted(raw)) {
            WindowsDpapiStorage.unprotectUtf8(raw) != null
        } else {
            SubscriptionParser.json.decodeFromString<PersistedAppData>(raw)
            true
        }
    }.getOrDefault(false)

    private fun writeFileAtomicSimple(path: Path, bytes: ByteArray) {
        val parent = path.toAbsolutePath().parent ?: return
        if (!Files.exists(parent, LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectories(parent)
        }
        rejectReparsePoint(parent)
        rejectReparsePoint(path)
        val tmp = Files.createTempFile(parent, "astat-", ".tmp")
        try {
            rejectReparsePoint(tmp)
            Files.write(tmp, bytes, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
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

    fun shouldImportRemontyashOnce(
        existingSubscriptionCount: Int,
        markerFile: Path = remontyashImportMarkerFile(),
        legacyConfigFile: Path = legacyRemontyashConfigFile(),
        persistedFlag: Boolean = false,
    ): Boolean {
        if (persistedFlag) return false
        if (existingSubscriptionCount > 0) return false
        if (Files.exists(markerFile, LinkOption.NOFOLLOW_LINKS)) return false
        return AssetIntegrity.isRegularNonReparseFile(legacyConfigFile)
    }

    fun markRemontyashImportCompleted(markerFile: Path = remontyashImportMarkerFile()) {
        runQuietly {
            writeFileAtomicSimple(markerFile, "imported\n".toByteArray(StandardCharsets.UTF_8))
        }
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

    fun ownInstallRootDirs(): Set<Path> = buildSet {
        findCoreDir()?.parent?.let(this::add)
        findZapretDir()?.parent?.let(this::add)
        ProcessHandle.current().info().command().orElse(null)?.let { cmd ->
            runCatching {
                val exe = Paths.get(cmd).toAbsolutePath()
                if (exe.fileName?.toString()?.equals("ASTAT.exe", ignoreCase = true) == true) {
                    exe.parent?.let(this::add)
                }
            }
        }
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
            val (_, out) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 2000L, maxChars = 2 * 1024 * 1024)
                ?: return@runCatching false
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
        val (_, out) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 2000L, maxChars = 1024 * 1024)
            ?: return@runCatching false
        out.contains(imageName, ignoreCase = true)
    }.getOrDefault(false)

    private fun runSystemExeQuiet(exeName: String, vararg args: String, timeoutSec: Long = 3L) {
        runQuietly {
            val p = ProcessBuilder(listOf(system32Exe(exeName)) + args)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
            if (!p.waitFor(timeoutSec, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                p.waitFor(500, TimeUnit.MILLISECONDS)
            }
        }
    }

    private fun isServiceStoppedOrMissing(serviceName: String): Boolean = runCatching {
        val p = ProcessBuilder(system32Exe("sc.exe"), "query", serviceName)
            .redirectErrorStream(true)
            .start()
        val (exit, out) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 2000L, maxChars = 64 * 1024)
            ?: return@runCatching false
        if (exit == 1060 || out.contains("1060")) return@runCatching true
        val parsed = ExternalConflictGuard.parseScQueryOutput(out)
        val match = parsed.firstOrNull { it.name.equals(serviceName, ignoreCase = true) }
        match == null || !ExternalConflictGuard.isActiveServiceState(match.state)
    }.getOrDefault(false)

    private fun stopAndPollDriverService(serviceName: String, maxWaitMs: Long = 2000L) {
        if (isServiceStoppedOrMissing(serviceName)) {
            runSystemExeQuiet("sc.exe", "delete", serviceName, timeoutSec = 3L)
            return
        }
        runSystemExeQuiet("sc.exe", "stop", serviceName, timeoutSec = 3L)
        runSystemExeQuiet("sc.exe", "delete", serviceName, timeoutSec = 3L)
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(maxWaitMs)
        while (System.nanoTime() < deadline) {
            if (isServiceStoppedOrMissing(serviceName)) return
            runQuietly { Thread.sleep(150L) }
        }
    }

    /**
     * Stops and removes stale WinDivert kernel driver services (`WinDivert` / `WinDivert14`)
     * that can remain in RUNNING / STOP_PENDING state after an abrupt `winws2.exe` exit.
     * Polls `sc query` up to 2s to wait for driver teardown (WIN-L2).
     */
    fun cleanupStaleWinDivertIfNoWinws() {
        if (!isElevated()) return
        if (isProcessRunning("winws2.exe") || isProcessRunning("winws.exe")) return
        stopAndPollDriverService("WinDivert", maxWaitMs = 2000L)
        stopAndPollDriverService("WinDivert14", maxWaitMs = 2000L)
    }

    private fun persistPidSet(file: Path, pids: Set<Long>) {
        runQuietly {
            if (pids.isEmpty()) {
                Files.deleteIfExists(file)
            } else {
                writeProtectedFile(
                    file,
                    pids.joinToString("\n").toByteArray(StandardCharsets.UTF_8),
                    adminOnlyWhenElevated = true,
                )
            }
        }
    }

    private fun readPersistedPids(file: Path): Set<Long> {
        if (!AssetIntegrity.isRegularNonReparseFile(file)) return emptySet()
        return runCatching {
            Files.readString(file, StandardCharsets.UTF_8)
                .lineSequence()
                .mapNotNull { it.trim().toLongOrNull() }
                .filter { it > 0L }
                .toSet()
        }.getOrDefault(emptySet())
    }

    fun trackZapretPid(pid: Long) {
        if (pid <= 0L) return
        ownedZapretPids.add(pid)
        persistPidSet(zapretPidFile(), ownedZapretPids)
    }

    fun untrackZapretPid(pid: Long) {
        ownedZapretPids.remove(pid)
        persistPidSet(zapretPidFile(), ownedZapretPids)
    }

    fun trackVkTurnPid(pid: Long) {
        if (pid <= 0L) return
        ownedVkTurnPids.add(pid)
        persistPidSet(vkTurnPidFile(), ownedVkTurnPids)
    }

    fun untrackVkTurnPid(pid: Long) {
        ownedVkTurnPids.remove(pid)
        persistPidSet(vkTurnPidFile(), ownedVkTurnPids)
    }

    private fun canonicalPathString(path: Path): String =
        runCatching { path.toRealPath(LinkOption.NOFOLLOW_LINKS).toString() }
            .getOrElse { path.toAbsolutePath().normalize().toString() }

    private fun matchesExactExecutable(ph: ProcessHandle, allowedRealPaths: Set<String>): Boolean {
        val cmd = ph.info().command().orElse(null) ?: return false
        val actual = runCatching { canonicalPathString(Paths.get(cmd)) }.getOrNull() ?: return false
        return allowedRealPaths.any { actual.equals(it, ignoreCase = true) }
    }

    private fun killAndWaitProcessHandle(ph: ProcessHandle, waitMs: Long = 800L): Boolean {
        if (!ph.isAlive) return true
        runQuietly { ph.destroy() }
        val graceful = runCatching {
            ph.onExit().get(minOf(400L, waitMs), TimeUnit.MILLISECONDS)
            true
        }.getOrDefault(!ph.isAlive)
        if (graceful && !ph.isAlive) return true
        runQuietly { ph.destroyForcibly() }
        return runCatching {
            ph.onExit().get(waitMs, TimeUnit.MILLISECONDS)
            true
        }.getOrDefault(!ph.isAlive)
    }

    /**
     * Cleans up tracked orphan `winws2.exe`/`winws.exe` processes matching our exact bundled
     * `zapret\bin\` executable real path (WIN-H5). Removes PID from `winws.pid` only after exit.
     */
    fun cleanupZapretAndWinDivert(killAllWinws: Boolean = false) {
        if (!isElevated()) return
        val zapretDir = findZapretDir()
        val allowedPaths = if (zapretDir != null) {
            setOf(
                canonicalPathString(zapretDir.resolve("bin").resolve("winws2.exe")),
                canonicalPathString(zapretDir.resolve("bin").resolve("winws.exe")),
            )
        } else {
            emptySet()
        }
        val pidsToCheck = (ownedZapretPids + readPersistedPids(zapretPidFile())).toSet()
        var anyKilled = false
        for (pid in pidsToCheck) {
            val ph = ProcessHandle.of(pid).orElse(null)
            if (ph == null || !ph.isAlive) {
                ownedZapretPids.remove(pid)
                continue
            }
            val matchesOurs = allowedPaths.isNotEmpty() && matchesExactExecutable(ph, allowedPaths)
            if (matchesOurs) {
                anyKilled = true
                if (killAndWaitProcessHandle(ph, 800L)) {
                    ownedZapretPids.remove(pid)
                }
            } else {
                // PID was reused by a foreign process or does not belong to our zapret binary; untrack safely.
                ownedZapretPids.remove(pid)
            }
        }
        persistPidSet(zapretPidFile(), ownedZapretPids)

        if (killAllWinws && pidsToCheck.isEmpty() && allowedPaths.isNotEmpty()) {
            ProcessHandle.allProcesses().forEach { ph ->
                if (matchesExactExecutable(ph, allowedPaths)) {
                    anyKilled = true
                    killAndWaitProcessHandle(ph, 800L)
                }
            }
        }
        if (anyKilled) {
            runQuietly { Thread.sleep(150L) }
        }
        cleanupStaleWinDivertIfNoWinws()
    }

    /**
     * Cleans up tracked orphan `vkturn-client.exe` processes by PID file + exact `toRealPath()` (WIN-H3/H5).
     */
    fun cleanupOrphanVkTurnProcesses(coreDir: Path, excludePid: Long = -1L): Int {
        val targetReal = canonicalPathString(coreDir.resolve("vkturn-client.exe"))
        val allowed = setOf(targetReal)
        val tracked = (ownedVkTurnPids + readPersistedPids(vkTurnPidFile())).toSet()
        var killed = 0
        for (pid in tracked) {
            if (pid == excludePid) continue
            val ph = ProcessHandle.of(pid).orElse(null)
            if (ph == null || !ph.isAlive) {
                ownedVkTurnPids.remove(pid)
                continue
            }
            if (matchesExactExecutable(ph, allowed)) {
                if (killAndWaitProcessHandle(ph, 800L)) {
                    ownedVkTurnPids.remove(pid)
                    killed++
                }
            } else {
                ownedVkTurnPids.remove(pid)
            }
        }
        // Also scan for any untracked vkturn-client.exe running from our exact coreDir
        runQuietly {
            ProcessHandle.allProcesses().forEach { ph ->
                val pid = ph.pid()
                if (pid == excludePid) return@forEach
                if (matchesExactExecutable(ph, allowed)) {
                    if (killAndWaitProcessHandle(ph, 800L)) {
                        ownedVkTurnPids.remove(pid)
                        killed++
                    }
                }
            }
        }
        persistPidSet(vkTurnPidFile(), ownedVkTurnPids)
        return killed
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
            val (exit, out) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 3000L, maxChars = 256 * 1024)
                ?: return@runCatching false
            exit == 0 && (out.contains("S-1-16-12288") || out.contains("S-1-16-16384"))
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
            val (exit, rawOut) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 3000L, maxChars = 16 * 1024)
                ?: return@runCatching null
            val out = rawOut.trim()
            if (exit != 0 || out.isEmpty()) return@runCatching null
            val sid = out.substringAfterLast(',').trim().trim('"')
            sid.takeIf { sidRegex.matches(it) }
        }.getOrNull()
        if (resolved != null) cachedUserSid = resolved
        return resolved
    }

    internal fun sha256HexString(text: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(text.toByteArray(StandardCharsets.UTF_8)).joinToString("") { "%02x".format(it) }
    }

    internal fun shouldClearClipboardByHash(expectedHash: String?, currentClipboardText: String?): Boolean {
        if (expectedHash.isNullOrEmpty() || currentClipboardText == null) return false
        val actual = sha256HexString(currentClipboardText)
        return MessageDigest.isEqual(
            expectedHash.toByteArray(StandardCharsets.US_ASCII),
            actual.toByteArray(StandardCharsets.US_ASCII),
        )
    }

    /**
     * Copies text to the Windows clipboard. When [sensitive] is true, stores ONLY the SHA-256
     * digest (WIN-L2) and schedules a daemon auto-clear after 45s if the clipboard contents
     * still hash-match the copied secret.
     */
    private val processNoiseNames = setOf(
        "idle", "system", "registry", "memory compression",
        "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
        "lsass.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe", "conhost.exe",
        "sihost.exe", "taskhostw.exe", "ctfmon.exe", "dllhost.exe", "audiodg.exe",
        "spoolsv.exe", "wlanext.exe", "searchindexer.exe", "securityhealthservice.exe",
        "msmpeng.exe", "werfault.exe", "unsecapp.exe", "wmiprvse.exe", "tiworker.exe",
        "trustedinstaller.exe", "runtimebroker.exe", "applicationframehost.exe",
        "shellexperiencehost.exe", "startmenuexperiencehost.exe", "searchhost.exe",
        "textinputhost.exe", "lockapp.exe",
    )

    private val protectedCoreExeNames = setOf(
        "astat.exe", "citrus.exe", "vkturn-client.exe", "winws2.exe", "winws.exe", "wininet-refresh.exe",
    )

    private val safeExeBasenameRegex = Regex("""^[A-Za-z0-9._()\-]{1,128}$""")

    /**
     * Pure testable sanitizer/deduplicator for visual per-app Split-Tunneling (`PROCESS-NAME`) picker.
     * Extracts `.exe` basenames, drops system noise & malformed names, deduplicates case-insensitively,
     * and flags ASTAT/Citrus/Zapret binaries as protected so users cannot accidentally break the tunnel.
     */
    fun sanitizeRunningProcessEntries(rawExecutables: Sequence<String>): List<RunningAppEntry> {
        val dedup = linkedMapOf<String, RunningAppEntry>()
        for (raw in rawExecutables) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.contains("..")) continue
            val base = trimmed.substringAfterLast('\\').substringAfterLast('/').trim()
            if (base.isEmpty() || !base.endsWith(".exe", ignoreCase = true)) continue
            if (!safeExeBasenameRegex.matches(base)) continue
            val lower = base.lowercase(Locale.ROOT)
            if (lower in processNoiseNames) continue
            dedup.putIfAbsent(
                lower,
                RunningAppEntry(
                    exeName = base,
                    isProtectedCore = lower in protectedCoreExeNames,
                ),
            )
        }
        return dedup.values.sortedWith(
            compareBy<RunningAppEntry> { it.isProtectedCore }
                .thenBy { it.exeName.lowercase(Locale.ROOT) },
        )
    }

    fun enumerateRunningDesktopApps(): List<RunningAppEntry> = runCatching {
        ProcessHandle.allProcesses().use { stream ->
            val rawNames = stream
                .map { ph -> ph.info().command().orElse("") }
                .filter { it.isNotBlank() }
                .toList()
            sanitizeRunningProcessEntries(rawNames.asSequence())
        }
    }.getOrDefault(emptyList())

    fun readFromClipboard(): String? = runCatching {
        val cb = Toolkit.getDefaultToolkit().systemClipboard
        if (!cb.isDataFlavorAvailable(DataFlavor.stringFlavor)) return@runCatching null
        (cb.getData(DataFlavor.stringFlavor) as? String)?.take(1024 * 1024)
    }.getOrNull()

    fun copyToClipboard(text: String, sensitive: Boolean = false): Boolean = runCatching {
        val sel = StringSelection(text)
        Toolkit.getDefaultToolkit().systemClipboard.setContents(sel, sel)
        if (sensitive) {
            val expectedHash = sha256HexString(text)
            lastClipboardSecretHash = expectedHash
            clipboardTimer.schedule(object : TimerTask() {
                override fun run() {
                    runQuietly {
                        if (lastClipboardSecretHash != expectedHash) return@runQuietly
                        val cb = Toolkit.getDefaultToolkit().systemClipboard
                        val cur = runCatching { cb.getData(DataFlavor.stringFlavor) as? String }.getOrNull()
                        if (shouldClearClipboardByHash(expectedHash, cur)) {
                            val empty = StringSelection("")
                            cb.setContents(empty, empty)
                        }
                        if (lastClipboardSecretHash == expectedHash) lastClipboardSecretHash = null
                    }
                }
            }, CLIPBOARD_CLEAR_DELAY_MS)
        }
        true
    }.getOrDefault(false)

    // -------------------------------------------------------------------------
    // Standard HKCU Run autostart management (works without Admin rights)
    // -------------------------------------------------------------------------

    internal fun buildAutostartRunValue(exePath: String): String {
        require(exePath.isNotBlank() && !exePath.contains("..") && exePath.none { it.code < 0x20 || it.code == 0x7F || it == '"' }) {
            "Недопустимый путь исполняемого файла для автозапуска"
        }
        return "\"$exePath\" --minimized"
    }

    fun isAutostartEnabled(): Boolean = runCatching {
        val p = ProcessBuilder(system32Exe("reg.exe"), "query", REG_RUN_KEY, "/v", AUTOSTART_REG_NAME)
            .redirectErrorStream(true)
            .start()
        val (exit, out) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 3000L, maxChars = 16 * 1024)
            ?: return@runCatching false
        exit == 0 && out.contains(AUTOSTART_REG_NAME, ignoreCase = true) && out.contains("ASTAT.exe", ignoreCase = true)
    }.getOrDefault(false)

    fun setAutostartEnabled(enabled: Boolean): Result<Unit> = runCatching {
        if (!enabled) {
            val p = ProcessBuilder(system32Exe("reg.exe"), "delete", REG_RUN_KEY, "/v", AUTOSTART_REG_NAME, "/f")
                .redirectErrorStream(true)
                .start()
            val (exit, out) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 3000L, maxChars = 16 * 1024)
                ?: error("Таймаут удаления записи автозапуска")
            if (exit != 0 && !out.contains("unable to find", true) && !out.contains("не удается найти", true) && isAutostartEnabled()) {
                error("Не удалось удалить запись автозапуска (код $exit)")
            }
            return@runCatching
        }

        val currentCmd = ProcessHandle.current().info().command().orElse(null)
            ?: error("Не удалось определить путь ASTAT.exe")
        val exePath = Paths.get(currentCmd).toAbsolutePath()
        if (!exePath.fileName?.toString().equals("ASTAT.exe", ignoreCase = true)) {
            error("Автозапуск доступен только в установленной версии ASTAT.exe")
        }
        rejectReparsePoint(exePath)
        val realExe = exePath.toRealPath(LinkOption.NOFOLLOW_LINKS)
        val runValue = buildAutostartRunValue(realExe.toString())
        val p = ProcessBuilder(
            system32Exe("reg.exe"),
            "add", REG_RUN_KEY,
            "/v", AUTOSTART_REG_NAME,
            "/t", "REG_SZ",
            "/d", runValue,
            "/f",
        )
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
        if (!p.waitFor(4, TimeUnit.SECONDS)) {
            p.destroyForcibly()
            error("Таймаут записи автозапуска в реестр")
        }
        if (p.exitValue() != 0) {
            error("reg.exe вернул код ${p.exitValue()}")
        }
    }

    fun readPacAutoConfigUrl(): String? = runCatching {
        val p = ProcessBuilder(system32Exe("reg.exe"), "query", REG_INET_KEY, "/v", "AutoConfigURL")
            .redirectErrorStream(true)
            .start()
        val (exit, out) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 2000L, maxChars = 64 * 1024)
            ?: return@runCatching null
        if (exit != 0) return@runCatching null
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

    private fun collectKnownProxyMarkers(extraMarker: String? = null): Set<String> = buildSet {
        appliedProxyServer?.takeIf { it.isNotBlank() }?.let(this::add)
        readMarkerServer(proxyMarkerFile())?.let(this::add)
        extraMarker?.takeIf { it.isNotBlank() }?.let(this::add)
    }

    internal fun isStaleAstatProxy(
        enabled: Int,
        server: String?,
        knownMarkers: Set<String>,
    ): Boolean {
        if (enabled != 1) return false
        val srv = server?.trim().orEmpty()
        if (srv.isEmpty()) return false
        return srv in knownMarkers
    }

    /**
     * Terminates orphan `citrus.exe` processes from [coreDir] and waits up to 800ms for exit
     * after `destroyForcibly()` so Wintun and `cache.db` handles are released (WIN-M7).
     */
    fun cleanupOrphanCitrusProcesses(coreDir: Path, excludePid: Long = -1L): Int {
        val targetExe = canonicalPathString(coreDir.resolve("citrus.exe"))
        val allowed = setOf(targetExe)
        var killed = 0
        runQuietly {
            ProcessHandle.allProcesses().forEach { ph ->
                val pid = ph.pid()
                if (pid == excludePid) return@forEach
                if (matchesExactExecutable(ph, allowed)) {
                    if (killAndWaitProcessHandle(ph, 800L)) {
                        killed++
                    }
                }
            }
        }
        return killed
    }

    fun cleanupStaleProxyIfOurs(extraLegacyMarkerServer: String? = null) {
        val marker = proxyMarkerFile()
        val markers = collectKnownProxyMarkers(extraLegacyMarkerServer)
        val cur = readCurrentProxy()
        if (cur != null && isStaleAstatProxy(cur.enabled, cur.server, markers)) {
            regAddDword("ProxyEnable", 0)
            regDelete("ProxyServer")
            refreshWinInet()
        }
        runQuietly { Files.deleteIfExists(marker) }
    }

    fun enableSystemProxy(port: Int) {
        if (port !in 1..65535) return
        val target = "127.0.0.1:$port"
        if (!proxyAppliedByUs) {
            val cur = readCurrentProxy()
            val markers = collectKnownProxyMarkers()
            savedProxy = if (cur != null && isStaleAstatProxy(cur.enabled, cur.server, markers)) {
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
        if (cur == null || applied == null || cur.server.orEmpty() == applied) {
            val prevIsStale = prev != null && isStaleAstatProxy(prev.enabled, prev.server, markers)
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
    }

    private fun readCurrentProxy(): SavedProxy? = runCatching {
        val p = ProcessBuilder(system32Exe("reg.exe"), "query", REG_INET_KEY)
            .redirectErrorStream(true)
            .start()
        val (_, out) = ExternalConflictGuard.readProcessOutputBounded(p, timeoutMs = 3000L, maxChars = 64 * 1024)
            ?: return@runCatching null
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

    /**
     * Broadcasts `INTERNET_OPTION_SETTINGS_CHANGED` (39) and `INTERNET_OPTION_REFRESH` (37)
     * in-process via verified `core/astat_win.dll`, falling back to `core/wininet-refresh.exe`
     * if the DLL is unavailable. Zero PowerShell / zero temp files (WIN-H7).
     */
    private fun refreshWinInet() {
        if (NativeWinBridge.tryRefreshWinInet()) return
        runQuietly {
            val coreDir = findCoreDir() ?: return@runQuietly
            val helper = coreDir.resolve("wininet-refresh.exe")
            if (!AssetIntegrity.isRegularNonReparseFile(helper)) return@runQuietly
            AssetIntegrity.verifyFile("core/wininet-refresh.exe", helper)
            val realHelper = helper.toRealPath(LinkOption.NOFOLLOW_LINKS)
            val p = ProcessBuilder(realHelper.toString())
                .directory(coreDir.toFile())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
            if (!p.waitFor(2, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                p.waitFor(500, TimeUnit.MILLISECONDS)
            }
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
        val realDir = runCatching { dir.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrNull() ?: run {
            onLog("Каталог zapret недоступен или является ссылкой")
            return null
        }
        val batPath = realDir.resolve("$presetId.bat").normalize()
        if (!batPath.startsWith(realDir) || !AssetIntegrity.isRegularNonReparseFile(batPath)) {
            onLog("Профиль не найден: $presetId.bat")
            return null
        }
        val realBat = runCatching { batPath.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrNull() ?: return null
        if (!realBat.startsWith(realDir) || !realBat.name.endsWith(".bat", true) || realBat.name.equals("service.bat", true)) {
            onLog("Профиль выходит за пределы каталога zapret")
            return null
        }
        val binDir = realDir.resolve("bin")
        val luaDir = realDir.resolve("lua")
        val listsDir = realDir.resolve("lists")
        val winwsExe = runCatching { binDir.resolve("winws2.exe").toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrNull()
        if (winwsExe == null || !winwsExe.startsWith(binDir)) {
            onLog("zapret/bin/winws2.exe не найден или недоступен")
            return null
        }
        // Fail-closed SHA-256 verification of Zapret binaries, fake payloads (.bin), lists, preset, and Lua scripts (WIN-L1)
        runCatching {
            AssetIntegrity.verifyFile("zapret/bin/winws2.exe", winwsExe)
            AssetIntegrity.verifyFile("zapret/bin/WinDivert.dll", binDir.resolve("WinDivert.dll"))
            AssetIntegrity.verifyFile("zapret/bin/WinDivert64.sys", binDir.resolve("WinDivert64.sys"))
            AssetIntegrity.verifyFile("zapret/bin/cygwin1.dll", binDir.resolve("cygwin1.dll"))
            AssetIntegrity.verifyFile("zapret/${realBat.name}", realBat)
            AssetIntegrity.verifyDirectoryFiles(binDir, "zapret/bin", ".bin")
            AssetIntegrity.verifyDirectoryFiles(luaDir, "zapret/lua", ".lua")
            if (Files.exists(listsDir, LinkOption.NOFOLLOW_LINKS)) {
                AssetIntegrity.verifyDirectoryFiles(listsDir, "zapret/lists", "")
            }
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

    /**
     * Resolves [rawPath] strictly via `toRealPath(LinkOption.NOFOLLOW_LINKS)` and verifies
     * that neither the target nor any path segment is a symlink/reparse point and that the
     * resolved file stays inside [allowedBaseRealDir] (WIN-L1).
     */
    private fun resolveSafeRealFile(rawPath: String, allowedBaseRealDir: Path, requiredExt: String? = null): Path? {
        val candidate = runCatching { Paths.get(rawPath) }.getOrNull() ?: return null
        if (!AssetIntegrity.isRegularNonReparseFile(candidate)) return null
        val realFile = runCatching { candidate.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrNull() ?: return null
        if (!realFile.startsWith(allowedBaseRealDir)) return null
        if (requiredExt != null && !realFile.name.endsWith(requiredExt, ignoreCase = true)) return null
        return realFile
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
        val realZapret = runCatching { zapretDir.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrNull() ?: return emptyList()
        val binDir = realZapret.resolve("bin")
        val listsDir = realZapret.resolve("lists")
        val luaDir = realZapret.resolve("lua")
        val realBinDir = runCatching { binDir.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrNull()
        val realListsDir = runCatching { listsDir.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrNull()
        val realLuaDir = runCatching { luaDir.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrNull()

        val expanded = afterExe
            .replace("%BIN%", binDir.toString() + "\\", true)
            .replace("%LISTS%", listsDir.toString() + "\\", true)
            .replace("%LUA%", luaDir.toString() + "\\", true)
            .replace("%~dp0", realZapret.toString() + "\\", true)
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
        val declaredTemplates = mutableSetOf<String>()
        for (tok in tokens) {
            if (unexpandedVarRegex.matches(tok)) continue
            if (tok.startsWith(">") || tok.startsWith("<") || tok == "|" || tok == "&" || tok == "&&") continue
            if (unexpandedVarRegex.containsMatchIn(tok)) return emptyList()
            val flagName = tok.substringBefore('=').lowercase(Locale.ROOT)
            if (flagName !in allowedWinwsFlags) return emptyList()
            val hasValue = tok.contains('=')
            val value = if (hasValue) tok.substringAfter('=') else ""
            when (flagName) {
                "--template" -> {
                    if (!hasValue || !templateNameRegex.matches(value)) return emptyList()
                    declaredTemplates.add(value)
                }
                "--import" -> {
                    // In winws2 (zapret2), --import=<name> references an earlier inline --template=<name>
                    // (NOT a file path). Reject any path-like value or undeclared template name!
                    if (!hasValue || !templateNameRegex.matches(value) || value !in declaredTemplates) return emptyList()
                }
                "--lua-init" -> {
                    if (!hasValue) return emptyList()
                    if (value == ALLOWED_ZERO256_LUA_INIT) {
                        // Benign static buffer initializer used in bundled presets
                    } else if (value.startsWith("@")) {
                        val base = realLuaDir ?: return emptyList()
                        resolveSafeRealFile(value.substring(1), base, requiredExt = ".lua") ?: return emptyList()
                    } else {
                        return emptyList()
                    }
                }
                "--lua-desync" -> {
                    val lowerVal = value.lowercase(Locale.ROOT)
                    if (forbiddenLuaDesyncPatterns.any { lowerVal.contains(it) }) return emptyList()
                }
                "--hostlist", "--hostlist-exclude", "--ipset", "--ipset-exclude" -> {
                    if (!hasValue) return emptyList()
                    val base = realListsDir ?: return emptyList()
                    resolveSafeRealFile(value, base) ?: return emptyList()
                }
                "--blob" -> {
                    if (!hasValue) return emptyList()
                    if (!blobHexRegex.matches(value)) {
                        val rawRef = value.substringAfter(':', missingDelimiterValue = "")
                        if (!rawRef.startsWith("@")) return emptyList()
                        val base = realBinDir ?: return emptyList()
                        resolveSafeRealFile(rawRef.substring(1), base) ?: return emptyList()
                    }
                }
            }
            filtered += tok
        }
        return filtered
    }
}
