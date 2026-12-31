package app.astat.liquid.core

import java.io.InputStreamReader
import java.net.NetworkInterface
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.nio.file.Paths
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Lumen-style external VPN / Zapret / WinDivert conflict guard.
 * Blocks starting EITHER VPN (any mode: VpnTun, SystemProxy, Local) OR Zapret
 * whenever an external VPN client, tunnel service, TUN/TAP adapter, or standalone
 * Zapret/WinDivert instance is active — minimizing false positives by excluding
 * our own PIDs, install directory, and ASTAT adapter.
 */
object ExternalConflictGuard {
    enum class ConflictKind {
        Process,
        Service,
        Adapter,
    }

    data class ProcessInfo(
        val pid: Long,
        val imageName: String,
        val executablePath: String = "",
    )

    data class ServiceInfo(
        val name: String,
        val state: String,
    )

    data class AdapterInfo(
        val name: String,
        val displayName: String,
        val isUp: Boolean,
    )

    data class ConflictMatch(
        val kind: ConflictKind,
        val label: String,
        val detail: String,
    )

    data class ConflictReport(
        val conflicts: List<ConflictMatch>,
    ) {
        val hasConflict: Boolean get() = conflicts.isNotEmpty()

        fun toUserMessage(actionLabel: String): String {
            if (conflicts.isEmpty()) return ""
            val names = conflicts.map { it.label }.distinct().take(3).joinToString(", ")
            val extra = conflicts.map { it.label }.distinct().size - 3
            val suffix = if (extra > 0) " (+$extra)" else ""
            return "Не удалось запустить $actionLabel: обнаружен конфликт ($names$suffix). Закройте сторонний VPN/Zapret."
        }
    }

    private data class ProcessRule(
        val label: String,
        val matcher: (String) -> Boolean,
    )

    private val installerNoiseTokens = listOf(
        "setup", "installer", "uninstall", "updater", "update", "crashpad", "helper_update",
    )

    private fun isInstallerNoise(lowerName: String): Boolean =
        installerNoiseTokens.any { lowerName.contains(it) }

    private fun exact(vararg names: String): (String) -> Boolean {
        val set = names.map { it.lowercase(Locale.ROOT) }.toSet()
        return { it in set }
    }

    private fun prefix(vararg prefixes: String): (String) -> Boolean {
        val list = prefixes.map { it.lowercase(Locale.ROOT) }
        return { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && list.any { name.startsWith(it) }
        }
    }

    private val processRules = listOf(
        // Note: happd.exe (HappService), happ-diag.exe, and happ-tcping.exe run even when Happ VPN is
        // disconnected on Windows; detect active Happ client and its spawned tunnel engines instead.
        ProcessRule("Happ", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && (
                name == "happ.exe" ||
                    name == "happ-client.exe" ||
                    name == "tun2proxy-bin.exe" ||
                    name == "antifilter.exe"
                )
        }),
        ProcessRule("MethmineVPN", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && name.startsWith("methminevpn")
        }),
        ProcessRule("Lumen", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && (name == "lumen.exe" || name.startsWith("lumen-"))
        }),
        ProcessRule("v2rayN / Xray", exact("v2rayn.exe", "v2ray.exe", "wv2ray.exe", "xray.exe", "wxray.exe")),
        ProcessRule("NekoRay / NekoBox / Throne", exact("nekoray.exe", "nekobox.exe", "nekobox_core.exe", "throne.exe", "thronecore.exe")),
        ProcessRule("Clash / Mihomo", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && (
                name == "clash.exe" ||
                    name.startsWith("clash-verge") ||
                    name.startsWith("clash-meta") ||
                    name.startsWith("clash-party") ||
                    name.startsWith("clash-nyanpasu") ||
                    name.startsWith("verge-mihomo") ||
                    name.startsWith("mihomo") ||
                    name.startsWith("flclash")
                )
        }),
        ProcessRule("Hiddify", prefix("hiddify")),
        ProcessRule("sing-box / Karing", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && (
                name.startsWith("sing-box") ||
                    name == "karing.exe" ||
                    name == "karingservice.exe"
                )
        }),
        ProcessRule("сторонний Citrus", exact("citrus.exe")),
        ProcessRule("сторонний vkturn-client", exact("vkturn-client.exe")),
        // Match active VPN executables; avoid always-on idle daemons unless their adapter/tunnel service is up.
        ProcessRule("AmneziaVPN / AmneziaWG", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && (
                name == "amneziavpn.exe" ||
                    name == "amneziawg.exe" ||
                    name.startsWith("amneziavpn-") && !name.contains("service")
                )
        }),
        ProcessRule("OpenVPN", exact("openvpn.exe", "openvpn-gui.exe")),
        ProcessRule("Shadowsocks", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && (
                name == "ss-local.exe" || name.startsWith("shadowsocks")
                )
        }),
        ProcessRule("Outline", prefix("outline")),
        ProcessRule("ProtonVPN", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && (
                name == "protonvpn.exe" ||
                    name == "protonvpn.client.exe" ||
                    name == "protonvpn.wireguardservice.exe"
                )
        }),
        // Note: mullvad-daemon.exe and warp-svc.exe run even when disconnected, so Mullvad is checked via
        // mullvad-vpn.exe / adapter / WireGuardTunnel service and WARP via warp-cli status / adapter.
        ProcessRule("Mullvad VPN", exact("mullvad-vpn.exe", "mullvad.exe")),
        ProcessRule("Psiphon", prefix("psiphon")),
        ProcessRule("Proxifier", exact("proxifier.exe")),
        ProcessRule("GoodbyeDPI", exact("goodbyedpi.exe")),
        ProcessRule("ByeDPI", { name ->
            !isInstallerNoise(name) && name.endsWith(".exe") && (
                name == "ciadpi.exe" || name.startsWith("byedpi")
                )
        }),
        ProcessRule("сторонний Zapret", exact("winws.exe", "winws2.exe")),
    )

    private val activeServiceStates = setOf("RUNNING", "START_PENDING", "STOP_PENDING")

    private val adapterWordPatterns = listOf(
        "Wintun" to Regex("""\bwintun\b""", RegexOption.IGNORE_CASE),
        "sing-tun" to Regex("""\bsing[-_]?tun\b""", RegexOption.IGNORE_CASE),
        "Mihomo" to Regex("""\bmihomo\b""", RegexOption.IGNORE_CASE),
        "Clash" to Regex("""\bclash\b""", RegexOption.IGNORE_CASE),
        "Happ" to Regex("""\bhapp\b""", RegexOption.IGNORE_CASE),
        "NekoBox" to Regex("""\bnekobox\b""", RegexOption.IGNORE_CASE),
        "Hiddify" to Regex("""\bhiddify\b""", RegexOption.IGNORE_CASE),
        "Amnezia" to Regex("""\bamnezia""", RegexOption.IGNORE_CASE),
        "WireGuard" to Regex("""\bwireguard\b""", RegexOption.IGNORE_CASE),
        "Outline" to Regex("""\boutline\b""", RegexOption.IGNORE_CASE),
        "ProtonVPN" to Regex("""\bproton(?:vpn)?\b""", RegexOption.IGNORE_CASE),
        "Mullvad" to Regex("""\bmullvad\b""", RegexOption.IGNORE_CASE),
        "TAP-Windows" to Regex("""\btap-windows\b""", RegexOption.IGNORE_CASE),
        "Cloudflare WARP" to Regex("""\bwarp\b""", RegexOption.IGNORE_CASE),
    )

    internal fun normalizeDirPrefix(raw: String): String {
        val norm = raw.trim().replace('/', '\\').lowercase(Locale.ROOT).trimEnd('\\')
        return if (norm.isEmpty()) "" else "$norm\\"
    }

    internal fun isOwnPath(executablePath: String, normalizedOwnDirs: Set<String>): Boolean {
        if (executablePath.isBlank() || normalizedOwnDirs.isEmpty()) return false
        val norm = executablePath.trim().replace('/', '\\').lowercase(Locale.ROOT)
        return normalizedOwnDirs.any { prefix -> prefix.isNotEmpty() && norm.startsWith(prefix) }
    }

    internal fun isOwnAstatAdapter(name: String, displayName: String): Boolean {
        val n = name.trim().lowercase(Locale.ROOT)
        val d = displayName.trim().lowercase(Locale.ROOT)
        return n == "astat" || d == "astat" || d.startsWith("astat ") || d.startsWith("astat-")
    }

    internal fun isActiveServiceState(rawState: String): Boolean {
        val upper = rawState.trim().uppercase(Locale.ROOT)
        if (upper in activeServiceStates) return true
        return activeServiceStates.any { upper.contains(it) } ||
            upper == "2" || upper == "3" || upper == "4"
    }

    /**
     * Pure testable conflict evaluation function.
     */
    fun evaluateConflicts(
        processes: List<ProcessInfo>,
        services: List<ServiceInfo>,
        adapters: List<AdapterInfo>,
        ownPids: Set<Long>,
        ownRootDirs: Set<String>,
        ownZapretActive: Boolean = false,
        warpTunnelActive: Boolean = false,
    ): ConflictReport {
        val normalizedDirs = ownRootDirs.mapNotNull { normalizeDirPrefix(it).ifEmpty { null } }.toSet()
        val found = linkedMapOf<String, ConflictMatch>()

        for (proc in processes) {
            if (proc.pid in ownPids) continue
            if (isOwnPath(proc.executablePath, normalizedDirs)) continue
            val lowerName = proc.imageName.trim().lowercase(Locale.ROOT).substringAfterLast('\\').substringAfterLast('/')
            if (lowerName.isEmpty()) continue
            val matched = processRules.firstOrNull { it.matcher(lowerName) } ?: continue
            val key = "proc:${matched.label}"
            found.putIfAbsent(
                key,
                ConflictMatch(ConflictKind.Process, matched.label, "$lowerName (pid=${proc.pid})"),
            )
        }

        if (warpTunnelActive) {
            found.putIfAbsent("proc:Cloudflare WARP", ConflictMatch(ConflictKind.Process, "Cloudflare WARP", "warp-cli connected"))
        }

        for (svc in services) {
            if (!isActiveServiceState(svc.state)) continue
            val svcName = svc.name.trim()
            val lower = svcName.lowercase(Locale.ROOT)
            when {
                lower.startsWith("wireguardtunnel$") -> {
                    found.putIfAbsent(
                        "svc:WireGuard:$lower",
                        ConflictMatch(ConflictKind.Service, "WireGuard", "$svcName (${svc.state})"),
                    )
                }
                lower == "methminevpntunnel" -> {
                    found.putIfAbsent(
                        "svc:MethmineVPN",
                        ConflictMatch(ConflictKind.Service, "MethmineVPN", "$svcName (${svc.state})"),
                    )
                }
                !ownZapretActive && (lower == "windivert" || lower == "windivert14") -> {
                    found.putIfAbsent(
                        "svc:$lower",
                        ConflictMatch(ConflictKind.Service, "WinDivert", "$svcName (${svc.state})"),
                    )
                }
            }
        }

        for (adapter in adapters) {
            if (!adapter.isUp) continue
            if (isOwnAstatAdapter(adapter.name, adapter.displayName)) continue
            val combined = "${adapter.name} ${adapter.displayName}"
            val matched = adapterWordPatterns.firstOrNull { (_, rx) -> rx.containsMatchIn(combined) } ?: continue
            found.putIfAbsent(
                "net:${matched.first}",
                ConflictMatch(ConflictKind.Adapter, matched.first, adapter.displayName.ifBlank { adapter.name }),
            )
        }

        return ConflictReport(found.values.toList())
    }

    /**
     * Parses `sc.exe query` output (locale-independent via numeric state code or English token).
     */
    internal fun parseScQueryOutput(output: String): List<ServiceInfo> {
        val result = mutableListOf<ServiceInfo>()
        var currentName: String? = null
        for (rawLine in output.lineSequence()) {
            val line = rawLine.trim()
            if (line.startsWith("SERVICE_NAME:", ignoreCase = true)) {
                currentName = line.substringAfter(':').trim().takeIf { it.isNotEmpty() }
            } else if (currentName != null && line.contains(":")) {
                val match = Regex("""^STATE\s*:\s*(\d+)\s+(\S+)""", RegexOption.IGNORE_CASE).find(line)
                    ?: Regex("""^[A-Z_]+\s*:\s*([234])\s+(START_PENDING|STOP_PENDING|RUNNING)""", RegexOption.IGNORE_CASE).find(line)
                if (match != null) {
                    result += ServiceInfo(currentName, match.groupValues[2].uppercase(Locale.ROOT))
                    currentName = null
                } else if (line.startsWith("TYPE", ignoreCase = true)) {
                    // keep currentName until STATE line
                } else if (line.contains("STOPPED", ignoreCase = true)) {
                    result += ServiceInfo(currentName, "STOPPED")
                    currentName = null
                }
            }
        }
        return result
    }

    internal fun parseWarpCliConnected(output: String): Boolean {
        val lower = output.lowercase(Locale.ROOT)
        return (lower.contains("status update: connected") ||
            lower.contains("status update: connecting") ||
            Regex("""\bconnected\b""").containsMatchIn(lower)) &&
            !lower.contains("disconnected")
    }

    fun scanLive(
        ownPids: Set<Long>,
        ownRootDirs: Set<Path>,
        ownZapretActive: Boolean,
    ): ConflictReport {
        val processes = collectLiveProcesses()
        val hasWarpSvc = processes.any { it.imageName.equals("warp-svc.exe", ignoreCase = true) }
        val warpActive = if (hasWarpSvc) checkWarpConnected() else false
        val services = collectLiveServices()
        val adapters = collectLiveAdapters()
        val dirStrings = ownRootDirs.mapNotNull { path ->
            runCatching { path.toRealPath().toString() }.getOrElse { path.toAbsolutePath().normalize().toString() }
        }.toSet()
        return evaluateConflicts(
            processes = processes,
            services = services,
            adapters = adapters,
            ownPids = ownPids + ProcessHandle.current().pid(),
            ownRootDirs = dirStrings,
            ownZapretActive = ownZapretActive,
            warpTunnelActive = warpActive,
        )
    }

    /**
     * Parses `tasklist.exe /FO CSV /NH` output lines (`"image.exe","pid",...`).
     * Used to supplement `ProcessHandle.allProcesses()` when elevated/SYSTEM processes
     * hide their full executable path from an unelevated caller.
     */
    internal fun parseTasklistCsv(output: String): List<ProcessInfo> {
        val result = mutableListOf<ProcessInfo>()
        val rowRegex = Regex("""^"([^"]+)","(\d+)"""")
        for (rawLine in output.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val m = rowRegex.find(line) ?: continue
            val imageName = m.groupValues[1].trim()
            val pid = m.groupValues[2].toLongOrNull() ?: continue
            if (imageName.isNotEmpty() && pid > 0L) {
                result += ProcessInfo(pid = pid, imageName = imageName, executablePath = "")
            }
        }
        return result
    }

    /**
     * Merges `ProcessHandle` entries (which carry full executable paths when visible)
     * with `tasklist` entries, deduplicating by PID and preserving any non-blank path.
     */
    internal fun mergeProcesses(
        handleProcesses: List<ProcessInfo>,
        tasklistProcesses: List<ProcessInfo>,
    ): List<ProcessInfo> {
        val byPid = linkedMapOf<Long, ProcessInfo>()
        for (p in handleProcesses) {
            if (p.pid <= 0L) continue
            val prev = byPid[p.pid]
            if (prev == null || (prev.executablePath.isBlank() && p.executablePath.isNotBlank())) {
                byPid[p.pid] = p
            }
        }
        for (t in tasklistProcesses) {
            if (t.pid <= 0L) continue
            val prev = byPid[t.pid]
            if (prev == null) {
                byPid[t.pid] = t
            } else if (prev.imageName.isBlank() && t.imageName.isNotBlank()) {
                byPid[t.pid] = prev.copy(imageName = t.imageName)
            }
        }
        return byPid.values.toList()
    }

    /**
     * Runs [proc] and reads merged stdout on a bounded daemon thread while enforcing [timeoutMs].
     * Prevents hangs inside `lifecycleMutex` if a child stalls without closing stdout.
     */
    internal fun readProcessOutputBounded(
        proc: Process,
        timeoutMs: Long,
        maxChars: Int = 2 * 1024 * 1024,
    ): Pair<Int, String>? {
        val overflowed = AtomicBoolean(false)
        val outBuf = StringBuilder(minOf(4096, maxChars))
        val readerErr = AtomicReference<Throwable?>(null)
        val readerThread = Thread({
            try {
                InputStreamReader(proc.inputStream, StandardCharsets.UTF_8).use { reader ->
                    val chunk = CharArray(4096)
                    while (true) {
                        val n = reader.read(chunk)
                        if (n < 0) break
                        if (outBuf.length + n > maxChars) {
                            overflowed.set(true)
                            runCatching { proc.destroyForcibly() }
                            break
                        }
                        outBuf.append(chunk, 0, n)
                    }
                }
            } catch (t: Throwable) {
                readerErr.set(t)
            }
        }, "astat-proc-out-${proc.pid()}").apply {
            isDaemon = true
            start()
        }
        val finished = runCatching { proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
        if (!finished || overflowed.get()) {
            runCatching { proc.destroyForcibly() }
            runCatching { proc.waitFor(500L, TimeUnit.MILLISECONDS) }
            runCatching { readerThread.join(500L) }
            return null
        }
        runCatching { readerThread.join(1000L) }
        if (readerThread.isAlive || readerErr.get() != null) {
            return null
        }
        return proc.exitValue() to outBuf.toString()
    }

    private fun collectLiveProcesses(): List<ProcessInfo> {
        val fromHandles = runCatching {
            val list = mutableListOf<ProcessInfo>()
            ProcessHandle.allProcesses().forEach { ph ->
                val cmd = ph.info().command().orElse(null) ?: return@forEach
                val img = cmd.substringAfterLast('\\').substringAfterLast('/')
                if (img.isNotEmpty()) {
                    list += ProcessInfo(pid = ph.pid(), imageName = img, executablePath = cmd)
                }
            }
            list
        }.getOrDefault(emptyList())
        val fromTasklist = collectTasklistProcesses()
        return mergeProcesses(fromHandles, fromTasklist)
    }

    private fun collectTasklistProcesses(): List<ProcessInfo> = runCatching {
        val p = ProcessBuilder(system32Exe("tasklist.exe"), "/FO", "CSV", "/NH")
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
        val (_, text) = readProcessOutputBounded(p, timeoutMs = 2500L, maxChars = 4 * 1024 * 1024)
            ?: return@runCatching emptyList()
        parseTasklistCsv(text)
    }.getOrDefault(emptyList())

    private fun system32Exe(name: String): String {
        val sysRoot = System.getenv("SystemRoot")?.takeIf { it.isNotBlank() } ?: "C:\\Windows"
        return Paths.get(sysRoot, "System32", name).toString()
    }

    private fun collectLiveServices(): List<ServiceInfo> {
        val out = mutableListOf<ServiceInfo>()
        out += querySc("query", "type=", "service", "state=", "active")
        out += querySc("query", "WinDivert")
        out += querySc("query", "WinDivert14")
        return out
    }

    private fun querySc(vararg args: String): List<ServiceInfo> = runCatching {
        val p = ProcessBuilder(listOf(system32Exe("sc.exe")) + args)
            .redirectErrorStream(true)
            .start()
        val (_, text) = readProcessOutputBounded(p, timeoutMs = 2000L, maxChars = 2 * 1024 * 1024)
            ?: return@runCatching emptyList()
        parseScQueryOutput(text)
    }.getOrDefault(emptyList())

    private fun collectLiveAdapters(): List<AdapterInfo> = runCatching {
        val list = mutableListOf<AdapterInfo>()
        val ifaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching emptyList()
        while (ifaces.hasMoreElements()) {
            val nif = ifaces.nextElement()
            val up = runCatching { nif.isUp }.getOrDefault(false)
            if (up) {
                list += AdapterInfo(
                    name = nif.name.orEmpty(),
                    displayName = nif.displayName.orEmpty(),
                    isUp = true,
                )
            }
        }
        list
    }.getOrDefault(emptyList())

    private fun checkWarpConnected(): Boolean = runCatching {
        val pf = System.getenv("ProgramFiles")?.takeIf { it.isNotBlank() } ?: "C:\\Program Files"
        val warpCli = Paths.get(pf, "Cloudflare", "Cloudflare WARP", "warp-cli.exe")
        if (!AssetIntegrity.isRegularNonReparseFile(warpCli)) return@runCatching false
        val p = ProcessBuilder(warpCli.toString(), "status")
            .redirectErrorStream(true)
            .start()
        val (exitCode, text) = readProcessOutputBounded(p, timeoutMs = 1500L, maxChars = 64 * 1024)
            ?: return@runCatching false
        exitCode == 0 && parseWarpCliConnected(text)
    }.getOrDefault(false)
}
