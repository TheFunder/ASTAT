package app.astat.liquid.core

import app.astat.liquid.model.ConnectionMode
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Verified JNI bridge to `core/astat_ks.dll`: real OS-level Windows Filtering Platform (WFP)
 * persistent outbound Kill Switch isolated in ASTAT's dedicated Provider & SubLayer GUIDs
 * (weight `0xFFFF`). Never modifies default Windows Firewall rules and stays fail-closed
 * even if `ASTAT.exe` or `citrus.exe` crashes.
 *
 * Security: `core/astat_ks.dll` is ALWAYS SHA-256 verified via [AssetIntegrity.verifyFile]
 * against `/integrity/asset-sha256.txt` before calling `System.load()`.
 */
object WindowsKillSwitch {
    const val DEFAULT_TUN_ALIAS = "ASTAT"
    const val MAX_SERVER_IPS = 64
    private const val MAX_TUN_ALIAS_LEN = 128

    private val loadAttempted = AtomicBoolean(false)
    @Volatile
    private var loaded: Boolean = false

    private val ipv4LiteralRegex = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""")
    private val ipv6CharRegex = Regex("""^[0-9a-fA-F:.]+$""")

    /**
     * Kill Switch engages strictly for Wintun full-tunnel mode without Zapret WinDivert active.
     */
    fun shouldEngageForMode(
        killSwitchEnabled: Boolean,
        connectionMode: ConnectionMode,
        zapretEnabled: Boolean,
    ): Boolean = killSwitchEnabled && connectionMode == ConnectionMode.VpnTun && !zapretEnabled

    /**
     * Validates and canonicalizes a single IPv4 or IPv6 literal without performing DNS lookup.
     * Rejects hostnames, CIDR prefixes, ports, zone IDs, whitespace, leading-zero IPv4 octets,
     * unspecified (`0.0.0.0`, `::`), and limited broadcast (`255.255.255.255`).
     */
    fun validateAndNormalizeIp(raw: String?): String? {
        if (raw == null || raw.any { it.code < 0x20 || it.code == 0x7F }) return null
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > 64) return null

        val unwrapped = if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
            val inner = trimmed.substring(1, trimmed.length - 1)
            if (!inner.contains(':')) return null
            inner
        } else {
            trimmed
        }

        if (unwrapped.any { it.isWhitespace() || it.code < 0x21 || it.code > 0x7E }) return null
        if (unwrapped.contains('%') || unwrapped.contains('/')) return null

        val v4Match = ipv4LiteralRegex.matchEntire(unwrapped)
        if (v4Match != null) {
            val octets = ByteArray(4)
            for (i in 0 until 4) {
                val part = v4Match.groupValues[i + 1]
                if (part.length > 1 && part.startsWith("0")) return null
                val value = part.toIntOrNull() ?: return null
                if (value !in 0..255) return null
                octets[i] = value.toByte()
            }
            val addr = InetAddress.getByAddress(octets)
            if (addr.isAnyLocalAddress) return null
            if (octets.all { it == (-1).toByte() }) return null
            return addr.hostAddress
        }

        if (!unwrapped.contains(':') || !ipv6CharRegex.matches(unwrapped)) return null
        val bytes = parseIpv6Bytes(unwrapped) ?: return null
        val addr = Inet6Address.getByAddress(bytes)
        if (addr.isAnyLocalAddress) return null
        return formatCanonicalIpv6(bytes)
    }

    /**
     * Filters, normalizes, deduplicates, and caps explicit server IP allowlist entries.
     */
    fun normalizeServerIps(rawIps: List<String>): List<String> {
        if (rawIps.isEmpty()) return emptyList()
        val out = LinkedHashSet<String>()
        for (raw in rawIps) {
            val normalized = validateAndNormalizeIp(raw) ?: continue
            out.add(normalized)
            if (out.size >= MAX_SERVER_IPS) break
        }
        return out.toList()
    }

    fun ensureLoaded(coreDir: Path? = WindowsSystemBridge.findCoreDir()): Boolean {
        if (loaded) return true
        if (!System.getProperty("os.name").orEmpty().contains("win", ignoreCase = true)) return false
        if (!loadAttempted.compareAndSet(false, true)) return loaded
        val dir = coreDir ?: return false
        val dll = dir.resolve("astat_ks.dll")
        if (!AssetIntegrity.isRegularNonReparseFile(dll)) return false
        return try {
            AssetIntegrity.verifyFile("core/astat_ks.dll", dll)
            val realDll = dll.toRealPath(LinkOption.NOFOLLOW_LINKS)
            System.load(realDll.toString())
            loaded = true
            true
        } catch (err: Throwable) {
            println("[ASTAT ${CitrusCoreEngine.APP_VERSION}][KillSwitch] Failed to verify/load astat_ks.dll: ${err.message}")
            false
        }
    }

    fun isAvailable(): Boolean = loaded || ensureLoaded()

    fun isEngaged(): Boolean {
        if (!isAvailable()) return false
        return runCatching { nativeIsEngaged() }.getOrDefault(false)
    }

    fun isTunAttached(tunAlias: String = DEFAULT_TUN_ALIAS): Boolean {
        if (!isAvailable()) return false
        val clean = tunAlias.trim()
        if (clean.isEmpty() || clean.length > MAX_TUN_ALIAS_LEN) return false
        return runCatching { nativeIsTunAttached(clean) }.getOrDefault(false)
    }

    fun engage(
        citrusExe: Path,
        tunAlias: String = DEFAULT_TUN_ALIAS,
        allowLan: Boolean = true,
        serverIps: List<String> = emptyList(),
    ): Result<Unit> {
        if (!isAvailable()) {
            return Result.failure(IllegalStateException("WindowsKillSwitch native library unavailable"))
        }
        if (!AssetIntegrity.isRegularNonReparseFile(citrusExe)) {
            return Result.failure(IllegalArgumentException("citrus executable missing or is a symlink/reparse point"))
        }
        val cleanAlias = tunAlias.trim()
        if (cleanAlias.length > MAX_TUN_ALIAS_LEN || cleanAlias.any { it.code < 0x20 || it.code == 0x7F }) {
            return Result.failure(IllegalArgumentException("Invalid TUN interface alias"))
        }
        val realCitrus = runCatching { citrusExe.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrElse {
            return Result.failure(IllegalArgumentException("Cannot resolve citrus executable path", it))
        }
        val normalizedIps = normalizeServerIps(serverIps)
        return try {
            val rc = nativeEngage(
                realCitrus.toString(),
                cleanAlias,
                allowLan,
                normalizedIps.toTypedArray(),
            )
            if (rc == 0) {
                Result.success(Unit)
            } else {
                val detail = runCatching { nativeGetLastError() }.getOrNull()?.takeIf { it.isNotBlank() }
                Result.failure(
                    IllegalStateException(
                        detail?.let { "WFP kill switch engage failed ($rc): $it" }
                            ?: "WFP kill switch engage failed ($rc)",
                    ),
                )
            }
        } catch (err: Throwable) {
            Result.failure(err)
        }
    }

    fun disengage(): Result<Unit> {
        if (!isAvailable()) {
            return Result.failure(IllegalStateException("WindowsKillSwitch native library unavailable"))
        }
        return try {
            val rc = nativeDisengage()
            if (rc == 0) {
                Result.success(Unit)
            } else {
                val detail = runCatching { nativeGetLastError() }.getOrNull()?.takeIf { it.isNotBlank() }
                Result.failure(
                    IllegalStateException(
                        detail?.let { "WFP kill switch disengage failed ($rc): $it" }
                            ?: "WFP kill switch disengage failed ($rc)",
                    ),
                )
            }
        } catch (err: Throwable) {
            Result.failure(err)
        }
    }

    /**
     * Startup/crash recovery: removes persistent ASTAT WFP rules if and only if no VPN tunnel
     * is currently connected. Returns `true` when stale state existed and was cleanly removed.
     */
    fun recoverStaleIfDisconnected(vpnConnected: Boolean): Boolean {
        if (vpnConnected) return false
        if (!isAvailable()) return false
        if (!isEngaged()) return false
        return disengage().isSuccess
    }

    /**
     * Pure RFC 4291 / RFC 5952 IPv6 literal parser (never calls DNS resolution).
     */
    private fun parseIpv6Bytes(raw: String): ByteArray? {
        if (raw.contains(":::")) return null
        val parts = raw.split("::")
        if (parts.size > 2) return null

        val leftGroups = if (parts[0].isEmpty()) emptyList() else parseIpv6Side(parts[0], allowTrailingIpv4 = parts.size == 1)
            ?: return null
        val rightGroups = if (parts.size == 2 && parts[1].isNotEmpty()) {
            parseIpv6Side(parts[1], allowTrailingIpv4 = true) ?: return null
        } else {
            emptyList()
        }

        val total = leftGroups.size + rightGroups.size
        val groups = IntArray(8)
        if (parts.size == 2) {
            if (total >= 8) return null
            for (i in leftGroups.indices) groups[i] = leftGroups[i]
            val rightStart = 8 - rightGroups.size
            for (i in rightGroups.indices) groups[rightStart + i] = rightGroups[i]
        } else {
            if (total != 8) return null
            for (i in 0 until 8) groups[i] = leftGroups[i]
        }

        val bytes = ByteArray(16)
        for (i in 0 until 8) {
            bytes[i * 2] = ((groups[i] ushr 8) and 0xFF).toByte()
            bytes[i * 2 + 1] = (groups[i] and 0xFF).toByte()
        }
        return bytes
    }

    private fun parseIpv6Side(side: String, allowTrailingIpv4: Boolean): List<Int>? {
        val tokens = side.split(':')
        val out = ArrayList<Int>(8)
        for (i in tokens.indices) {
            val tok = tokens[i]
            if (tok.isEmpty()) return null
            if (tok.contains('.')) {
                if (!allowTrailingIpv4 || i != tokens.lastIndex) return null
                val m = ipv4LiteralRegex.matchEntire(tok) ?: return null
                val octets = IntArray(4)
                for (j in 0 until 4) {
                    val part = m.groupValues[j + 1]
                    if (part.length > 1 && part.startsWith("0")) return null
                    val v = part.toIntOrNull() ?: return null
                    if (v !in 0..255) return null
                    octets[j] = v
                }
                out.add((octets[0] shl 8) or octets[1])
                out.add((octets[2] shl 8) or octets[3])
            } else {
                if (tok.length > 4) return null
                val value = tok.toIntOrNull(16) ?: return null
                if (value !in 0..0xFFFF) return null
                out.add(value)
            }
        }
        return out
    }

    private fun formatCanonicalIpv6(bytes: ByteArray): String {
        val groups = IntArray(8) { i ->
            ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
        }
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (groups[i] == 0) {
                if (curStart == -1) {
                    curStart = i
                    curLen = 1
                } else {
                    curLen++
                }
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if (bestLen < 2) {
            return groups.joinToString(":") { it.toString(16).lowercase(Locale.ROOT) }
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
                if (i >= 8) break
            } else {
                if (sb.isNotEmpty() && !sb.endsWith(":")) sb.append(':')
                sb.append(groups[i].toString(16).lowercase(Locale.ROOT))
                i++
            }
        }
        return sb.toString()
    }

    @JvmStatic
    private external fun nativeEngage(
        citrusExePath: String,
        tunAlias: String,
        allowLan: Boolean,
        serverIps: Array<String>,
    ): Int

    @JvmStatic
    private external fun nativeDisengage(): Int

    @JvmStatic
    private external fun nativeIsEngaged(): Boolean

    @JvmStatic
    private external fun nativeIsTunAttached(tunAlias: String): Boolean

    @JvmStatic
    private external fun nativeGetLastError(): String?
}
