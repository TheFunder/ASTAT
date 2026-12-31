package app.astat.liquid.core

import app.astat.liquid.model.ServerNode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.Reader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

@Serializable
data class VkTurnStatus(
    val running: Boolean = false,
    val source: String = "",
    val listenAddr: String = "",
    val activeStreams: Int = 0,
    val targetStreams: Int = 0,
    val packetsTx: Long = 0,
    val packetsRx: Long = 0,
    val watchdogResets: Long = 0,
    val networkResets: Long = 0,
    val lastError: String = "",
)

@Serializable
private data class VkTurnStdinPayload(
    val source: String,
    val vkLink: String = "",
    val brokerUrl: String = "",
    val brokerKey: String = "",
    val peer: String,
    val listen: String,
    val streams: Int,
    val udp: Boolean,
    val watchdogSec: Int,
)

/**
 * Manages the isolated vkturn-client.exe sidecar bound strictly to 127.0.0.1.
 * Secrets (VK call link, broker key) are passed via stdin JSON, never in process argv.
 * Uses a suspending Mutex, non-blocking delay(), generation guard, bounded stdout/stderr
 * readers, vkturn.pid tracking, and guaranteed cleanup on cancellation/failure.
 */
object VkTurnBridgeManager {
    private val json = Json { ignoreUnknownKeys = true }
    private val startMutex = Mutex()
    private val generation = AtomicLong(0L)
    internal const val MAX_LOG_LINE_CHARS = 4096

    @Volatile private var process: Process? = null
    @Volatile private var lastStatus: VkTurnStatus = VkTurnStatus()
    @Volatile private var localPort: Int = 0

    fun currentLocalPort(): Int = localPort
    fun currentStatus(): VkTurnStatus = lastStatus
    fun currentPid(): Long? = process?.takeIf { it.isAlive }?.pid()

    fun findBinary(coreDir: Path): Path? {
        val candidate = coreDir.resolve("vkturn-client.exe")
        return if (Files.isRegularFile(candidate)) candidate else null
    }

    /**
     * Reads a single line capped at [maxChars] characters, discarding any remainder up to newline.
     * Returns `null` at EOF. Prevents unbounded memory growth from noisy native processes.
     */
    internal fun readLineCapped(reader: Reader, maxChars: Int = MAX_LOG_LINE_CHARS): String? {
        val sb = StringBuilder(minOf(256, maxChars))
        var sawAny = false
        while (true) {
            val ch = reader.read()
            if (ch < 0) return if (sawAny) sb.toString() else null
            sawAny = true
            if (ch == '\n'.code) break
            if (ch == '\r'.code) continue
            if (sb.length < maxChars) sb.append(ch.toChar())
        }
        return sb.toString()
    }

    suspend fun start(
        coreDir: Path,
        node: ServerNode,
        listenPort: Int,
        onLog: (String) -> Unit,
    ): Int {
        val myGen = generation.incrementAndGet()
        // Kill any previous active sidecar immediately so a prior waiting start() unblocks quickly.
        stopProcessOnly(expectedProc = null)
        return startMutex.withLock {
            if (myGen != generation.get()) {
                throw CancellationException("VK/WB TURN запуск отменён")
            }
            val exe = findBinary(coreDir)
                ?: error("Не найден core/vkturn-client.exe для режима ${node.protocolLabel}")
            WindowsSystemBridge.rejectReparsePoint(exe)
            AssetIntegrity.verifyFile("core/vkturn-client.exe", exe)

            val brokerUrl = node.turnBrokerUrl?.trim().orEmpty()
            if (brokerUrl.isNotEmpty()) {
                require(SubscriptionParser.isValidBrokerUrl(brokerUrl)) {
                    "Недопустимый URL TURN-брокера"
                }
                val brokerHost = java.net.URI.create(brokerUrl).host
                    ?: error("Недопустимый хост TURN-брокера")
                // Fail-closed DNS SSRF check right before launching vkturn-client.exe
                SubscriptionParser.validateResolvedHostNotSsrf(brokerHost)
            }

            if (myGen != generation.get()) {
                throw CancellationException("VK/WB TURN запуск отменён")
            }

            val source = (node.turnSource ?: "wb").lowercase()
            val peer = "${node.server}:${node.port}"
            val streams = (node.turnStreams ?: 4).coerceIn(1, 8)
            val udp = node.turnTransport.equals("udp", ignoreCase = true)
            val watchdog = (node.turnWatchdogSec ?: 5).coerceAtLeast(5)
            val listenAddr = "127.0.0.1:$listenPort"

            val payload = json.encodeToString(
                VkTurnStdinPayload.serializer(),
                VkTurnStdinPayload(
                    source = source,
                    vkLink = node.turnLink.orEmpty(),
                    brokerUrl = node.turnBrokerUrl.orEmpty(),
                    brokerKey = node.turnBrokerKey.orEmpty(),
                    peer = peer,
                    listen = listenAddr,
                    streams = streams,
                    udp = udp,
                    watchdogSec = watchdog,
                ),
            )

            val proc = ProcessBuilder(
                exe.toString(),
                "-config-stdin",
                "-status-json",
            )
                .directory(coreDir.toFile())
                .redirectErrorStream(false)
                .start()

            var startedSuccessfully = false
            try {
                WindowsSystemBridge.trackVkTurnPid(proc.pid())
                process = proc
                localPort = listenPort
                lastStatus = VkTurnStatus(running = true, source = source, listenAddr = listenAddr, targetStreams = streams)

                proc.outputStream.use { os ->
                    os.write(payload.toByteArray(StandardCharsets.UTF_8))
                    os.flush()
                }

                Thread({
                    runCatching {
                        BufferedReader(InputStreamReader(proc.inputStream, StandardCharsets.UTF_8)).use { br ->
                            while (true) {
                                val line = readLineCapped(br, MAX_LOG_LINE_CHARS) ?: break
                                val parsed = runCatching { json.decodeFromString(VkTurnStatus.serializer(), line) }.getOrNull()
                                if (parsed != null && myGen == generation.get()) {
                                    lastStatus = parsed
                                }
                            }
                        }
                    }
                }, "vkturn-stdout-${proc.pid()}").apply { isDaemon = true; start() }

                Thread({
                    runCatching {
                        BufferedReader(InputStreamReader(proc.errorStream, StandardCharsets.UTF_8)).use { br ->
                            while (true) {
                                val line = readLineCapped(br, MAX_LOG_LINE_CHARS) ?: break
                                if (line.isNotBlank()) {
                                    onLog(CitrusConfigBuilder.redactSensitive(line).take(512))
                                }
                            }
                        }
                    }
                }, "vkturn-stderr-${proc.pid()}").apply { isDaemon = true; start() }

                val deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(30L)
                while (System.nanoTime() < deadlineNanos) {
                    if (myGen != generation.get()) {
                        throw CancellationException("VK/WB TURN запуск отменён")
                    }
                    if (!proc.isAlive) {
                        val err = lastStatus.lastError.ifBlank { "процесс завершился с кодом ${runCatching { proc.exitValue() }.getOrNull()}" }
                        error("VK/WB TURN мост остановлен: ${CitrusConfigBuilder.redactSensitive(err)}")
                    }
                    if (lastStatus.activeStreams > 0) {
                        onLog("TURN готов: ${lastStatus.activeStreams}/${lastStatus.targetStreams} потоков (${source.uppercase()}) → $listenAddr")
                        startedSuccessfully = true
                        return@withLock listenPort
                    }
                    delay(200L)
                }
                if (!proc.isAlive) {
                    error("VK/WB TURN мост не ответил вовремя")
                }
                val err = lastStatus.lastError.ifBlank { "таймаут установления DTLS/TURN потока (30 с)" }
                error("VK/WB TURN: ${CitrusConfigBuilder.redactSensitive(err)}")
            } finally {
                if (!startedSuccessfully) {
                    stopProcessOnly(expectedProc = proc)
                }
            }
        }
    }

    fun stop() {
        generation.incrementAndGet()
        stopProcessOnly(expectedProc = null)
    }

    private fun stopProcessOnly(expectedProc: Process?) {
        val proc = if (expectedProc != null) {
            if (process === expectedProc) {
                process = null
                localPort = 0
                expectedProc
            } else {
                expectedProc
            }
        } else {
            localPort = 0
            process.also { process = null }
        }
        if (proc != null) {
            val pid = proc.pid()
            runCatching { proc.destroy() }
            var dead = runCatching { proc.waitFor(1000, TimeUnit.MILLISECONDS) }.getOrDefault(!proc.isAlive)
            if (!dead) {
                runCatching { proc.destroyForcibly() }
                dead = runCatching { proc.waitFor(800, TimeUnit.MILLISECONDS) }.getOrDefault(!proc.isAlive)
            }
            if (dead) {
                WindowsSystemBridge.untrackVkTurnPid(pid)
            }
        }
        if (process == null) {
            lastStatus = VkTurnStatus(running = false)
        }
    }
}
