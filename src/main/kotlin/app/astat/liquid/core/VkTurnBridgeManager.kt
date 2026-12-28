package app.astat.liquid.core

import app.astat.liquid.model.ServerNode
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.TimeUnit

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
 * Secrets (VK call link) are passed via stdin JSON, never in process argv.
 */
object VkTurnBridgeManager {
    private val json = Json { ignoreUnknownKeys = true }

    @Volatile private var process: Process? = null
    @Volatile private var lastStatus: VkTurnStatus = VkTurnStatus()
    @Volatile private var localPort: Int = 0

    fun currentLocalPort(): Int = localPort
    fun currentStatus(): VkTurnStatus = lastStatus

    fun findBinary(coreDir: Path): Path? {
        val candidate = coreDir.resolve("vkturn-client.exe")
        return if (Files.isRegularFile(candidate)) candidate else null
    }

    fun start(
        coreDir: Path,
        node: ServerNode,
        listenPort: Int,
        onLog: (String) -> Unit,
    ): Int {
        stop()
        val exe = findBinary(coreDir)
            ?: error("Не найден core/vkturn-client.exe для режима ${node.protocolLabel}")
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

        val pb = ProcessBuilder(
            exe.toString(),
            "-config-stdin",
            "-status-json",
        )
            .directory(coreDir.toFile())
            .redirectErrorStream(false)

        val proc = pb.start()
        try {
            proc.outputStream.use { os ->
                os.write(payload.toByteArray(StandardCharsets.UTF_8))
                os.flush()
            }
        } catch (t: Throwable) {
            runCatching { proc.destroyForcibly() }
            throw t
        }
        process = proc
        localPort = listenPort
        lastStatus = VkTurnStatus(running = true, source = source, listenAddr = listenAddr, targetStreams = streams)

        Thread({
            runCatching {
                BufferedReader(InputStreamReader(proc.inputStream, StandardCharsets.UTF_8)).use { br ->
                    while (true) {
                        val line = br.readLine() ?: break
                        val parsed = runCatching { json.decodeFromString(VkTurnStatus.serializer(), line) }.getOrNull()
                        if (parsed != null) {
                            lastStatus = parsed
                        }
                    }
                }
            }
        }, "vkturn-stdout").apply { isDaemon = true; start() }

        Thread({
            runCatching {
                BufferedReader(InputStreamReader(proc.errorStream, StandardCharsets.UTF_8)).use { br ->
                    while (true) {
                        val line = br.readLine() ?: break
                        if (line.isNotBlank()) onLog(CitrusConfigBuilder.redactSensitive(line))
                    }
                }
            }
        }, "vkturn-stderr").apply { isDaemon = true; start() }

        val deadline = System.currentTimeMillis() + 30_000L
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isAlive) {
                val err = lastStatus.lastError.ifBlank { "процесс завершился с кодом ${proc.exitValue()}" }
                stop()
                error("VK/WB TURN мост остановлен: ${CitrusConfigBuilder.redactSensitive(err)}")
            }
            if (lastStatus.activeStreams > 0) {
                onLog("TURN готов: ${lastStatus.activeStreams}/${lastStatus.targetStreams} потоков (${source.uppercase()}) → $listenAddr")
                return listenPort
            }
            Thread.sleep(200L)
        }
        // Keep returning localPort even if slow; caller can surface notice, or fail cleanly on dead process
        if (!proc.isAlive) {
            stop()
            error("VK/WB TURN мост не ответил вовремя")
        }
        val err = lastStatus.lastError.ifBlank { "таймаут установления DTLS/TURN потока (30 с)" }
        stop()
        error("VK/WB TURN: ${CitrusConfigBuilder.redactSensitive(err)}")
    }

    fun stop() {
        val proc = process
        process = null
        localPort = 0
        if (proc != null) {
            runCatching { proc.destroy() }
            runCatching {
                if (!proc.waitFor(1500, TimeUnit.MILLISECONDS)) {
                    proc.destroyForcibly()
                }
            }
        }
        lastStatus = VkTurnStatus(running = false)
    }
}
