package app.astat.liquid.core

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Typed JSON-RPC exception returned by `ASTATService` over `\\.\pipe\ASTATService`.
 */
class ServiceIpcException(
    val code: Int,
    override val message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

/**
 * Typed snapshot returned by `status`.
 */
data class ServiceStatus(
    val service: String = "ASTATService",
    val version: String = "",
    val vpnRunning: Boolean = false,
    val vpnPid: Long = 0L,
    val vpnControllerPort: Int = 0,
    val probeRunning: Boolean = false,
    val probePid: Long = 0L,
    val probeControllerPort: Int = 0,
    val zapretRunning: Boolean = false,
    val zapretPid: Long = 0L,
    val zapretPreset: String = "",
    val ksEngaged: Boolean = false,
    val tunAttached: Boolean = false,
)

data class VkTurnServiceParams(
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

data class VpnStartResult(
    val pid: Long,
    val controllerPort: Int,
    val vkturnPid: Long = 0L,
    val configPath: String = "",
)

data class ProbeStartResult(
    val pid: Long,
    val controllerPort: Int,
)

data class KsEngageResult(
    val engaged: Boolean,
    val tunAttached: Boolean,
)

data class ZapretStartResult(
    val pid: Long,
    val preset: String,
)

/**
 * Injectable transport for unit testing without requiring a live Windows Named Pipe.
 */
fun interface ServicePipeTransport {
    fun exchange(requestLine: String, timeoutMs: Long): String
}

/**
 * Strict, allowlisted JSON-RPC client for the privileged Windows service `ASTATService`
 * listening on `\\.\pipe\ASTATService`.
 *
 * Security invariants:
 * - Hard allowlist of exactly 10 methods matching `native/service/astat_service.c`.
 * - Zero arbitrary executable paths, shell commands, or CLI args sent over IPC.
 * - UTF-8 newline-delimited JSON capped strictly at 1 MiB (`MAX_MESSAGE_BYTES`) both directions.
 * - Strict response timeout enforced on a dedicated daemon worker thread.
 * - Secrets redacted before error humanization.
 */
class ServiceIpcClient(
    private val transport: ServicePipeTransport = NamedPipeTransport(PIPE_PATH),
    private val defaultTimeoutMs: Long = DEFAULT_TIMEOUT_MS,
) {
    companion object {
        const val PIPE_PATH = """\\.\pipe\ASTATService"""
        const val MAX_MESSAGE_BYTES = 1_048_576
        const val DEFAULT_TIMEOUT_MS = 10_000L
        const val PING_TIMEOUT_MS = 800L
        const val PROTOCOL_VERSION = 1

        // JSON-RPC error codes matching astat_service.c
        const val ERR_PARSE = -32700
        const val ERR_INVALID_REQUEST = -32600
        const val ERR_METHOD_NOT_FOUND = -32601
        const val ERR_INVALID_PARAMS = -32602
        const val ERR_CONFLICT = -32001
        const val ERR_BINARY_MISSING = -32002
        const val ERR_SPAWN_FAILED = -32003
        const val ERR_WFP_FAILED = -32004
        const val ERR_TRANSPORT = -32099
        const val ERR_TIMEOUT = -32098

        const val METHOD_PING = "ping"
        const val METHOD_STATUS = "status"
        const val METHOD_VPN_START = "vpn.start"
        const val METHOD_VPN_STOP = "vpn.stop"
        const val METHOD_PROBE_START = "probe.start"
        const val METHOD_PROBE_STOP = "probe.stop"
        const val METHOD_KS_ENGAGE = "ks.engage"
        const val METHOD_KS_DISENGAGE = "ks.disengage"
        const val METHOD_ZAPRET_START = "zapret.start"
        const val METHOD_ZAPRET_STOP = "zapret.stop"

        val ALLOWED_METHODS: Set<String> = setOf(
            METHOD_PING,
            METHOD_STATUS,
            METHOD_VPN_START,
            METHOD_VPN_STOP,
            METHOD_PROBE_START,
            METHOD_PROBE_STOP,
            METHOD_KS_ENGAGE,
            METHOD_KS_DISENGAGE,
            METHOD_ZAPRET_START,
            METHOD_ZAPRET_STOP,
        )

        private const val AVAILABILITY_CACHE_TTL_MS = 5_000L
        private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

        private val pipeExecutor = Executors.newCachedThreadPool { r ->
            Thread(r, "astat-svc-ipc").apply { isDaemon = true }
        }

        val shared: ServiceIpcClient = ServiceIpcClient()

        fun humanizeError(code: Int, rawMessage: String?): String {
            val safeDetail = rawMessage
                ?.let { CitrusConfigBuilder.redactSensitive(it).trim() }
                ?.takeIf { it.isNotEmpty() }
                ?.take(160)
            return when (code) {
                ERR_METHOD_NOT_FOUND -> "Служба ASTATService отклонила недопустимый метод"
                ERR_INVALID_PARAMS -> safeDetail?.let { "Некорректные параметры службы: $it" } ?: "Некорректные параметры запроса к службе"
                ERR_CONFLICT -> safeDetail?.let { "Конфликт режимов: $it" } ?: "Конфликт VPN и Zapret в службе ASTATService"
                ERR_BINARY_MISSING -> safeDetail?.let { "Файл ядра не найден или небезопасен: $it" } ?: "Компоненты ядра не найдены или нарушена проверка пути"
                ERR_SPAWN_FAILED -> safeDetail?.let { "Не удалось запустить процесс в службе: $it" } ?: "Служба ASTATService не смогла запустить процесс"
                ERR_WFP_FAILED -> safeDetail?.let { "Ошибка Kill Switch (WFP): $it" } ?: "Служба ASTATService не смогла применить Kill Switch (WFP)"
                ERR_PARSE, ERR_INVALID_REQUEST -> "Ошибка формата IPC-сообщения ASTATService"
                ERR_TIMEOUT -> "Таймаут ответа от службы ASTATService"
                ERR_TRANSPORT -> "Служба ASTATService недоступна"
                else -> safeDetail?.let { "Ошибка ASTATService ($code): $it" } ?: "Ошибка ASTATService ($code)"
            }
        }

        internal fun validateMethod(method: String) {
            if (method !in ALLOWED_METHODS) {
                throw IllegalArgumentException("IPC method not allowed: $method")
            }
        }

        internal fun buildRequestJson(id: Long, method: String, params: JsonObject = JsonObject(emptyMap())): String {
            validateMethod(method)
            val obj = buildJsonObject {
                put("id", id)
                put("method", method)
                put("params", params)
            }
            val encoded = json.encodeToString(JsonObject.serializer(), obj)
            val bytes = encoded.toByteArray(StandardCharsets.UTF_8)
            if (bytes.size + 1 > MAX_MESSAGE_BYTES) {
                throw IllegalArgumentException("IPC request exceeds maximum size ($MAX_MESSAGE_BYTES bytes)")
            }
            return encoded
        }

        internal fun parseResponse(rawLine: String, expectedId: Long): JsonObject {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty()) {
                throw ServiceIpcException(ERR_TRANSPORT, "Пустой ответ от службы ASTATService")
            }
            if (trimmed.toByteArray(StandardCharsets.UTF_8).size > MAX_MESSAGE_BYTES) {
                throw ServiceIpcException(ERR_INVALID_REQUEST, "Ответ службы ASTATService превышает 1 МБ")
            }
            val root = runCatching { json.parseToJsonElement(trimmed) as? JsonObject }.getOrNull()
                ?: throw ServiceIpcException(ERR_PARSE, "Некорректный JSON в ответе ASTATService")

            val respId = (root["id"] as? JsonPrimitive)?.longOrNull
            if (respId != null && respId != expectedId) {
                throw ServiceIpcException(ERR_INVALID_REQUEST, "Несовпадение id ответа ASTATService ($respId != $expectedId)")
            }
            val ok = (root["ok"] as? JsonPrimitive)?.booleanOrNull
                ?: throw ServiceIpcException(ERR_PARSE, "Отсутствует поле ok в ответе ASTATService")
            if (!ok) {
                val errObj = root["error"] as? JsonObject
                val code = (errObj?.get("code") as? JsonPrimitive)?.intOrNull ?: ERR_INVALID_REQUEST
                val msg = (errObj?.get("message") as? JsonPrimitive)?.contentOrNull
                throw ServiceIpcException(code, humanizeError(code, msg))
            }
            return (root["result"] as? JsonObject) ?: JsonObject(emptyMap())
        }

        private fun JsonObject.str(key: String): String = (this[key] as? JsonPrimitive)?.contentOrNull.orEmpty()
        private fun JsonObject.int(key: String): Int = (this[key] as? JsonPrimitive)?.intOrNull ?: 0
        private fun JsonObject.lng(key: String): Long = (this[key] as? JsonPrimitive)?.longOrNull ?: 0L
        private fun JsonObject.bool(key: String): Boolean = (this[key] as? JsonPrimitive)?.booleanOrNull ?: false
    }

    private val requestSeq = AtomicLong(1L)
    @Volatile private var cachedAvailable: Boolean? = null
    @Volatile private var cachedAvailableAtMs: Long = 0L

    fun resetAvailabilityCache() {
        cachedAvailable = null
        cachedAvailableAtMs = 0L
    }

    fun isAvailable(forceRefresh: Boolean = false): Boolean {
        if (transport is NamedPipeTransport &&
            !System.getProperty("os.name").orEmpty().contains("win", ignoreCase = true)
        ) {
            return false
        }
        val now = System.currentTimeMillis()
        val cached = cachedAvailable
        if (!forceRefresh && cached != null && (now - cachedAvailableAtMs) < AVAILABILITY_CACHE_TTL_MS) {
            return cached
        }
        val ok = ping(timeoutMs = PING_TIMEOUT_MS).isSuccess
        cachedAvailable = ok
        cachedAvailableAtMs = now
        return ok
    }

    internal fun call(
        method: String,
        params: JsonObject = JsonObject(emptyMap()),
        timeoutMs: Long = defaultTimeoutMs,
    ): Result<JsonObject> = runCatching {
        validateMethod(method)
        val id = requestSeq.getAndIncrement()
        val payload = buildRequestJson(id, method, params)
        val rawResp = try {
            transport.exchange(payload, timeoutMs.coerceAtLeast(100L))
        } catch (te: TimeoutException) {
            throw ServiceIpcException(ERR_TIMEOUT, humanizeError(ERR_TIMEOUT, te.message), te)
        } catch (io: IOException) {
            resetAvailabilityCache()
            throw ServiceIpcException(ERR_TRANSPORT, humanizeError(ERR_TRANSPORT, io.message), io)
        }
        parseResponse(rawResp, id)
    }

    fun ping(timeoutMs: Long = PING_TIMEOUT_MS): Result<Boolean> =
        call(METHOD_PING, timeoutMs = timeoutMs).map { res ->
            res.bool("pong") && res.int("protocol") == PROTOCOL_VERSION
        }

    fun status(timeoutMs: Long = 3_000L): Result<ServiceStatus> =
        call(METHOD_STATUS, timeoutMs = timeoutMs).map { r ->
            ServiceStatus(
                service = r.str("service").ifBlank { "ASTATService" },
                version = r.str("version"),
                vpnRunning = r.bool("vpnRunning"),
                vpnPid = r.lng("vpnPid"),
                vpnControllerPort = r.int("vpnControllerPort"),
                probeRunning = r.bool("probeRunning"),
                probePid = r.lng("probePid"),
                probeControllerPort = r.int("probeControllerPort"),
                zapretRunning = r.bool("zapretRunning"),
                zapretPid = r.lng("zapretPid"),
                zapretPreset = r.str("zapretPreset"),
                ksEngaged = r.bool("ksEngaged"),
                tunAttached = r.bool("tunAttached"),
            )
        }

    fun startVpn(
        configJson: String,
        controllerPort: Int? = null,
        vkturn: VkTurnServiceParams? = null,
        timeoutMs: Long = 15_000L,
    ): Result<VpnStartResult> {
        require(configJson.isNotBlank()) { "Пустая конфигурация citrus.json" }
        val params = buildJsonObject {
            put("config", configJson)
            if (controllerPort != null && controllerPort in 1..65535) {
                put("controllerPort", controllerPort)
            }
            if (vkturn != null) {
                put("vkturn", buildJsonObject {
                    put("source", vkturn.source)
                    put("vkLink", vkturn.vkLink)
                    put("brokerUrl", vkturn.brokerUrl)
                    put("brokerKey", vkturn.brokerKey)
                    put("peer", vkturn.peer)
                    put("listen", vkturn.listen)
                    put("streams", vkturn.streams.coerceIn(1, 8))
                    put("udp", vkturn.udp)
                    put("watchdogSec", vkturn.watchdogSec.coerceAtLeast(5))
                })
            }
        }
        return call(METHOD_VPN_START, params, timeoutMs).map { r ->
            VpnStartResult(
                pid = r.lng("pid"),
                controllerPort = r.int("controllerPort"),
                vkturnPid = r.lng("vkturnPid"),
                configPath = r.str("configPath"),
            )
        }
    }

    fun stopVpn(timeoutMs: Long = 8_000L): Result<Boolean> =
        call(METHOD_VPN_STOP, timeoutMs = timeoutMs).map { it.bool("stopped") }

    fun startProbe(
        configJson: String,
        controllerPort: Int? = null,
        timeoutMs: Long = 10_000L,
    ): Result<ProbeStartResult> {
        require(configJson.isNotBlank()) { "Пустая конфигурация probe.json" }
        val params = buildJsonObject {
            put("config", configJson)
            if (controllerPort != null && controllerPort in 1..65535) {
                put("controllerPort", controllerPort)
            }
        }
        return call(METHOD_PROBE_START, params, timeoutMs).map { r ->
            ProbeStartResult(
                pid = r.lng("pid"),
                controllerPort = r.int("controllerPort"),
            )
        }
    }

    fun stopProbe(timeoutMs: Long = 5_000L): Result<Boolean> =
        call(METHOD_PROBE_STOP, timeoutMs = timeoutMs).map { it.bool("stopped") }

    fun engageKillSwitch(
        tunAlias: String = WindowsKillSwitch.DEFAULT_TUN_ALIAS,
        allowLan: Boolean = true,
        serverIps: List<String> = emptyList(),
        timeoutMs: Long = 10_000L,
    ): Result<KsEngageResult> {
        val cleanAlias = tunAlias.trim().ifEmpty { WindowsKillSwitch.DEFAULT_TUN_ALIAS }
        val normalizedIps = WindowsKillSwitch.normalizeServerIps(serverIps)
        val params = buildJsonObject {
            put("tunAlias", cleanAlias)
            put("allowLan", allowLan)
            put("serverIps", buildJsonArray {
                normalizedIps.forEach { add(JsonPrimitive(it)) }
            })
        }
        return call(METHOD_KS_ENGAGE, params, timeoutMs).map { r ->
            KsEngageResult(
                engaged = r.bool("engaged"),
                tunAttached = r.bool("tunAttached"),
            )
        }
    }

    fun disengageKillSwitch(timeoutMs: Long = 8_000L): Result<Boolean> =
        call(METHOD_KS_DISENGAGE, timeoutMs = timeoutMs).map { !it.bool("engaged") }

    fun startZapret(preset: String, timeoutMs: Long = 10_000L): Result<ZapretStartResult> {
        require(WindowsSystemBridge.isSafeZapretPresetId(preset)) {
            "Недопустимое имя профиля Zapret"
        }
        val params = buildJsonObject {
            put("preset", preset)
        }
        return call(METHOD_ZAPRET_START, params, timeoutMs).map { r ->
            ZapretStartResult(
                pid = r.lng("pid"),
                preset = r.str("preset").ifBlank { preset },
            )
        }
    }

    fun stopZapret(timeoutMs: Long = 8_000L): Result<Boolean> =
        call(METHOD_ZAPRET_STOP, timeoutMs = timeoutMs).map { it.bool("stopped") }

    /**
     * Real Windows Named Pipe transport (`\\.\pipe\ASTATService`) with bounded retry on
     * transient pipe busy (`ERROR_PIPE_BUSY`) and hard future timeout abort.
     */
    private class NamedPipeTransport(private val pipePath: String) : ServicePipeTransport {
        override fun exchange(requestLine: String, timeoutMs: Long): String {
            val reqBytes = (requestLine + "\n").toByteArray(StandardCharsets.UTF_8)
            if (reqBytes.size > MAX_MESSAGE_BYTES) {
                throw IllegalArgumentException("IPC request exceeds $MAX_MESSAGE_BYTES bytes")
            }
            val pipeRef = AtomicReference<RandomAccessFile?>(null)
            val future = pipeExecutor.submit<String> {
                val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(minOf(timeoutMs, 1500L))
                var pipe: RandomAccessFile? = null
                while (pipe == null) {
                    try {
                        pipe = RandomAccessFile(pipePath, "rw")
                    } catch (io: IOException) {
                        val msg = io.message.orEmpty()
                        val busy = msg.contains("231") || msg.contains("busy", ignoreCase = true) || msg.contains("занят", ignoreCase = true)
                        if (!busy || System.nanoTime() >= deadlineNs) {
                            throw io
                        }
                        Thread.sleep(40L)
                    }
                }
                pipeRef.set(pipe)
                try {
                    pipe.write(reqBytes)
                    val out = java.io.ByteArrayOutputStream(256)
                    var total = 0
                    val buf = ByteArray(1)
                    while (true) {
                        val n = pipe.read(buf)
                        if (n < 0) break
                        val b = buf[0]
                        if (b == '\n'.code.toByte()) break
                        if (b == '\r'.code.toByte()) continue
                        total++
                        if (total > MAX_MESSAGE_BYTES) {
                            throw IOException("ASTATService response exceeds $MAX_MESSAGE_BYTES bytes")
                        }
                        out.write(b.toInt())
                    }
                    out.toString(StandardCharsets.UTF_8)
                } finally {
                    pipeRef.compareAndSet(pipe, null)
                    runCatching { pipe.close() }
                }
            }
            return try {
                future.get(timeoutMs, TimeUnit.MILLISECONDS)
            } catch (te: TimeoutException) {
                runCatching { pipeRef.getAndSet(null)?.close() }
                future.cancel(true)
                throw te
            } catch (ee: java.util.concurrent.ExecutionException) {
                val cause = ee.cause
                if (cause is IOException) throw cause
                throw IOException(cause?.message ?: "Named pipe IPC failure", cause)
            }
        }
    }
}
