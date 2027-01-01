package app.astat.liquid.core

import app.astat.liquid.model.RoutingMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ProxySelector
import java.net.Socket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.time.Duration
import java.util.Locale
import kotlin.coroutines.coroutineContext
import kotlin.math.abs
import kotlin.math.roundToInt

enum class PulseStage {
    IDLE,
    RUNNING_SAMPLE,
    COMPLETED,
    ERROR,
}

data class ServiceCheck(
    val id: String,
    val label: String,
    val category: String,
    val reachable: Boolean,
    val latencyMs: Int?,
    val detail: String,
)

data class ExitIpInfo(
    val ip: String,
    val countryCode: String?,
    val isp: String?,
    val checkedAtEpochSec: Long,
)

data class LeakAuditResult(
    val ipv4: String?,
    val ipv6: String?,
    val stunIps: List<String>,
    val hasLeak: Boolean,
    val dnsLeakWarning: Boolean,
    val services: List<ServiceCheck>,
    val checkedAtEpochSec: Long,
)

data class PulseSample(
    val timestampEpoch: Long,
    val modeLabel: String,
    val countryCode: String?,
    val isp: String?,
    val isRu: Boolean,
    val pingMs: Int?,
    val jitterMs: Int?,
    val packetLossPct: Int,
    val downloadMbps: Double?,
    val uploadMbps: Double?,
    val services: List<ServiceCheck>,
)

data class PulseVerdict(
    val score: Double,
    val grade: String,
    val headline: String,
    val summary: String,
    val findings: List<String>,
    val leakAudit: LeakAuditResult? = null,
    val anonymizedReport: String,
)

data class PulseUiState(
    val stage: PulseStage = PulseStage.IDLE,
    val progressPct: Int = 0,
    val currentStep: String = "",
    val errorMessage: String? = null,
    val sample: PulseSample? = null,
    val verdict: PulseVerdict? = null,
)

/**
 * Clean-room Windows Pulse diagnostic & RFC 5389 STUN leak audit engine.
 * Security:
 * - Every outbound HTTPS URL is SSRF-validated via [SubscriptionParser.validateSubscriptionUri].
 * - `followRedirects = NEVER`, bounded bodies (<= 64 KiB JSON, <= 1 MiB upload, time-boxed download).
 * - Routes HTTP probes strictly through active local loopback proxy when connected.
 * - Redacts public IPs and secrets from anonymized diagnostic reports.
 */
object PulseEngine {
    const val STUN_MAGIC_COOKIE = 0x2112A442
    private const val MAX_JSON_BODY_BYTES = 64 * 1024
    private const val MAX_DOWNLOAD_BYTES = 16L * 1024L * 1024L
    private const val UPLOAD_BYTES = 512 * 1024
    private val stunRandom = SecureRandom()

    private val directClient: HttpClient by lazy {
        HttpClient.newBuilder()
            .connectTimeout(Duration.ofMillis(2000))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build()
    }

    @Volatile
    private var cachedProxyClient: Pair<Int, HttpClient>? = null

    private fun clientFor(proxyPort: Int?): HttpClient {
        if (proxyPort == null || proxyPort !in 1..65535) return directClient
        val existing = cachedProxyClient
        if (existing != null && existing.first == proxyPort) return existing.second
        val created = HttpClient.newBuilder()
            .connectTimeout(Duration.ofMillis(2500))
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(ProxySelector.of(InetSocketAddress("127.0.0.1", proxyPort)))
            .build()
        cachedProxyClient = proxyPort to created
        return created
    }

    private fun validateProbeUri(url: String, useProxy: Boolean): URI =
        SubscriptionParser.validateSubscriptionUri(url, allowInsecureHttp = false, skipDnsLookup = useProxy)

    private fun readStreamCapped(stream: java.io.InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream(minOf(8192, maxBytes))
        val buf = ByteArray(4096)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n <= 0) break
            val remain = maxBytes - total
            if (remain <= 0) break
            out.write(buf, 0, minOf(n, remain))
            total += minOf(n, remain)
        }
        return out.toString(StandardCharsets.UTF_8)
    }

    internal fun isReachableHttpCode(code: Int): Boolean =
        code in 200..399 || code == 401 || code == 405 || code == 429

    internal fun maskIp(ip: String?): String {
        val raw = ip?.trim().orEmpty()
        if (raw.isEmpty()) return "—"
        return if (raw.contains(':')) {
            val prefix = raw.substringBefore(':').ifEmpty { "****" }
            "$prefix:••••:••••"
        } else {
            val parts = raw.split('.')
            if (parts.size == 4) "${parts[0]}.•••.•••.${parts[3]}" else "•••.•••.•••.•••"
        }
    }

    internal fun redactPublicIps(text: String): String {
        val ipv4 = Regex("""\b(?:\d{1,3}\.){3}\d{1,3}\b""")
        val ipv6 = Regex("""\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}\b""")
        return CitrusConfigBuilder.redactSensitive(text)
            .replace(ipv4) { m -> if (m.value == "127.0.0.1") m.value else "[IP]" }
            .replace(ipv6) { m -> if (m.value == "::1") m.value else "[IPv6]" }
    }

    /** Builds a raw 20-byte RFC 5389 STUN Binding Request. */
    internal fun buildStunBindingRequest(txId: ByteArray = ByteArray(12).also(stunRandom::nextBytes)): ByteArray {
        require(txId.size == 12) { "STUN transaction ID must be 12 bytes" }
        val packet = ByteArray(20)
        packet[0] = 0x00
        packet[1] = 0x01
        packet[2] = 0x00
        packet[3] = 0x00
        packet[4] = 0x21
        packet[5] = 0x12
        packet[6] = 0xA4.toByte()
        packet[7] = 0x42
        System.arraycopy(txId, 0, packet, 8, 12)
        return packet
    }

    /** Parses XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001) from a STUN Binding Response. */
    internal fun parseStunMappedAddress(packet: ByteArray, length: Int, txId: ByteArray): String? {
        if (length < 20 || txId.size != 12) return null
        val msgType = ((packet[0].toInt() and 0xFF) shl 8) or (packet[1].toInt() and 0xFF)
        if (msgType != 0x0101) return null
        val msgLen = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        if (20 + msgLen > length) return null
        val cookie = ((packet[4].toInt() and 0xFF) shl 24) or
            ((packet[5].toInt() and 0xFF) shl 16) or
            ((packet[6].toInt() and 0xFF) shl 8) or
            (packet[7].toInt() and 0xFF)
        if (cookie != STUN_MAGIC_COOKIE) return null
        for (i in 0 until 12) {
            if (packet[8 + i] != txId[i]) return null
        }

        val end = 20 + msgLen
        var pos = 20
        var fallbackAddr: String? = null
        while (pos + 4 <= end) {
            val attrType = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val attrLen = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + attrLen > end) break
            if ((attrType == 0x0020 || attrType == 0x0001) && attrLen >= 8) {
                val family = packet[pos + 1].toInt() and 0xFF
                val xor = attrType == 0x0020
                val addr = when (family) {
                    0x01 -> {
                        val raw = ByteArray(4) { idx ->
                            val b = packet[pos + 4 + idx].toInt() and 0xFF
                            if (xor) (b xor (packet[4 + idx].toInt() and 0xFF)).toByte() else b.toByte()
                        }
                        runCatching { InetAddress.getByAddress(raw).hostAddress }.getOrNull()
                    }
                    0x02 -> if (attrLen >= 20) {
                        val mask = ByteArray(16).also { m ->
                            System.arraycopy(packet, 4, m, 0, 4)
                            System.arraycopy(txId, 0, m, 4, 12)
                        }
                        val raw = ByteArray(16) { idx ->
                            val b = packet[pos + 4 + idx].toInt() and 0xFF
                            if (xor) (b xor (mask[idx].toInt() and 0xFF)).toByte() else b.toByte()
                        }
                        runCatching { InetAddress.getByAddress(raw).hostAddress }.getOrNull()
                    } else null
                    else -> null
                }
                if (addr != null) {
                    if (xor) return addr
                    if (fallbackAddr == null) fallbackAddr = addr
                }
            }
            pos += (attrLen + 3) and 3.inv()
        }
        return fallbackAddr
    }

    private fun queryStunServer(host: String, port: Int, timeoutMs: Int = 2000): String? = runCatching {
        val txId = ByteArray(12).also(stunRandom::nextBytes)
        val reqBytes = buildStunBindingRequest(txId)
        val address = InetAddress.getByName(host)
        if (SubscriptionParser.isDisallowedSsrfAddress(address)) return@runCatching null
        DatagramSocket().use { socket ->
            socket.soTimeout = timeoutMs
            socket.send(DatagramPacket(reqBytes, reqBytes.size, address, port))
            val recvBuf = ByteArray(512)
            val resp = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(resp)
            parseStunMappedAddress(resp.data, resp.length, txId)
        }
    }.getOrNull()

    suspend fun fetchExitIpInfo(proxyPort: Int?): ExitIpInfo? = withContext(Dispatchers.IO) {
        val useProxy = proxyPort != null && proxyPort in 1..65535
        val client = clientFor(proxyPort)
        val candidates = listOf(
            "https://ipwho.is/",
            "https://api.ip.sb/geoip",
        )
        for (url in candidates) {
            try {
                val uri = validateProbeUri(url, useProxy)
                val req = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(4))
                    .header("User-Agent", "ASTAT/${CitrusCoreEngine.APP_VERSION} (Windows)")
                    .GET()
                    .build()
                val resp = client.send(req, HttpResponse.BodyHandlers.ofInputStream())
                val body = resp.body().use { s ->
                    if (resp.statusCode() in 200..299) readStreamCapped(s, MAX_JSON_BODY_BYTES) else ""
                }
                if (body.isNotEmpty()) {
                    val obj = SubscriptionParser.json.parseToJsonElement(body).jsonObject
                    val ip = (obj["ip"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
                    if (ip.isNotEmpty()) {
                        val cc = (obj["country_code"] as? JsonPrimitive)?.contentOrNull?.trim()?.uppercase(Locale.ROOT)?.ifBlank { null }
                        val conn = obj["connection"] as? JsonObject
                        val isp = ((conn?.get("isp") as? JsonPrimitive)?.contentOrNull
                            ?: (obj["isp"] as? JsonPrimitive)?.contentOrNull
                            ?: (obj["organization"] as? JsonPrimitive)?.contentOrNull)
                            ?.trim()
                            ?.ifBlank { null }
                            ?.let(::redactPublicIps)
                        return@withContext ExitIpInfo(
                            ip = ip,
                            countryCode = cc,
                            isp = isp,
                            checkedAtEpochSec = System.currentTimeMillis() / 1000L,
                        )
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
            }
        }
        null
    }

    private suspend fun fetchIpFromEndpoint(url: String, proxyPort: Int?): String? {
        val useProxy = proxyPort != null && proxyPort in 1..65535
        return try {
            val uri = validateProbeUri(url, useProxy)
            val req = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(3))
                .header("User-Agent", "ASTAT/${CitrusCoreEngine.APP_VERSION} (Windows)")
                .GET()
                .build()
            val resp = clientFor(proxyPort).send(req, HttpResponse.BodyHandlers.ofInputStream())
            val body = resp.body().use { s ->
                if (resp.statusCode() in 200..299) readStreamCapped(s, MAX_JSON_BODY_BYTES) else ""
            }
            if (body.isEmpty()) return null
            val obj = SubscriptionParser.json.parseToJsonElement(body).jsonObject
            (obj["ip"] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            null
        }
    }

    private suspend fun checkHttpService(id: String, label: String, category: String, url: String, proxyPort: Int?): ServiceCheck {
        val useProxy = proxyPort != null && proxyPort in 1..65535
        val start = System.nanoTime()
        return try {
            val uri = validateProbeUri(url, useProxy)
            val req = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofMillis(2600))
                .header("User-Agent", "ASTAT/${CitrusCoreEngine.APP_VERSION} (Windows)")
                .GET()
                .build()
            val resp = clientFor(proxyPort).send(req, HttpResponse.BodyHandlers.discarding())
            val code = resp.statusCode()
            val ok = isReachableHttpCode(code)
            val ms = ((System.nanoTime() - start) / 1_000_000L).toInt().coerceAtLeast(1)
            ServiceCheck(id, label, category, ok, if (ok) ms else null, "HTTP $code")
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            ServiceCheck(id, label, category, false, null, "Недоступно")
        }
    }

    private suspend fun checkTelegram(proxyPort: Int?): ServiceCheck {
        val web = checkHttpService("telegram", "Telegram", "global", "https://core.telegram.org/", proxyPort)
        if (web.reachable || proxyPort != null) return web
        coroutineContext.ensureActive()
        val start = System.nanoTime()
        val ok = runCatching {
            Socket().use { s -> s.connect(InetSocketAddress("149.154.167.50", 443), 1500) }
            true
        }.getOrDefault(false)
        return if (ok) {
            val ms = ((System.nanoTime() - start) / 1_000_000L).toInt().coerceAtLeast(1)
            ServiceCheck("telegram", "Telegram", "global", true, ms, "DC2 TCP ok")
        } else {
            web
        }
    }

    private suspend fun checkAllServices(proxyPort: Int?): List<ServiceCheck> = coroutineScope {
        listOf(
            async(Dispatchers.IO) { checkHttpService("gosuslugi", "Госуслуги", "ru", "https://esia.gosuslugi.ru/", proxyPort) },
            async(Dispatchers.IO) { checkHttpService("yandex", "Яндекс", "ru", "https://ya.ru/generate_204", proxyPort) },
            async(Dispatchers.IO) { checkHttpService("vk", "VK", "ru", "https://vk.com/", proxyPort) },
            async(Dispatchers.IO) { checkHttpService("youtube", "YouTube", "global", "https://www.youtube.com/generate_204", proxyPort) },
            async(Dispatchers.IO) { checkHttpService("discord", "Discord", "global", "https://discord.com/api/v10/gateway", proxyPort) },
            async(Dispatchers.IO) { checkHttpService("github", "GitHub", "global", "https://api.github.com/", proxyPort) },
            async(Dispatchers.IO) { checkTelegram(proxyPort) },
        ).awaitAll()
    }

    private suspend fun measurePingJitterLoss(proxyPort: Int?): Triple<Int?, Int?, Int> {
        val useProxy = proxyPort != null && proxyPort in 1..65535
        val client = clientFor(proxyPort)
        val uri = validateProbeUri("https://cp.cloudflare.com/generate_204", useProxy)
        val samples = mutableListOf<Int>()
        var losses = 0
        val probes = 5

        // Warm-up handshake
        runCatching {
            val warm = HttpRequest.newBuilder(uri).timeout(Duration.ofMillis(2500))
                .method("HEAD", HttpRequest.BodyPublishers.noBody()).build()
            client.send(warm, HttpResponse.BodyHandlers.discarding())
        }

        for (i in 0 until probes) {
            coroutineContext.ensureActive()
            val start = System.nanoTime()
            val ok = try {
                val req = HttpRequest.newBuilder(uri).timeout(Duration.ofMillis(2500))
                    .method("HEAD", HttpRequest.BodyPublishers.noBody()).build()
                val code = client.send(req, HttpResponse.BodyHandlers.discarding()).statusCode()
                code in 200..399 || code == 405
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                false
            }
            if (ok) {
                samples += ((System.nanoTime() - start) / 1_000_000L).toInt().coerceAtLeast(1)
            } else {
                losses++
            }
            if (i + 1 < probes) delay(60L)
        }
        val lossPct = (losses * 100) / probes
        if (samples.isEmpty()) return Triple(null, null, lossPct)
        val avg = (samples.sum().toDouble() / samples.size).roundToInt()
        val jitter = if (samples.size >= 2) {
            var diffs = 0
            for (i in 0 until samples.size - 1) diffs += abs(samples[i] - samples[i + 1])
            diffs / (samples.size - 1)
        } else 0
        return Triple(avg, jitter, lossPct)
    }

    private suspend fun measureDownloadMbps(proxyPort: Int?): Double? = withContext(Dispatchers.IO) {
        val useProxy = proxyPort != null && proxyPort in 1..65535
        val client = clientFor(proxyPort)
        val uri = runCatching { validateProbeUri("https://speed.cloudflare.com/__down?bytes=5000000", useProxy) }.getOrNull() ?: return@withContext null
        val start = System.nanoTime()
        val deadline = start + 2_600_000_000L
        val total = try {
            val req = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(4))
                .header("User-Agent", "ASTAT/${CitrusCoreEngine.APP_VERSION} (Windows)")
                .GET()
                .build()
            val resp = client.send(req, HttpResponse.BodyHandlers.ofInputStream())
            resp.body().use { stream ->
                if (resp.statusCode() !in 200..299) return@use 0L
                val buf = ByteArray(32 * 1024)
                var sum = 0L
                while (System.nanoTime() < deadline && sum < MAX_DOWNLOAD_BYTES) {
                    coroutineContext.ensureActive()
                    val n = stream.read(buf)
                    if (n <= 0) break
                    sum += n
                }
                sum
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            0L
        }
        if (total < 16_384L) return@withContext null
        val secs = ((System.nanoTime() - start) / 1_000_000_000.0).coerceAtLeast(0.10)
        ((total * 8.0) / (secs * 1_000_000.0) * 10.0).roundToInt() / 10.0
    }

    private suspend fun measureUploadMbps(proxyPort: Int?): Double? = withContext(Dispatchers.IO) {
        val useProxy = proxyPort != null && proxyPort in 1..65535
        val client = clientFor(proxyPort)
        val uri = runCatching { validateProbeUri("https://speed.cloudflare.com/__up", useProxy) }.getOrNull() ?: return@withContext null
        // Non-zero pseudo-random payload (avoids transparent compression distortion)
        val payload = ByteArray(UPLOAD_BYTES)
        stunRandom.nextBytes(payload)
        val start = System.nanoTime()
        val ok = try {
            val req = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(4))
                .header("Content-Type", "application/octet-stream")
                .header("User-Agent", "ASTAT/${CitrusCoreEngine.APP_VERSION} (Windows)")
                .POST(HttpRequest.BodyPublishers.ofByteArray(payload))
                .build()
            client.send(req, HttpResponse.BodyHandlers.discarding()).statusCode() in 200..299
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            false
        }
        if (!ok) return@withContext null
        val secs = ((System.nanoTime() - start) / 1_000_000_000.0).coerceAtLeast(0.08)
        ((payload.size * 8.0) / (secs * 1_000_000.0) * 10.0).roundToInt() / 10.0
    }

    suspend fun runFullDiagnostic(
        modeLabel: String,
        isConnected: Boolean,
        isTunMode: Boolean,
        proxyPort: Int?,
        routingMode: RoutingMode,
        onProgress: (Int, String) -> Unit,
    ): Pair<PulseSample, PulseVerdict> = withContext(Dispatchers.IO) {
        onProgress(15, "Определение Exit IP и региона…")
        val exitInfo = fetchExitIpInfo(if (isConnected) proxyPort else null)

        onProgress(35, "Проверка STUN / IPv6 утечек…")
        val ipv4Def = async { exitInfo?.ip ?: fetchIpFromEndpoint("https://api.ipify.org?format=json", if (isConnected) proxyPort else null) }
        val ipv6Def = async { fetchIpFromEndpoint("https://api6.ipify.org?format=json", if (isConnected) proxyPort else null) }
        val stunCfDef = async { if (!isConnected || isTunMode) queryStunServer("stun.cloudflare.com", 3478) else null }
        val stunGDef = async { if (!isConnected || isTunMode) queryStunServer("stun.l.google.com", 19302) else null }

        onProgress(55, "Замер пинга, джиттера и потерь…")
        val (pingMs, jitterMs, lossPct) = measurePingJitterLoss(if (isConnected) proxyPort else null)

        onProgress(72, "Замер скорости канала…")
        val downMbps = measureDownloadMbps(if (isConnected) proxyPort else null)
        val upMbps = measureUploadMbps(if (isConnected) proxyPort else null)

        onProgress(88, "Проверка сервисов РФ и Global…")
        val services = checkAllServices(if (isConnected) proxyPort else null)

        val ipv4 = ipv4Def.await()
        val ipv6 = ipv6Def.await()
        val stunIps = listOfNotNull(stunCfDef.await(), stunGDef.await()).distinct()
        val knownEgress = setOfNotNull(ipv4, ipv6)
        val hasLeak = isConnected && isTunMode && knownEgress.isNotEmpty() && stunIps.any { it !in knownEgress }
        val dnsLeakWarning = isConnected && isTunMode && ((ipv4 == null && stunIps.isNotEmpty()) || (ipv4 != null && stunIps.isEmpty()))
        val leakAudit = LeakAuditResult(
            ipv4 = ipv4,
            ipv6 = ipv6,
            stunIps = stunIps,
            hasLeak = hasLeak,
            dnsLeakWarning = dnsLeakWarning,
            services = services,
            checkedAtEpochSec = System.currentTimeMillis() / 1000L,
        )

        val sample = PulseSample(
            timestampEpoch = System.currentTimeMillis() / 1000L,
            modeLabel = modeLabel,
            countryCode = exitInfo?.countryCode,
            isp = exitInfo?.isp,
            isRu = exitInfo?.countryCode == "RU",
            pingMs = pingMs,
            jitterMs = jitterMs,
            packetLossPct = lossPct,
            downloadMbps = downMbps,
            uploadMbps = upMbps,
            services = services,
        )

        onProgress(98, "Формирование отчёта…")
        val verdict = computeVerdict(sample, leakAudit, routingMode)
        sample to verdict
    }

    internal fun computeVerdict(
        sample: PulseSample,
        leakAudit: LeakAuditResult,
        routingMode: RoutingMode,
    ): PulseVerdict {
        val globalTotal = sample.services.count { it.category == "global" }
        val globalOk = sample.services.count { it.category == "global" && it.reachable }
        val ruTotal = sample.services.count { it.category == "ru" }
        val ruOk = sample.services.count { it.category == "ru" && it.reachable }

        val unlockScore = if (globalTotal > 0) 4.0 * (globalOk.toDouble() / globalTotal) else 4.0
        val speedScore = when {
            sample.downloadMbps != null -> (sample.downloadMbps / 25.0).coerceIn(0.25, 1.0) * 2.5
            else -> 1.0
        }
        var latencyScore = 2.0
        val ping = sample.pingMs
        if (ping == null) latencyScore -= 1.0
        else if (ping > 140) latencyScore -= ((ping - 140) / 180.0).coerceAtMost(0.8)
        if ((sample.jitterMs ?: 0) > 35) latencyScore -= 0.4
        if (sample.packetLossPct > 0) latencyScore -= (sample.packetLossPct / 40.0).coerceAtMost(0.8)
        latencyScore = latencyScore.coerceIn(0.0, 2.0)

        val leakPenalty = if (leakAudit.hasLeak) 1.5 else if (leakAudit.dnsLeakWarning) 0.5 else 0.0
        val ruScore = if (routingMode == RoutingMode.AllExceptRu && ruTotal > 0) {
            1.5 * (ruOk.toDouble() / ruTotal)
        } else 1.5

        val score = ((unlockScore + speedScore + latencyScore + ruScore - leakPenalty).coerceIn(0.0, 10.0) * 10.0).roundToInt() / 10.0
        val grade = when {
            score >= 8.5 -> "Отлично"
            score >= 6.8 -> "Хорошо"
            score >= 4.5 -> "Средне"
            else -> "Требует настройки"
        }

        val findings = mutableListOf<String>()
        if (leakAudit.hasLeak) findings += "Обнаружено расхождение STUN UDP и внешнего IP — возможна утечка."
        else if (leakAudit.dnsLeakWarning) findings += "Внимание: STUN/IP ответ неполный — проверьте Kill Switch и DNS."
        else findings += "Утечек STUN/IP не выявлено."
        if (globalTotal > 0 && globalOk == globalTotal) findings += "Все $globalTotal глобальных сервиса доступны."
        else {
            val blocked = sample.services.filter { it.category == "global" && !it.reachable }.map { it.label }
            if (blocked.isNotEmpty()) findings += "Недоступны: ${blocked.joinToString(", ")}."
        }
        if (sample.packetLossPct > 0) findings += "Потери пакетов: ${sample.packetLossPct}%."

        val headline = when {
            leakAudit.hasLeak -> "Внимание: возможна утечка STUN"
            score >= 8.5 -> "Канал работает отлично"
            score >= 6.8 -> "Маршрут стабилен"
            else -> "Есть проблемы с откликом или доступом"
        }
        val summary = String.format(
            Locale.US,
            "%s (%.1f/10): Global %d/%d · RU %d/%d · %s мс · джиттер %s мс",
            grade, score, globalOk, globalTotal, ruOk, ruTotal,
            sample.pingMs?.toString() ?: "—",
            sample.jitterMs?.toString() ?: "—",
        )
        val rawReport = buildString {
            appendLine("ASTAT Pulse v${CitrusCoreEngine.APP_VERSION} (${CitrusCoreEngine.APP_CODENAME}) — Обезличенный отчёт")
            appendLine(String.format(Locale.US, "Оценка: %.1f/10 (%s)", score, grade))
            appendLine("Режим: ${sample.modeLabel} | Регион выхода: ${sample.countryCode ?: "—"}")
            appendLine("Download: ${sample.downloadMbps ?: "—"} Mbps | Upload: ${sample.uploadMbps ?: "—"} Mbps | Ping: ${sample.pingMs ?: "—"} ms | Jitter: ${sample.jitterMs ?: "—"} ms | Loss: ${sample.packetLossPct}%")
            appendLine("STUN leak: ${if (leakAudit.hasLeak) "YES" else "NO"} | DNS warning: ${if (leakAudit.dnsLeakWarning) "YES" else "NO"}")
            appendLine("Сервисы: " + sample.services.joinToString(" | ") { s -> if (s.reachable) "${s.label}: OK (${s.latencyMs ?: 0} ms)" else "${s.label}: ${s.detail}" })
            findings.forEach { appendLine("- $it") }
        }.trim()

        return PulseVerdict(
            score = score,
            grade = grade,
            headline = headline,
            summary = summary,
            findings = findings,
            leakAudit = leakAudit,
            anonymizedReport = redactPublicIps(rawReport),
        )
    }
}
