package app.astat.liquid.core

import app.astat.liquid.model.CustomRule
import app.astat.liquid.model.RuleAction
import app.astat.liquid.model.RuleKind
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.Subscription
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ProxySelector
import java.net.URI
import java.net.URLDecoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale

data class SubscriptionFetchOutput(
    val nodes: List<ServerNode>,
    val title: String?,
    val usedBytes: Long?,
    val totalBytes: Long?,
    val expireTs: Long?,
    val updateIntervalHours: Int? = null,
)

@Serializable
data class PersistedAppData(
    val subscriptions: List<PersistedSubscription> = emptyList(),
    val nodes: List<PersistedNode> = emptyList(),
    val selectedNodeId: String = "",
    val favoriteIds: List<String> = emptyList(),
    val rules: List<PersistedRule> = emptyList(),
    val connectionMode: String = "SystemProxy",
    val routingMode: String = "AllExceptRu",
    val dnsPreset: String = "Cloudflare",
    val fakeIpEnabled: Boolean = true,
    val tunStack: String = "Mixed",
    val killSwitchEnabled: Boolean = false,
    val adblockEnabled: Boolean = true,
    val rejectInsecureTls: Boolean = true,
    val allowInsecureHttpSubscriptions: Boolean = false,
    val autoUpdateSubscriptions: Boolean = true,
    val fingerprint: String = "Chrome",
    val autoConnectOnStart: Boolean = false,
    val autoFastestEnabled: Boolean = true,
    val autoGoal: String = "Fastest",
    val manualNodePinned: Boolean = false,
    val allowLanInKillSwitch: Boolean = true,
    val fixedMixedPort: Int = 0,
    val allowLanEnabled: Boolean = false,
    val lanPort: Int = 0,
    val lanPassword: String = "",
    val customDohUrl: String = "",
    val fragmentEnabled: Boolean = false,
    val singMuxEnabled: Boolean = false,
    val transferCheckEnabled: Boolean = false,
    val zapretEnabled: Boolean = false,
    val selectedZapretPreset: String = "",
    val backdropPreset: String = "astat",
    val backdropShape: String = "rings",
    val backdropHueShiftDeg: Float = 0f,
    val backdropIntensity: Float = 0.96f,
    val fluteStrength: Float = 0.88f,
    val graphicsMode: String = "Auto",
    val importedFromRemontyash: Boolean = false,
)

@Serializable
data class PersistedSubscription(
    val id: String,
    val name: String,
    val url: String = "",
    val updatedLabel: String = "—",
    val nodeCount: Int = 0,
    val usedGb: Float = 0f,
    val totalGb: Float = 0f,
    val expireLabel: String = "—",
    val lastUpdatedEpochMs: Long = 0L,
    val updateIntervalHours: Int = 6,
)

@Serializable
data class PersistedNode(
    val id: String,
    val code: String,
    val countryCode: String,
    val city: String,
    val country: String,
    val protocolKind: String,
    val protocolLabel: String,
    val transport: String,
    val security: String,
    val sni: String,
    val endpoint: String,
    val server: String,
    val port: Int,
    val basePingMs: Int,
    val subscriptionId: String,
    val credential: String = "",
    val flow: String? = null,
    val tls: Boolean = true,
    val alpn: List<String> = emptyList(),
    val fingerprint: String? = null,
    val skipCertVerify: Boolean = false,
    val insecure: Boolean = false,
    val pinSha256: String? = null,
    val mport: String? = null,
    val upMbps: Int? = null,
    val downMbps: Int? = null,
    val obfsKind: String? = null,
    val obfsPassword: String = "",
    val obfsStrict: Boolean? = null,
    val backupPorts: String? = null,
    val congestionController: String? = null,
    val obfsMinPacketSize: Int? = null,
    val obfsMaxPacketSize: Int? = null,
    val realityPublicKey: String? = null,
    val realityShortId: String = "",
    val network: String = "tcp",
    val transportPath: String? = null,
    val transportHost: String? = null,
    val transportMode: String? = null,
    val serviceName: String? = null,
    val cipher: String? = null,
    val turnSource: String? = null,
    val turnLink: String? = null,
    val turnStreams: Int? = null,
    val turnTransport: String? = null,
    val turnMtu: Int? = null,
    val turnWatchdogSec: Int? = null,
    val turnInner: String? = null,
    val turnIp: String? = null,
    val turnBrokerUrl: String? = null,
    val turnBrokerKey: String? = null,
    val rawUri: String? = null,
    val rawProxyJson: String? = null,
    val extraParamsJson: String? = null,
)

@Serializable
data class PersistedRule(
    val id: String,
    val kind: String,
    val value: String,
    val action: String,
    val enabled: Boolean = true,
)

object SubscriptionParser {
    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = true
    }

    private const val MAX_SUBSCRIPTION_BYTES = 8 * 1024 * 1024
    private const val MAX_STATE_BYTES = 8L * 1024L * 1024L
    private const val MAX_REDIRECTS = 5
    private const val MAX_NODES = 2000
    private const val MAX_YAML_LINES = 50_000
    private const val MAX_YAML_KEYS = 64
    private const val MAX_YAML_LIST_ITEMS = 128
    private const val MAX_FLOW_DEPTH = 8
    private const val MAX_URI_LINE_LEN = 8192
    private const val MAX_QUERY_PARAMS = 64
    private val base64AlphabetRegex = Regex("""^[A-Za-z0-9+/\-_=\s]+$""")
    private val ipv4CanonicalRegex = Regex("""^(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})$""")
    private val ipv4NonCanonicalRegex = Regex("""^(?:\d+|0x[0-9a-fA-F]+|0[0-7]+)(?:\.(?:\d+|0x[0-9a-fA-F]+|0[0-7]+)){0,3}$""")

    private val httpClient: HttpClient by lazy {
        HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(12))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build()
    }

    @Volatile
    private var cachedProxyClient: Pair<Int, HttpClient>? = null

    internal const val DEFAULT_UPDATE_INTERVAL_HOURS = 6
    internal const val MIN_UPDATE_INTERVAL_HOURS = 1
    internal const val MAX_UPDATE_INTERVAL_HOURS = 24

    private fun clientForProxy(proxyPort: Int?): HttpClient {
        if (proxyPort == null || proxyPort !in 1..65535) return httpClient
        val existing = cachedProxyClient
        if (existing != null && existing.first == proxyPort) return existing.second
        val created = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(12))
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(ProxySelector.of(InetSocketAddress("127.0.0.1", proxyPort)))
            .build()
        cachedProxyClient = proxyPort to created
        return created
    }

    internal fun parseProfileUpdateIntervalHours(raw: String?): Int? {
        val parsed = raw?.trim()?.toIntOrNull() ?: return null
        if (parsed <= 0) return null
        return parsed.coerceIn(MIN_UPDATE_INTERVAL_HOURS, MAX_UPDATE_INTERVAL_HOURS)
    }

    internal fun isSubscriptionDueForUpdate(sub: Subscription, nowEpochMs: Long): Boolean {
        if (sub.url.isBlank() || sub.isUpdating) return false
        val hours = sub.updateIntervalHours.coerceIn(MIN_UPDATE_INTERVAL_HOURS, MAX_UPDATE_INTERVAL_HOURS)
        val intervalMs = hours.toLong() * 3_600_000L
        return sub.lastUpdatedEpochMs <= 0L || (nowEpochMs - sub.lastUpdatedEpochMs) >= intervalMs
    }

    private val dateFmt = DateTimeFormatter.ofPattern("dd.MM.yyyy").withZone(ZoneId.systemDefault())
    private val timeFmt = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault())

    private val countryMap = mapOf(
        "NL" to "Нидерланды", "DE" to "Германия", "FI" to "Финляндия", "GB" to "Великобритания",
        "UK" to "Великобритания", "PL" to "Польша", "SE" to "Швеция", "CH" to "Швейцария",
        "FR" to "Франция", "US" to "США", "JP" to "Япония", "SG" to "Сингапур", "TR" to "Турция",
        "KZ" to "Казахстан", "RU" to "Россия", "AT" to "Австрия", "CZ" to "Чехия", "EE" to "Эстония",
        "LV" to "Латвия", "LT" to "Литва", "NO" to "Норвегия", "IT" to "Италия", "ES" to "Испания",
        "CA" to "Канада", "HK" to "Гонконг", "KR" to "Корея", "UA" to "Украина", "MD" to "Молдова",
    )

    private val cityHints = listOf(
        "amsterdam" to "NL", "frankfurt" to "DE", "berlin" to "DE", "munich" to "DE",
        "helsinki" to "FI", "london" to "GB", "warsaw" to "PL", "stockholm" to "SE",
        "zurich" to "CH", "paris" to "FR", "tokyo" to "JP", "singapore" to "SG",
        "istanbul" to "TR", "almaty" to "KZ", "astana" to "KZ", "moscow" to "RU",
        "spb" to "RU", "vienna" to "AT", "prague" to "CZ", "tallinn" to "EE",
        "riga" to "LV", "vilnius" to "LT", "oslo" to "NO", "milan" to "IT",
        "madrid" to "ES", "new york" to "US", "dallas" to "US", "miami" to "US",
        "амстердам" to "NL", "франкфурт" to "DE", "хельсинки" to "FI", "лондон" to "GB",
        "варшава" to "PL", "стокгольм" to "SE", "цюрих" to "CH", "алматы" to "KZ",
        "стамбул" to "TR", "москва" to "RU", "токио" to "JP", "сингапур" to "SG",
    )

    fun stableId(seed: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(seed.toByteArray(StandardCharsets.UTF_8))
        return digest.take(8).joinToString("") { "%02x".format(it) }
    }

    fun isValidServerHost(raw: String): Boolean {
        val s = raw.trim().trim('[', ']')
        if (s.isEmpty() || s.length > 253) return false
        if (s.contains("..")) return false
        if (s.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it in charArrayOf('/', '\\', '?', '#', '@', ',') }) return false
        return s.all { it.isLetterOrDigit() || it in charArrayOf('.', '-', ':', '_') }
    }

    private fun isNonCanonicalIpv4Literal(host: String): Boolean {
        if (host.contains(':')) return false
        if (!ipv4NonCanonicalRegex.matches(host)) return false
        if (!ipv4CanonicalRegex.matches(host)) return true
        val octets = host.split('.').map { it.toIntOrNull() ?: return true }
        return octets.size != 4 || octets.any { it !in 0..255 }
    }

    private fun isDisallowedIpv4Bytes(b: ByteArray, offset: Int = 0): Boolean {
        val a = b[offset].toInt() and 0xFF
        val c = b[offset + 1].toInt() and 0xFF
        val d = b[offset + 2].toInt() and 0xFF
        // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (CGNAT), 127.0.0.0/8, 169.254.0.0/16,
        // 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15,
        // 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved)
        if (a == 0 || a == 10 || a == 127 || a >= 224) return true
        if (a == 100 && c in 64..127) return true
        if (a == 169 && c == 254) return true
        if (a == 172 && c in 16..31) return true
        if (a == 192 && (c == 168 || (c == 0 && (d == 0 || d == 2)))) return true
        if (a == 198 && (c in 18..19 || (c == 51 && d == 100))) return true
        if (a == 203 && c == 0 && d == 113) return true
        return false
    }

    internal fun isDisallowedSsrfAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isMulticastAddress || addr.isSiteLocalAddress
        ) {
            return true
        }
        val b = addr.address
        if (b.size == 4) {
            return isDisallowedIpv4Bytes(b, 0)
        } else if (b.size == 16) {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            val b3 = b[3].toInt() and 0xFF
            // ::/128 or ::1/128
            if ((0..14).all { b[it].toInt() == 0 } && (b[15].toInt() == 0 || b[15].toInt() == 1)) return true
            // ULA fc00::/7, link-local fe80::/10, multicast ff00::/8
            if ((b0 and 0xFE) == 0xFC) return true
            if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true
            if (b0 == 0xFF) return true
            // IPv4-mapped ::ffff:0:0/96
            if ((0..9).all { b[it].toInt() == 0 } && (b[10].toInt() and 0xFF) == 0xFF && (b[11].toInt() and 0xFF) == 0xFF) {
                return isDisallowedIpv4Bytes(b, 12)
            }
            // NAT64 well-known 64:ff9b::/96 & local 64:ff9b:1::/48
            if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) {
                return true
            }
            // 6to4 2002::/16 (check embedded IPv4 bytes [2..5] and block entirely)
            if (b0 == 0x20 && b1 == 0x02) return true
            // Teredo 2001:0000::/32 & Documentation 2001:0db8::/32
            if (b0 == 0x20 && b1 == 0x01 && ((b2 == 0x00 && b3 == 0x00) || (b2 == 0x0D && b3 == 0xB8))) return true
        }
        return false
    }

    internal fun validateSubscriptionUri(
        raw: String,
        allowInsecureHttp: Boolean = false,
        skipDnsLookup: Boolean = false,
    ): URI {
        require(raw.isNotEmpty() && raw.length <= 4096) { "Недопустимая длина ссылки подписки" }
        require(raw.none { it.code < 0x20 || it.code == 0x7F || it == '\\' }) {
            "Ссылка подписки содержит недопустимые символы"
        }
        val uri = URI.create(raw)
        val isHttps = uri.scheme.equals("https", true)
        val isHttp = uri.scheme.equals("http", true)
        require(isHttps || (allowInsecureHttp && isHttp)) {
            if (isHttp) "HTTP-подписки отключены — используйте https:// или включите разрешение в настройках"
            else "Поддерживаются только https:// ссылки"
        }
        require(uri.rawUserInfo.isNullOrEmpty()) {
            "Ссылки подписки с userinfo не поддерживаются"
        }
        val host = uri.host?.trim()?.trim('[', ']')
        require(!host.isNullOrBlank() && isValidServerHost(host) && !isNonCanonicalIpv4Literal(host)) {
            "Недопустимый хост подписки"
        }
        require(uri.port == -1 || uri.port in 1..65535) {
            "Недопустимый порт подписки"
        }
        val lowerHost = host.lowercase(Locale.ROOT)
        require(lowerHost != "localhost" && !lowerHost.endsWith(".localhost") && !lowerHost.endsWith(".local")) {
            "Локальные адреса подписок запрещены"
        }
        val isIpLiteral = host.contains(':') || ipv4CanonicalRegex.matches(host)
        if (isIpLiteral) {
            val addr = runCatching { InetAddress.getByName(host) }.getOrNull()
                ?: throw IllegalArgumentException("Недопустимый IP-адрес подписки")
            if (isDisallowedSsrfAddress(addr)) {
                throw IllegalArgumentException("Адрес подписки указывает на локальную или служебную сеть")
            }
        } else if (!skipDnsLookup) {
            // Fail closed if DNS resolution fails or returns empty (prevents fail-open SSRF).
            // When routing through the active local VPN proxy (skipDnsLookup=true), skip local ISP
            // DNS resolution so blocked subscription domains resolve inside the VPN tunnel!
            val addrs = runCatching { InetAddress.getAllByName(host) }.getOrNull()
            require(!addrs.isNullOrEmpty()) {
                "Не удалось разрешить адрес подписки"
            }
            if (addrs.any(::isDisallowedSsrfAddress)) {
                throw IllegalArgumentException("Адрес подписки указывает на локальную или служебную сеть")
            }
        }
        return uri
    }

    private fun readStreamCapped(stream: java.io.InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream(minOf(65536, maxBytes))
        val buf = ByteArray(16384)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n <= 0) break
            total += n
            if (total > maxBytes) {
                throw IllegalStateException("Ответ подписки превышает лимит ${maxBytes / (1024 * 1024)} МБ")
            }
            out.write(buf, 0, n)
        }
        return out.toString(StandardCharsets.UTF_8)
    }

    fun nowShortTime(): String = timeFmt.format(Instant.now())

    fun formatExpire(epochSec: Long?): String {
        if (epochSec == null || epochSec <= 0L) return "бессрочно"
        return "до ${dateFmt.format(Instant.ofEpochSecond(epochSec))}"
    }

    fun detectCountryCode(name: String): String {
        // Regional indicator emoji flags (e.g. 🇳🇱 -> NL)
        val cps = name.codePoints().toArray()
        for (i in 0 until cps.size - 1) {
            val a = cps[i]
            val b = cps[i + 1]
            if (a in 0x1F1E6..0x1F1FF && b in 0x1F1E6..0x1F1FF) {
                return "${(a - 0x1F1E6 + 'A'.code).toChar()}${(b - 0x1F1E6 + 'A'.code).toChar()}"
            }
        }
        val lower = name.lowercase(Locale.ROOT)
        for ((hint, cc) in cityHints) {
            if (lower.contains(hint)) return cc
        }
        val token = Regex("""\b(NL|DE|FI|GB|UK|PL|SE|CH|FR|US|JP|SG|TR|KZ|RU|AT|CZ|EE|LV|LT|NO|IT|ES|CA|HK|KR|UA|MD)\b""")
            .find(name.uppercase(Locale.ROOT))?.value
        return when (token) {
            "UK" -> "GB"
            null -> "XX"
            else -> token
        }
    }

    fun countryLabel(cc: String): String = countryMap[cc.uppercase(Locale.ROOT)] ?: "Сервер"

    fun cleanNodeName(raw: String, cc: String): String {
        var s = buildString {
            raw.codePoints().forEach { cp ->
                if (cp !in 0x1F1E6..0x1F1FF) appendCodePoint(cp)
            }
        }.trim()
        s = s.replace(Regex("""^\s*\[?[A-Z]{2}\]?\s*[-|·:]\s*"""), "").trim()
        return s.ifEmpty { countryLabel(cc) }
    }

    internal fun validateCustomDohUrl(
        raw: String,
        skipDnsLookup: Boolean = false,
    ): URI {
        val trimmed = raw.trim()
        require(trimmed.startsWith("https://", ignoreCase = true)) {
            "Пользовательский DoH должен использовать https://"
        }
        return validateSubscriptionUri(
            raw = trimmed,
            allowInsecureHttp = false,
            skipDnsLookup = skipDnsLookup,
        )
    }

    internal val FALLBACK_USER_AGENTS = listOf(
        "clash-verge/v2.0.0",
        "mihomo/1.19.0",
        "v2rayN/7.0",
        "sing-box/1.11.0",
    )

    private const val MULTI_UA_MIN_NODES = 3

    private fun fetchSubscriptionSingleUa(
        url: String,
        subId: String,
        userAgent: String,
        allowInsecureHttp: Boolean,
        proxyPort: Int?,
    ): SubscriptionFetchOutput {
        val useProxy = proxyPort != null && proxyPort in 1..65535
        val client = clientForProxy(if (useProxy) proxyPort else null)
        var currentUri = validateSubscriptionUri(
            url.trim(),
            allowInsecureHttp = allowInsecureHttp,
            skipDnsLookup = useProxy,
        )
        var resp: HttpResponse<java.io.InputStream>? = null
        var redirects = 0
        while (true) {
            val req = HttpRequest.newBuilder(currentUri)
                .timeout(Duration.ofSeconds(18))
                .header("User-Agent", userAgent)
                .header("Accept", "*/*")
                .GET()
                .build()
            val r = client.send(req, HttpResponse.BodyHandlers.ofInputStream())
            val code = r.statusCode()
            if (code in setOf(301, 302, 303, 307, 308)) {
                r.body().use { /* close redirect body */ }
                redirects++
                if (redirects > MAX_REDIRECTS) {
                    error("Слишком много перенаправлений подписки")
                }
                val location = r.headers().firstValue("location").orElse(null)
                    ?: error("Сервер подписки вернул пустой Location")
                val nextUri = currentUri.resolve(location.trim()).toString()
                currentUri = validateSubscriptionUri(
                    nextUri,
                    allowInsecureHttp = allowInsecureHttp,
                    skipDnsLookup = useProxy,
                )
                continue
            }
            resp = r
            break
        }
        val finalResp = resp ?: error("Пустой ответ от сервера подписки")
        val contentLen = finalResp.headers().firstValueAsLong("content-length").orElse(-1L)
        if (contentLen > MAX_SUBSCRIPTION_BYTES) {
            finalResp.body().use { }
            error("Ответ подписки слишком большой")
        }
        val bodyText = finalResp.body().use { stream ->
            if (finalResp.statusCode() !in 200..299) {
                error("Сервер подписки вернул HTTP ${finalResp.statusCode()}")
            }
            readStreamCapped(stream, MAX_SUBSCRIPTION_BYTES)
        }
        val userInfo = finalResp.headers().firstValue("subscription-userinfo").orElse(null)
        val (used, total, expire) = parseUserInfoHeader(userInfo)
        val profileTitle = finalResp.headers().firstValue("profile-title").orElse(null)?.let(::decodeProfileTitle)
        val updateInterval = parseProfileUpdateIntervalHours(
            finalResp.headers().firstValue("profile-update-interval").orElse(null),
        )
        val nodes = parsePayload(bodyText, subId)
        return SubscriptionFetchOutput(
            nodes = nodes,
            title = profileTitle,
            usedBytes = used,
            totalBytes = total,
            expireTs = expire,
            updateIntervalHours = updateInterval,
        )
    }

    fun fetchSubscription(
        url: String,
        subId: String,
        allowInsecureHttp: Boolean = false,
        proxyPort: Int? = null,
    ): SubscriptionFetchOutput {
        val primaryUa = "ASTAT/${CitrusCoreEngine.APP_VERSION}/Windows (citrus/1.0.0-beta.5; webrtc)"
        var best = fetchSubscriptionSingleUa(url, subId, primaryUa, allowInsecureHttp, proxyPort)
        if (best.nodes.size >= MULTI_UA_MIN_NODES) return best
        // Multi-UA fallback (<3 nodes) inside the exact same SSRF-guarded fetcher
        for (ua in FALLBACK_USER_AGENTS) {
            val candidate = runCatching {
                fetchSubscriptionSingleUa(url, subId, ua, allowInsecureHttp, proxyPort)
            }.getOrNull() ?: continue
            if (candidate.nodes.size > best.nodes.size) {
                best = candidate.copy(
                    title = candidate.title ?: best.title,
                    usedBytes = candidate.usedBytes ?: best.usedBytes,
                    totalBytes = candidate.totalBytes ?: best.totalBytes,
                    expireTs = candidate.expireTs ?: best.expireTs,
                    updateIntervalHours = candidate.updateIntervalHours ?: best.updateIntervalHours,
                )
            }
            if (best.nodes.size >= MULTI_UA_MIN_NODES) break
        }
        return best
    }

    private fun decodeProfileTitle(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        return if (trimmed.startsWith("base64:", true)) {
            tryDecodeBase64(trimmed.substring(7))?.trim()?.ifEmpty { null }
        } else {
            trimmed
        }
    }

    private fun parseUserInfoHeader(header: String?): Triple<Long?, Long?, Long?> {
        if (header.isNullOrBlank()) return Triple(null, null, null)
        val kv = header.split(';').mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx <= 0) null else part.substring(0, idx).trim().lowercase(Locale.ROOT) to part.substring(idx + 1).trim().toLongOrNull()
        }.toMap()
        val up = kv["upload"] ?: 0L
        val down = kv["download"] ?: 0L
        val used = if (kv.containsKey("upload") || kv.containsKey("download")) up + down else null
        return Triple(used, kv["total"], kv["expire"])
    }

    fun parsePayload(raw: String, subId: String): List<ServerNode> {
        if (raw.length > MAX_SUBSCRIPTION_BYTES) return emptyList()
        val body = raw.trim().removePrefix("\uFEFF")
        if (body.isEmpty()) return emptyList()

        // 1. Try JSON Clash/Citrus config (`{"proxies":[...]}`)
        if (body.startsWith("{")) {
            val fromJson = runCatching { parseClashJsonProxies(body, subId) }.getOrNull()
            if (!fromJson.isNullOrEmpty()) return fromJson.take(MAX_NODES)
        }

        // 1b. Try AmneziaWG / WireGuard INI config
        if (body.contains("[Interface]", ignoreCase = true) && body.contains("[Peer]", ignoreCase = true)) {
            val fromIni = parseAmneziaWgIni(body, subId)
            if (fromIni != null) return listOf(fromIni)
        }

        // 2. Try raw URI lines first
        val directUris = parseUriLines(body, subId)
        if (directUris.isNotEmpty()) return directUris.take(MAX_NODES)

        // 3. Try Clash YAML `proxies:` block
        if (body.contains("proxies:", ignoreCase = true)) {
            val fromYaml = parseClashYamlProxies(body, subId)
            if (fromYaml.isNotEmpty()) return fromYaml.take(MAX_NODES)
        }

        // 4. Try Base64 decoded payload
        val decoded = tryDecodeBase64(body)
        if (!decoded.isNullOrBlank()) {
            val uriNodes = parseUriLines(decoded, subId)
            if (uriNodes.isNotEmpty()) return uriNodes.take(MAX_NODES)
            if (decoded.contains("proxies:", ignoreCase = true)) {
                val yamlNodes = parseClashYamlProxies(decoded, subId)
                if (yamlNodes.isNotEmpty()) return yamlNodes.take(MAX_NODES)
            }
        }
        return emptyList()
    }

    private fun parseUriLines(text: String, subId: String): List<ServerNode> =
        text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && it.length <= MAX_URI_LINE_LEN && !it.startsWith("#") }
            .mapNotNull { parseSingleUri(it, subId) }
            .distinctBy { it.id }
            .toList()

    fun parseSingleUri(raw: String, subId: String): ServerNode? {
        val line = raw.trim()
        if (line.length > MAX_URI_LINE_LEN) return null
        val lower = line.lowercase(Locale.ROOT)
        return runCatching {
            when {
                lower.startsWith("vless://") -> parseVless(line, subId)
                lower.startsWith("hysteria2://") || lower.startsWith("hy2://") || lower.startsWith("aetheria://") -> parseHysteria2(line, subId)
                lower.startsWith("trojan://") -> parseTrojan(line, subId)
                lower.startsWith("ss://") -> parseShadowsocks(line, subId)
                lower.startsWith("tuic://") -> parseTuic(line, subId)
                lower.startsWith("wireguard://") || lower.startsWith("wg://") -> parseWireGuard(line, subId)
                lower.startsWith("awg://") -> parseAmneziaWgUri(line, subId)
                lower.startsWith("anytls://") -> parseAnyTls(line, subId)
                lower.startsWith("socks5://") || lower.startsWith("socks://") -> parseSocks5(line, subId)
                lower.startsWith("http://") || lower.startsWith("https://") -> parseHttpProxyUri(line, subId)
                lower.startsWith("vkturn://") || lower.startsWith("turn://") -> parseVkTurn(line, subId)
                else -> null
            }
        }.getOrNull()
    }

    private fun parseQuery(query: String?): Map<String, String> {
        if (query.isNullOrEmpty()) return emptyMap()
        return query.split('&').take(MAX_QUERY_PARAMS).mapNotNull { pair ->
            val idx = pair.indexOf('=')
            if (idx <= 0) null
            else urlDecode(pair.substring(0, idx)).lowercase(Locale.ROOT) to urlDecode(pair.substring(idx + 1))
        }.toMap()
    }

    private fun urlDecode(s: String): String =
        runCatching { URLDecoder.decode(s, StandardCharsets.UTF_8) }.getOrDefault(s)

    private fun splitUriParts(raw: String): URI? = runCatching { URI.create(raw.replace(" ", "%20")) }.getOrNull()

    private fun parseVless(line: String, subId: String): ServerNode? {
        val uri = splitUriParts(line) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 443
        val uuid = uri.userInfo ?: return null
        if (!isValidServerHost(host) || port !in 1..65535 || uuid.isBlank()) return null
        val q = parseQuery(uri.rawQuery)
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val security = q["security"].orEmpty().lowercase(Locale.ROOT)
        val isReality = security == "reality" || !q["pbk"].isNullOrBlank()
        val tls = isReality || security == "tls"
        val net = q["type"]?.lowercase(Locale.ROOT).orEmpty().ifBlank { "tcp" }
        val sni = q["sni"]?.ifBlank { null } ?: q["servername"]?.ifBlank { null }
        val fp = q["fp"]?.ifBlank { null }
        val alpn = q["alpn"]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        val protoLabel = when {
            isReality && net == "xhttp" -> "VLESS REALITY XHTTP"
            isReality -> "VLESS REALITY"
            else -> "VLESS TLS"
        }
        val transportLabel = when (net) {
            "ws" -> "WebSocket"
            "grpc" -> "gRPC"
            "xhttp", "splithttp" -> "XHTTP · TLS"
            else -> if (q["flow"]?.contains("vision") == true) "TCP · Vision" else net.uppercase(Locale.ROOT)
        }
        return ServerNode(
            id = stableId("vless|$host|$port|$uuid|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "vless",
            protocolLabel = protoLabel,
            transport = transportLabel,
            security = if (isReality) "REALITY${fp?.let { " · $it" }.orEmpty()}" else if (tls) "TLS 1.3" else "Plain",
            sni = sni ?: "—",
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = uuid,
            flow = q["flow"]?.ifBlank { null },
            tls = tls,
            alpn = alpn,
            fingerprint = fp,
            skipCertVerify = q["allowinsecure"] == "1" || q["insecure"] == "1",
            insecure = q["allowinsecure"] == "1" || q["insecure"] == "1",
            realityPublicKey = q["pbk"]?.ifBlank { null },
            realityShortId = q["sid"].orEmpty(),
            network = net,
            transportPath = q["path"]?.ifBlank { null },
            transportHost = q["host"]?.ifBlank { null },
            transportMode = q["mode"]?.ifBlank { null },
            serviceName = q["servicename"]?.ifBlank { null },
            rawUri = line,
        )
    }

    private fun parseHysteria2(line: String, subId: String): ServerNode? {
        val isAetheria = line.startsWith("aetheria://", true)
        val normalized = when {
            line.startsWith("hy2://", true) -> "hysteria2://" + line.substring(6)
            isAetheria -> "hysteria2://" + line.substring(11)
            else -> line
        }
        val uri = splitUriParts(normalized) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else if (isAetheria) 3478 else 443
        val password = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        if (!isValidServerHost(host) || port !in 1..65535 || password.isBlank()) return null
        val q = parseQuery(uri.rawQuery)
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val obfs = q["obfs"]?.ifBlank { null } ?: if (isAetheria) "webrtc" else null
        val obfsPw = q["obfs-password"].orEmpty()
        val obfsStrict = q["obfs-strict"]?.let { it == "1" || it.equals("true", true) } ?: if (isAetheria) true else null
        val backupPorts = q["backup-ports"]?.ifBlank { null }
        val ccAlgo = q["congestion-controller"]?.ifBlank { null } ?: if (obfs.equals("webrtc", true)) "smart-brutal" else null
        val sni = q["sni"]?.ifBlank { null } ?: host
        val isGecko = obfs.equals("gecko", ignoreCase = true)
        val isWebRtc = obfs.equals("webrtc", ignoreCase = true)
        return ServerNode(
            id = stableId("hy2|$host|$port|$password|$city|${obfs.orEmpty()}"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "hysteria2",
            protocolLabel = when {
                isWebRtc -> "Hy2 · WebRTC"
                isGecko -> "Hysteria 2 + Gecko"
                else -> "Hysteria 2"
            },
            transport = "QUIC · UDP",
            security = when {
                isWebRtc -> "WebRTC (STUN/DTLS/SRTP)"
                else -> obfs?.let { "Obfs: $it" } ?: "TLS 1.3"
            },
            sni = sni,
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = password,
            tls = true,
            alpn = q["alpn"]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
            skipCertVerify = q["insecure"] == "1",
            insecure = q["insecure"] == "1",
            pinSha256 = q["pinsha256"]?.ifBlank { null },
            mport = q["mport"]?.ifBlank { null },
            obfsKind = obfs,
            obfsPassword = obfsPw,
            obfsStrict = obfsStrict,
            backupPorts = backupPorts,
            congestionController = ccAlgo,
            obfsMinPacketSize = q["obfs-min-packet-size"]?.toIntOrNull(),
            obfsMaxPacketSize = q["obfs-max-packet-size"]?.toIntOrNull(),
            upMbps = q["upmbps"]?.toIntOrNull(),
            downMbps = q["downmbps"]?.toIntOrNull(),
            network = "udp",
            rawUri = line,
        )
    }

    private fun parseTrojan(line: String, subId: String): ServerNode? {
        val uri = splitUriParts(line) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 443
        val password = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        if (!isValidServerHost(host) || port !in 1..65535 || password.isBlank()) return null
        val q = parseQuery(uri.rawQuery)
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val net = q["type"]?.lowercase(Locale.ROOT).orEmpty().ifBlank { "tcp" }
        return ServerNode(
            id = stableId("trojan|$host|$port|$password|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "trojan",
            protocolLabel = "Trojan TLS",
            transport = net.uppercase(Locale.ROOT),
            security = "TLS 1.3",
            sni = q["sni"]?.ifBlank { null } ?: host,
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = password,
            tls = true,
            fingerprint = q["fp"]?.ifBlank { null },
            skipCertVerify = q["allowinsecure"] == "1" || q["insecure"] == "1",
            insecure = q["allowinsecure"] == "1" || q["insecure"] == "1",
            network = net,
            transportPath = q["path"]?.ifBlank { null },
            transportHost = q["host"]?.ifBlank { null },
            serviceName = q["servicename"]?.ifBlank { null },
            rawUri = line,
        )
    }

    private fun parseShadowsocks(line: String, subId: String): ServerNode? {
        val body = line.substring(5)
        val hashIdx = body.indexOf('#')
        val rawName = if (hashIdx >= 0) urlDecode(body.substring(hashIdx + 1)) else ""
        val mainPart = if (hashIdx >= 0) body.substring(0, hashIdx) else body
        val atIdx = mainPart.lastIndexOf('@')
        val (methodPw, hostPort) = if (atIdx >= 0) {
            val left = mainPart.substring(0, atIdx)
            val decodedLeft = tryDecodeBase64(left) ?: urlDecode(left)
            decodedLeft to mainPart.substring(atIdx + 1).substringBefore('?')
        } else {
            val decoded = tryDecodeBase64(mainPart.substringBefore('?')) ?: return null
            val idx = decoded.lastIndexOf('@')
            if (idx < 0) return null
            decoded.substring(0, idx) to decoded.substring(idx + 1)
        }
        val colonCred = methodPw.indexOf(':')
        if (colonCred <= 0) return null
        val cipher = methodPw.substring(0, colonCred)
        val password = methodPw.substring(colonCred + 1)
        val colonHost = hostPort.lastIndexOf(':')
        if (colonHost <= 0) return null
        val host = hostPort.substring(0, colonHost).trim('[', ']')
        val port = hostPort.substring(colonHost + 1).toIntOrNull() ?: return null
        if (!isValidServerHost(host) || port !in 1..65535) return null
        val name = rawName.ifBlank { "$host:$port" }
        val cc = detectCountryCode(name)
        val city = cleanNodeName(name, cc)
        return ServerNode(
            id = stableId("ss|$host|$port|$cipher|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "ss",
            protocolLabel = "Shadowsocks",
            transport = cipher,
            security = "AEAD",
            sni = "—",
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = password,
            tls = false,
            cipher = cipher,
            rawUri = line,
        )
    }

    private fun parseTuic(line: String, subId: String): ServerNode? {
        val uri = splitUriParts(line) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 443
        val userInfo = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        val uuid = userInfo.substringBefore(':')
        val pw = if (userInfo.contains(':')) userInfo.substringAfter(':') else ""
        if (!isValidServerHost(host) || port !in 1..65535 || uuid.isBlank()) return null
        val q = parseQuery(uri.rawQuery)
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        return ServerNode(
            id = stableId("tuic|$host|$port|$uuid|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "tuic",
            protocolLabel = "TUIC v5",
            transport = "QUIC · BBR",
            security = "TLS 1.3",
            sni = q["sni"]?.ifBlank { null } ?: host,
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = uuid,
            cipher = pw.ifEmpty { null },
            tls = true,
            alpn = q["alpn"]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
            skipCertVerify = q["allow_insecure"] == "1" || q["insecure"] == "1",
            insecure = q["allow_insecure"] == "1" || q["insecure"] == "1",
            rawUri = line,
        )
    }

    private fun parseWireGuard(line: String, subId: String): ServerNode? {
        val normalized = if (line.startsWith("wg://", true)) "wireguard://" + line.substring(5) else line
        val uri = splitUriParts(normalized) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 51820
        val privKey = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        if (!isValidServerHost(host) || port !in 1..65535 || privKey.isBlank()) return null
        val q = parseQuery(uri.rawQuery)
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        return ServerNode(
            id = stableId("wg|$host|$port|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "wireguard",
            protocolLabel = "WireGuard",
            transport = "UDP · Noise",
            security = "Noise IKpsk2",
            sni = "—",
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = privKey,
            tls = false,
            realityPublicKey = q["publickey"]?.ifBlank { null },
            rawUri = line,
        )
    }

    private fun parseAnyTls(line: String, subId: String): ServerNode? {
        val uri = splitUriParts(line) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 443
        val password = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        if (!isValidServerHost(host) || port !in 1..65535 || password.isBlank()) return null
        val q = parseQuery(uri.rawQuery)
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val sni = q["sni"]?.ifBlank { null } ?: host
        val fp = q["fp"]?.ifBlank { null }
        val alpn = q["alpn"]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        val insecure = q["allowinsecure"] == "1" || q["insecure"] == "1"
        return ServerNode(
            id = stableId("anytls|$host|$port|$password|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "anytls",
            protocolLabel = "AnyTLS",
            transport = "TLS",
            security = "TLS 1.3${fp?.let { " · $it" }.orEmpty()}",
            sni = sni,
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = password,
            tls = true,
            alpn = alpn,
            fingerprint = fp,
            skipCertVerify = insecure,
            insecure = insecure,
            rawUri = line,
        )
    }

    private fun parseSocks5(line: String, subId: String): ServerNode? {
        val normalized = if (line.startsWith("socks://", true)) "socks5://" + line.substring(8) else line
        val uri = splitUriParts(normalized) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 1080
        if (!isValidServerHost(host) || port !in 1..65535) return null
        val rawCred = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        val decodedCred = if (rawCred.isNotEmpty() && !rawCred.contains(':')) {
            tryDecodeBase64Plain(rawCred) ?: rawCred
        } else rawCred
        val user = if (decodedCred.contains(':')) decodedCred.substringBefore(':').ifBlank { null } else null
        val pass = if (decodedCred.contains(':')) decodedCred.substringAfter(':') else decodedCred
        val q = parseQuery(uri.rawQuery)
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val tls = q["tls"] == "1" || q["tls"].equals("true", true)
        val insecure = q["insecure"] == "1" || q["allowinsecure"] == "1"
        return ServerNode(
            id = stableId("socks5|$host|$port|${user.orEmpty()}|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "socks5",
            protocolLabel = "SOCKS5",
            transport = if (tls) "TCP · TLS" else "TCP · UDP",
            security = if (tls) "TLS 1.3" else if (user != null || pass.isNotEmpty()) "Auth" else "Plain",
            sni = q["sni"]?.ifBlank { null } ?: "—",
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = pass,
            flow = user,
            tls = tls,
            skipCertVerify = insecure,
            insecure = insecure,
            rawUri = line,
        )
    }

    private fun parseHttpProxyUri(line: String, subId: String): ServerNode? {
        val uri = splitUriParts(line) ?: return null
        // Only treat http(s):// as a proxy node when userinfo or explicit proxy fragment/port is present
        val rawCred = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        if (rawCred.isEmpty()) return null
        val host = uri.host ?: return null
        val isTls = uri.scheme.equals("https", true)
        val port = if (uri.port > 0) uri.port else if (isTls) 443 else 8080
        if (!isValidServerHost(host) || port !in 1..65535) return null
        val user = if (rawCred.contains(':')) rawCred.substringBefore(':').ifBlank { null } else rawCred.ifBlank { null }
        val pass = if (rawCred.contains(':')) rawCred.substringAfter(':') else ""
        val q = parseQuery(uri.rawQuery)
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val insecure = q["insecure"] == "1" || q["allowinsecure"] == "1"
        return ServerNode(
            id = stableId("http|$isTls|$host|$port|${user.orEmpty()}|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "http",
            protocolLabel = if (isTls) "HTTPS Proxy" else "HTTP Proxy",
            transport = if (isTls) "TLS" else "TCP",
            security = if (isTls) "TLS 1.3" else "Auth",
            sni = q["sni"]?.ifBlank { null } ?: if (isTls) host else "—",
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = pass,
            flow = user,
            tls = isTls,
            skipCertVerify = insecure,
            insecure = insecure,
            rawUri = line,
        )
    }

    private fun parseAmneziaWgUri(line: String, subId: String): ServerNode? {
        val body = line.substring(6).trim()
        val bodyNoFrag = body.substringBefore('#')
        val frag = if (body.contains('#')) urlDecode(body.substringAfter('#')) else ""
        // Form 1: awg://<base64-encoded-INI>
        if (!bodyNoFrag.contains('@')) {
            val decoded = tryDecodeBase64Plain(bodyNoFrag) ?: return null
            if (decoded.contains("[Interface]", true) && decoded.contains("[Peer]", true)) {
                return parseAmneziaWgIni(decoded, subId, nameOverride = frag.ifBlank { null }, rawOverride = line)
            }
            return null
        }
        // Form 2: awg://<privateKey>@host:port?publickey=...&address=...&jc=4&jmin=50&jmax=1000&s1=...&s2=...&h1=...#Name
        val normalized = "wireguard://$body"
        val uri = splitUriParts(normalized) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 51820
        val privKey = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        if (!isValidServerHost(host) || port !in 1..65535 || privKey.isBlank()) return null
        val q = parseQuery(uri.rawQuery)
        val rawName = frag.ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val awgOpts = buildJsonObjectFromAwg(q)
        val extra = linkedMapOf<String, JsonElement>()
        q["address"]?.substringBefore('/')?.trim()?.takeIf { it.isNotEmpty() }?.let {
            extra["ip"] = JsonPrimitive(it)
        }
        q["psk"]?.takeIf { it.isNotBlank() }?.let { extra["pre-shared-key"] = JsonPrimitive(it) }
        q["mtu"]?.toIntOrNull()?.takeIf { it in 576..1500 }?.let { extra["mtu"] = JsonPrimitive(it) }
        if (awgOpts.isNotEmpty()) extra["amnezia-wg-option"] = awgOpts
        return ServerNode(
            id = stableId("awg|$host|$port|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "wireguard",
            protocolLabel = "AmneziaWG",
            transport = "UDP · AWG",
            security = "Noise + Junk",
            sni = "—",
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = privKey,
            tls = false,
            realityPublicKey = q["publickey"]?.ifBlank { null } ?: q["pbk"]?.ifBlank { null },
            rawUri = line,
            extraParamsJson = if (extra.isNotEmpty()) JsonObject(extra).toString() else null,
        )
    }

    internal fun parseAmneziaWgIni(
        ini: String,
        subId: String,
        nameOverride: String? = null,
        rawOverride: String? = null,
    ): ServerNode? {
        var section = ""
        val iface = linkedMapOf<String, String>()
        val peer = linkedMapOf<String, String>()
        var commentName: String? = null
        for (rawLine in ini.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("#") || line.startsWith(";")) {
                if (commentName == null && line.length > 2) {
                    val hint = line.trimStart('#', ';', ' ').take(48)
                    if (hint.isNotEmpty() && !hint.contains("=")) commentName = hint
                }
                continue
            }
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length - 1).trim().lowercase(Locale.ROOT)
                continue
            }
            val eq = line.indexOf('=')
            if (eq <= 0) continue
            val k = line.substring(0, eq).trim().lowercase(Locale.ROOT)
            val v = line.substring(eq + 1).trim()
            if (section == "interface") iface[k] = v
            else if (section == "peer") peer[k] = v
        }
        val privKey = iface["privatekey"].orEmpty()
        val pubKey = peer["publickey"].orEmpty()
        val endpoint = peer["endpoint"].orEmpty()
        if (privKey.isBlank() || pubKey.isBlank() || endpoint.isBlank()) return null
        val host = endpoint.substringBeforeLast(':').trim('[', ']')
        val port = endpoint.substringAfterLast(':').toIntOrNull() ?: return null
        if (!isValidServerHost(host) || port !in 1..65535) return null

        val awgOpts = buildJsonObjectFromAwg(iface)
        val isAwg = awgOpts.isNotEmpty()
        val extra = linkedMapOf<String, JsonElement>()
        val addrs = iface["address"]?.split(',')?.map { it.trim() }.orEmpty()
        addrs.firstOrNull { !it.contains(':') }?.substringBefore('/')?.let { extra["ip"] = JsonPrimitive(it) }
        addrs.firstOrNull { it.contains(':') }?.substringBefore('/')?.let { extra["ipv6"] = JsonPrimitive(it) }
        iface["mtu"]?.toIntOrNull()?.takeIf { it in 576..1500 }?.let { extra["mtu"] = JsonPrimitive(it) }
        peer["presharedkey"]?.takeIf { it.isNotBlank() }?.let { extra["pre-shared-key"] = JsonPrimitive(it) }
        val dnsList = iface["dns"]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        if (dnsList.isNotEmpty()) extra["dns"] = JsonArray(dnsList.map(::JsonPrimitive))
        if (isAwg) extra["amnezia-wg-option"] = awgOpts

        val rawName = nameOverride ?: commentName ?: "$host:$port"
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        return ServerNode(
            id = stableId("${if (isAwg) "awg" else "wg"}|$host|$port|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "wireguard",
            protocolLabel = if (isAwg) "AmneziaWG" else "WireGuard",
            transport = if (isAwg) "UDP · AWG" else "UDP · Noise",
            security = if (isAwg) "Noise + Junk" else "Noise IKpsk2",
            sni = "—",
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = privKey,
            tls = false,
            realityPublicKey = pubKey,
            rawUri = rawOverride,
            extraParamsJson = if (extra.isNotEmpty()) JsonObject(extra).toString() else null,
        )
    }

    private fun buildJsonObjectFromAwg(map: Map<String, String>): JsonObject {
        val intKeys = listOf("jc", "jmin", "jmax", "s1", "s2", "s3", "s4")
        val rangeStrKeys = listOf("h1", "h2", "h3", "h4")
        val awgRangeRegex = Regex("""^\d+(?:-\d+)?$""")
        val out = linkedMapOf<String, JsonElement>()
        for (k in intKeys) {
            val v = map[k]?.trim()?.toLongOrNull() ?: continue
            out[k] = JsonPrimitive(v)
        }
        // AmneziaWG v1.5+/v2 allows uint32 or "min-max" range strings for H1-H4 (Go wireguard.go:127-130)
        for (k in rangeStrKeys) {
            val v = map[k]?.trim() ?: continue
            if (awgRangeRegex.matches(v)) {
                out[k] = JsonPrimitive(v)
            }
        }
        return JsonObject(out)
    }

    private fun tryDecodeBase64Plain(input: String): String? {
        if (input.length > MAX_SUBSCRIPTION_BYTES || !base64AlphabetRegex.matches(input)) return null
        val compact = input.filterNot { it.isWhitespace() }
        if (compact.isEmpty() || compact.length > MAX_SUBSCRIPTION_BYTES) return null
        val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
        val bytes = runCatching { Base64.getDecoder().decode(padded) }.getOrNull()
            ?: runCatching { Base64.getUrlDecoder().decode(padded) }.getOrNull()
            ?: return null
        return bytes.toString(StandardCharsets.UTF_8)
    }

    private fun parseVkTurn(line: String, subId: String): ServerNode? {
        val normalized = if (line.startsWith("turn://", true)) "vkturn://" + line.substring(7) else line
        val uri = splitUriParts(normalized) ?: return null
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else 56000
        val cred = uri.rawUserInfo?.let(::urlDecode).orEmpty()
        if (!isValidServerHost(host) || port !in 1..65535 || cred.isBlank()) return null
        val q = parseQuery(uri.rawQuery)
        val source = q["source"]?.lowercase(Locale.ROOT)?.takeIf { it == "vk" || it == "wb" } ?: "wb"
        val link = q["link"]?.takeIf { it.isNotBlank() }
        val rawBroker = (q["broker"] ?: q["broker_url"] ?: q["broker-url"])?.trim().orEmpty()
        val brokerKey = (q["broker_key"] ?: q["broker-key"])?.trim().orEmpty()
        val brokerUrl = rawBroker.takeIf { isValidBrokerUrl(it) }
        if (rawBroker.isNotEmpty() && brokerUrl == null) return null
        if (brokerUrl != null && brokerKey.isEmpty()) return null
        if (source == "vk" && link.isNullOrBlank() && brokerUrl == null) return null
        val streams = q["streams"]?.toIntOrNull()?.coerceIn(1, 8) ?: 4
        val transport = q["transport"]?.lowercase(Locale.ROOT)?.takeIf { it == "tcp" || it == "udp" } ?: "tcp"
        val mtu = q["mtu"]?.toIntOrNull()?.coerceIn(1280, 1420) ?: 1280
        val watchdog = q["watchdog"]?.toIntOrNull()?.coerceAtLeast(5) ?: 5
        val inner = q["inner"]?.lowercase(Locale.ROOT)?.takeIf { it == "wg" || it == "hy2" } ?: "wg"
        val wgPub = q["wg_pub"]?.takeIf { it.isNotBlank() } ?: q["publickey"]?.takeIf { it.isNotBlank() }
        val wgIp = q["wg_ip"]?.takeIf { it.isNotBlank() } ?: "10.66.66.2/32"
        val rawName = uri.rawFragment?.let(::urlDecode).orEmpty().ifBlank { "$host:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val label = if (source == "vk") "VK · TURN" else "WB · TURN"
        val protoTr = if (transport == "udp") "UDP · DTLS" else "TCP · DTLS"
        return ServerNode(
            id = stableId("vkturn|$source|$host|$port|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = "vkturn",
            protocolLabel = label,
            transport = "TURN · $protoTr",
            security = "proxy_v2 · ${inner.uppercase(Locale.ROOT)}",
            sni = "—",
            endpoint = "$host:$port",
            server = host,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = cred,
            tls = false,
            realityPublicKey = wgPub,
            turnSource = source,
            turnLink = link,
            turnStreams = streams,
            turnTransport = transport,
            turnMtu = mtu,
            turnWatchdogSec = watchdog,
            turnInner = inner,
            turnIp = wgIp,
            turnBrokerUrl = brokerUrl,
            turnBrokerKey = brokerKey.takeIf { brokerUrl != null },
            rawUri = line,
        )
    }

    internal fun isValidBrokerUrl(raw: String): Boolean {
        if (raw.isEmpty() || raw.length > 2048) return false
        if (raw.any { it.code < 0x20 || it.code == 0x7F || it == '\\' }) return false
        val uri = runCatching { URI.create(raw) }.getOrNull() ?: return false
        if (!uri.rawUserInfo.isNullOrEmpty()) return false
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        val host = uri.host?.trim()?.trim('[', ']') ?: return false
        if (!isValidServerHost(host) || isNonCanonicalIpv4Literal(host)) return false
        val lowerHost = host.lowercase(Locale.ROOT)
        if (lowerHost == "localhost" || lowerHost.endsWith(".localhost") ||
            lowerHost.endsWith(".local") || lowerHost.endsWith(".internal")
        ) return false
        if (uri.port != -1 && uri.port !in 1..65535) return false
        // Check IP literals strictly right away without performing blocking DNS lookup during URI parsing;
        // DNS resolution + fail-closed SSRF check happens right before launch in VkTurnBridgeManager.start().
        val isIpLiteral = host.contains(':') || ipv4CanonicalRegex.matches(host)
        if (isIpLiteral) {
            val addr = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return false
            if (isDisallowedSsrfAddress(addr)) return false
        }
        return true
    }

    internal fun validateResolvedHostNotSsrf(host: String) {
        val clean = host.trim().trim('[', ']')
        require(clean.isNotBlank() && isValidServerHost(clean) && !isNonCanonicalIpv4Literal(clean)) {
            "Недопустимый хост TURN-брокера"
        }
        val addrs = runCatching { InetAddress.getAllByName(clean) }.getOrNull()
        require(!addrs.isNullOrEmpty()) {
            "Не удалось разрешить адрес TURN-брокера"
        }
        if (addrs.any(::isDisallowedSsrfAddress)) {
            throw SecurityException("Адрес TURN-брокера указывает на локальную или служебную сеть")
        }
    }

    private fun parseClashJsonProxies(body: String, subId: String): List<ServerNode> {
        val root = json.parseToJsonElement(body).jsonObject
        val arr = root["proxies"]?.jsonArray ?: return emptyList()
        return arr.mapNotNull { el ->
            val obj = el as? JsonObject ?: return@mapNotNull null
            clashProxyObjectToNode(obj, subId)
        }
    }

    private fun parseClashYamlProxies(yaml: String, subId: String): List<ServerNode> {
        val lines = yaml.lines()
        if (lines.size > MAX_YAML_LINES) return emptyList()
        val startIdx = lines.indexOfFirst { it.trim().equals("proxies:", true) }
        if (startIdx < 0) return emptyList()
        val result = mutableListOf<ServerNode>()
        val proxiesIndent = leadingSpaces(lines[startIdx])
        var i = startIdx + 1
        while (i < lines.size && result.size < MAX_NODES) {
            val raw = lines[i]
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                i++
                continue
            }
            val indent = leadingSpaces(raw)
            if (indent <= proxiesIndent && !trimmed.startsWith("-")) break
            if (trimmed.startsWith("-")) {
                val entryIndent = indent
                val afterDash = trimmed.substring(1).trimStart()
                if (afterDash.startsWith("{") && afterDash.endsWith("}")) {
                    runCatching { parseInlineFlowMap(afterDash) }.getOrNull()?.let { obj ->
                        clashProxyObjectToNode(obj, subId)?.let(result::add)
                    }
                    i++
                    continue
                }
                val entryLines = mutableListOf<Pair<Int, String>>()
                if (afterDash.isNotEmpty()) {
                    entryLines += (entryIndent + 2) to afterDash
                }
                i++
                while (i < lines.size) {
                    val subRaw = lines[i]
                    val subTrim = subRaw.trim()
                    if (subTrim.isEmpty() || subTrim.startsWith("#")) {
                        i++
                        continue
                    }
                    val subIndent = leadingSpaces(subRaw)
                    if (subIndent <= entryIndent) break
                    entryLines += subIndent to subTrim
                    i++
                }
                if (entryLines.isNotEmpty()) {
                    val (obj, _) = parseYamlMappingLines(entryLines, 0, entryLines[0].first, depth = 0)
                    clashProxyObjectToNode(obj, subId)?.let(result::add)
                }
            } else {
                i++
            }
        }
        return result
    }

    private fun leadingSpaces(line: String): Int {
        var count = 0
        for (ch in line) {
            when (ch) {
                ' ' -> count++
                '\t' -> count += 2
                else -> return count
            }
        }
        return count
    }

    private fun stripYamlComment(raw: String): String {
        var inSingle = false
        var inDouble = false
        var escaped = false
        for (i in raw.indices) {
            val ch = raw[i]
            if (escaped) {
                escaped = false
                continue
            }
            if (ch == '\\' && inDouble) {
                escaped = true
                continue
            }
            if (ch == '\'' && !inDouble) inSingle = !inSingle
            else if (ch == '"' && !inSingle) inDouble = !inDouble
            else if (ch == '#' && !inSingle && !inDouble && (i == 0 || raw[i - 1].isWhitespace())) {
                return raw.substring(0, i).trimEnd()
            }
        }
        return raw.trimEnd()
    }

    private fun splitYamlKeyValue(line: String): Pair<String, String>? {
        var inSingle = false
        var inDouble = false
        var escaped = false
        for (i in line.indices) {
            val ch = line[i]
            if (escaped) {
                escaped = false
                continue
            }
            if (ch == '\\' && inDouble) {
                escaped = true
                continue
            }
            if (ch == '\'' && !inDouble) inSingle = !inSingle
            else if (ch == '"' && !inSingle) inDouble = !inDouble
            else if (ch == ':' && !inSingle && !inDouble) {
                if (i + 1 == line.length || line[i + 1].isWhitespace()) {
                    val key = line.substring(0, i).trim().trim('"', '\'')
                    val value = stripYamlComment(line.substring(i + 1).trim())
                    return if (key.isNotEmpty()) key to value else null
                }
            }
        }
        return null
    }

    private fun parseYamlMappingLines(
        lines: List<Pair<Int, String>>,
        startIdx: Int,
        minIndent: Int,
        depth: Int,
    ): Pair<JsonObject, Int> {
        if (depth > MAX_FLOW_DEPTH) return JsonObject(emptyMap()) to lines.size
        val map = linkedMapOf<String, JsonElement>()
        var idx = startIdx
        while (idx < lines.size && map.size < MAX_YAML_KEYS) {
            val (indent, text) = lines[idx]
            if (indent < minIndent) break
            if (text.startsWith("- ") || text == "-") break
            val kv = splitYamlKeyValue(text)
            if (kv == null) {
                idx++
                continue
            }
            val (key, rawVal) = kv
            idx++
            if (rawVal.isEmpty()) {
                // Nested block (mapping or sequence) if the next line is more indented
                // (YAML also allows sequence items at the same indent as the mapping key.)
                if (idx < lines.size && (lines[idx].first > indent || (lines[idx].first == indent && lines[idx].second.startsWith("-")))) {
                    val childIndent = lines[idx].first
                    val childText = lines[idx].second
                    if (childText.startsWith("- ") || childText == "-") {
                        val (arr, nextIdx) = parseYamlSequenceLines(lines, idx, childIndent, depth + 1)
                        if (arr.isNotEmpty()) map[key] = arr
                        idx = nextIdx
                    } else {
                        val (nested, nextIdx) = parseYamlMappingLines(lines, idx, childIndent, depth + 1)
                        if (nested.isNotEmpty()) map[key] = nested
                        idx = nextIdx
                    }
                }
            } else {
                parseYamlScalarOrInline(key, rawVal, depth + 1)?.let { map[key] = it }
            }
        }
        return JsonObject(map) to idx
    }

    private fun parseYamlSequenceLines(
        lines: List<Pair<Int, String>>,
        startIdx: Int,
        minIndent: Int,
        depth: Int,
    ): Pair<JsonArray, Int> {
        if (depth > MAX_FLOW_DEPTH) return JsonArray(emptyList()) to lines.size
        val items = mutableListOf<JsonElement>()
        var idx = startIdx
        while (idx < lines.size && items.size < MAX_YAML_LIST_ITEMS) {
            val (indent, text) = lines[idx]
            if (indent < minIndent) break
            if (!text.startsWith("-")) break
            val after = text.substring(1).trimStart()
            idx++
            if (after.isEmpty()) {
                if (idx < lines.size && lines[idx].first > indent) {
                    val (nested, nextIdx) = parseYamlMappingLines(lines, idx, lines[idx].first, depth + 1)
                    if (nested.isNotEmpty()) items += nested
                    idx = nextIdx
                }
            } else if (splitYamlKeyValue(after) != null && !after.startsWith("{") && !after.startsWith("[")) {
                val subLines = mutableListOf((indent + 2) to after)
                while (idx < lines.size && lines[idx].first > indent) {
                    subLines += lines[idx]
                    idx++
                }
                val (nested, _) = parseYamlMappingLines(subLines, 0, subLines[0].first, depth + 1)
                if (nested.isNotEmpty()) items += nested
            } else {
                parseYamlScalarOrInline("", stripYamlComment(after), depth + 1)?.let(items::add)
            }
        }
        return JsonArray(items) to idx
    }

    private fun parseYamlScalarOrInline(key: String, rawVal: String, depth: Int): JsonElement? {
        if (depth > MAX_FLOW_DEPTH) return null
        val v = rawVal.trim()
        if (v.isEmpty() || v == "null" || v == "~") return null
        if (v.startsWith("{") && v.endsWith("}")) {
            return runCatching { parseInlineFlowMap(v, depth) }.getOrNull()
        }
        if (v.startsWith("[") && v.endsWith("]")) {
            return runCatching { parseInlineFlowArray(v, depth) }.getOrNull()
        }
        val wasQuoted = (v.startsWith('"') && v.endsWith('"') && v.length >= 2) ||
            (v.startsWith('\'') && v.endsWith('\'') && v.length >= 2)
        val unquoted = if (wasQuoted) v.substring(1, v.length - 1) else v
        if (wasQuoted) {
            return if (key == "port") unquoted.toIntOrNull()?.let(::JsonPrimitive) ?: JsonPrimitive(unquoted)
            else JsonPrimitive(unquoted)
        }
        return when {
            key == "port" -> unquoted.toIntOrNull()?.let(::JsonPrimitive) ?: JsonPrimitive(unquoted)
            unquoted.equals("true", true) -> JsonPrimitive(true)
            unquoted.equals("false", true) -> JsonPrimitive(false)
            unquoted.toLongOrNull() != null && key != "short-id" && key != "password" && key != "uuid" ->
                JsonPrimitive(unquoted.toLong())
            else -> JsonPrimitive(unquoted)
        }
    }

    private fun parseInlineFlowArray(raw: String, depth: Int = 0): JsonArray {
        if (depth > MAX_FLOW_DEPTH) return JsonArray(emptyList())
        val inner = raw.trim().removePrefix("[").removeSuffix("]").trim()
        if (inner.isEmpty()) return JsonArray(emptyList())
        val parts = splitFlowItems(inner) ?: return JsonArray(emptyList())
        return JsonArray(parts.take(128).mapNotNull { parseYamlScalarOrInline("", it, depth + 1) })
    }

    private fun splitFlowItems(inner: String): List<String>? {
        val parts = mutableListOf<String>()
        val cur = StringBuilder()
        var inSingle = false
        var inDouble = false
        var depth = 0
        for (ch in inner) {
            when {
                ch == '\'' && !inDouble -> { inSingle = !inSingle; cur.append(ch) }
                ch == '"' && !inSingle -> { inDouble = !inDouble; cur.append(ch) }
                !inSingle && !inDouble && (ch == '{' || ch == '[') -> {
                    depth++
                    if (depth > MAX_FLOW_DEPTH) return null
                    cur.append(ch)
                }
                !inSingle && !inDouble && (ch == '}' || ch == ']') -> {
                    depth--
                    if (depth < 0) return null
                    cur.append(ch)
                }
                !inSingle && !inDouble && depth == 0 && ch == ',' -> {
                    parts.add(cur.toString().trim())
                    cur.clear()
                }
                else -> cur.append(ch)
            }
        }
        if (cur.isNotEmpty()) parts.add(cur.toString().trim())
        return parts
    }

    private fun parseInlineFlowMap(raw: String, depth: Int = 0): JsonObject {
        if (depth > MAX_FLOW_DEPTH) return JsonObject(emptyMap())
        val inner = raw.trim().removePrefix("{").removeSuffix("}")
        val parts = splitFlowItems(inner) ?: return JsonObject(emptyMap())
        val map = linkedMapOf<String, JsonElement>()
        parts.take(64).forEach { p ->
            val kv = splitYamlKeyValue(p) ?: return@forEach
            parseYamlScalarOrInline(kv.first, kv.second, depth + 1)?.let { map[kv.first] = it }
        }
        return JsonObject(map)
    }

    private fun clashProxyObjectToNode(obj: JsonObject, subId: String): ServerNode? {
        val type = obj["type"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.lowercase(Locale.ROOT) ?: return null
        val server = obj["server"]?.let { (it as? JsonPrimitive)?.contentOrNull } ?: return null
        val port = obj["port"]?.let { (it as? JsonPrimitive)?.intOrNull } ?: return null
        if (!isValidServerHost(server) || port !in 1..65535) return null
        if (type == "direct" || type == "reject" || type == "vmess") return null
        val rawName = obj["name"]?.let { (it as? JsonPrimitive)?.contentOrNull }.orEmpty().ifBlank { "$server:$port" }
        val cc = detectCountryCode(rawName)
        val city = cleanNodeName(rawName, cc)
        val obfs = obj["obfs"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() }
        val obfsPw = obj["obfs-password"]?.let { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
        val net = obj["network"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() }
            ?: if (type == "hysteria2" || type == "tuic") "udp" else "tcp"
        val realityObj = obj["reality-opts"] as? JsonObject
        val realityPk = realityObj?.get("public-key")?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() }
        val realitySid = realityObj?.get("short-id")?.let { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
        val xhttpObj = obj["xhttp-opts"] as? JsonObject
        val wsObj = obj["ws-opts"] as? JsonObject
        val grpcObj = obj["grpc-opts"] as? JsonObject
        val alpn = when (val a = obj["alpn"]) {
            is JsonArray -> a.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.takeIf(String::isNotBlank) }
            is JsonPrimitive -> a.contentOrNull?.takeIf(String::isNotBlank)?.let(::listOf).orEmpty()
            else -> emptyList()
        }
        val fp = obj["client-fingerprint"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() }
        val flow = obj["flow"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() }
        val protoLabel = when (type) {
            "hysteria2" -> when {
                obfs.equals("webrtc", true) -> "Hy2 · WebRTC"
                obfs.equals("gecko", true) -> "Hysteria 2 + Gecko"
                else -> "Hysteria 2"
            }
            "vless" -> when {
                realityObj != null && (net.equals("xhttp", true) || net.equals("splithttp", true)) -> "VLESS REALITY XHTTP"
                realityObj != null -> "VLESS REALITY"
                else -> "VLESS TLS"
            }
            "trojan" -> "Trojan TLS"
            "ss" -> "Shadowsocks"
            "tuic" -> "TUIC v5"
            "wireguard" -> "WireGuard"
            else -> type.uppercase(Locale.ROOT)
        }
        val transportLabel = when {
            type == "hysteria2" -> "QUIC · UDP"
            type == "tuic" -> "QUIC · BBR"
            net.equals("xhttp", true) || net.equals("splithttp", true) -> "XHTTP · TLS"
            net.equals("ws", true) -> "WebSocket"
            net.equals("grpc", true) -> "gRPC"
            flow?.contains("vision", true) == true -> "TCP · Vision"
            else -> net.uppercase(Locale.ROOT)
        }
        return ServerNode(
            id = stableId("clash|$type|$server|$port|$city"),
            code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
            countryCode = cc,
            city = city,
            country = countryLabel(cc),
            protocolKind = type,
            protocolLabel = protoLabel,
            transport = transportLabel,
            security = obfs?.let { "Obfs: $it" }
                ?: if (realityObj != null) "REALITY${fp?.let { " · $it" }.orEmpty()}" else "TLS 1.3",
            sni = obj["sni"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() }
                ?: obj["servername"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() }
                ?: "—",
            endpoint = "$server:$port",
            server = server,
            port = port,
            basePingMs = 0,
            loadPercent = 0,
            subscriptionId = subId,
            credential = obj["uuid"]?.let { (it as? JsonPrimitive)?.contentOrNull }
                ?: obj["password"]?.let { (it as? JsonPrimitive)?.contentOrNull }
                ?: obj["private-key"]?.let { (it as? JsonPrimitive)?.contentOrNull }
                .orEmpty(),
            flow = flow,
            tls = (obj["tls"] as? JsonPrimitive)?.booleanOrNull ?: (type in setOf("hysteria2", "trojan", "tuic")),
            alpn = alpn,
            fingerprint = fp,
            skipCertVerify = (obj["skip-cert-verify"] as? JsonPrimitive)?.booleanOrNull ?: false,
            insecure = (obj["skip-cert-verify"] as? JsonPrimitive)?.booleanOrNull ?: false,
            obfsKind = obfs,
            obfsPassword = obfsPw,
            obfsStrict = obj["obfs-strict"]?.let { (it as? JsonPrimitive)?.booleanOrNull },
            backupPorts = obj["backup-ports"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() },
            congestionController = obj["congestion-controller"]?.let { (it as? JsonPrimitive)?.contentOrNull }?.takeIf { it.isNotBlank() },
            realityPublicKey = realityPk,
            realityShortId = realitySid,
            network = net,
            transportPath = xhttpObj?.get("path")?.let { (it as? JsonPrimitive)?.contentOrNull }
                ?: wsObj?.get("path")?.let { (it as? JsonPrimitive)?.contentOrNull },
            transportHost = xhttpObj?.get("host")?.let { (it as? JsonPrimitive)?.contentOrNull },
            transportMode = xhttpObj?.get("mode")?.let { (it as? JsonPrimitive)?.contentOrNull },
            serviceName = grpcObj?.get("grpc-service-name")?.let { (it as? JsonPrimitive)?.contentOrNull },
            rawProxyJson = obj.toString(),
        )
    }

    private fun tryDecodeBase64(input: String): String? {
        if (input.length > MAX_SUBSCRIPTION_BYTES) return null
        // Pre-validate alphabet before allocating compact copy (prevents Base64 DoS spikes)
        if (!base64AlphabetRegex.matches(input)) return null
        val compact = input.filterNot { it.isWhitespace() }
        if (compact.length < 16 || compact.length > MAX_SUBSCRIPTION_BYTES) return null
        val candidates = listOf(
            { Base64.getDecoder().decode(compact) },
            { Base64.getUrlDecoder().decode(compact) },
            {
                val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
                Base64.getDecoder().decode(padded)
            },
            {
                val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
                Base64.getUrlDecoder().decode(padded)
            },
        )
        for (fn in candidates) {
            val bytes = runCatching(fn).getOrNull() ?: continue
            if (bytes.size > MAX_SUBSCRIPTION_BYTES) continue
            val text = bytes.toString(StandardCharsets.UTF_8)
            if (text.contains("://") || text.contains("proxies:", ignoreCase = true)) return text
        }
        return null
    }

    // =========================================================================
    // Smart one-time read-only import from RemontyashConnect config.json (zero writes!)
    // =========================================================================
    data class RemontyashImportBundle(
        val subscriptions: List<Subscription>,
        val nodes: List<ServerNode>,
        val rules: List<CustomRule> = emptyList(),
        val favoriteIds: Set<String> = emptySet(),
        val selectedNodeId: String = "",
        val routingMode: String? = null,
        val connectionMode: String? = null,
        val dnsPreset: String? = null,
        val fakeIpEnabled: Boolean? = null,
        val adblockEnabled: Boolean? = null,
        val killSwitchEnabled: Boolean? = null,
        val allowLanEnabled: Boolean? = null,
        val autoConnectOnStart: Boolean? = null,
        val autoStartWindows: Boolean? = null,
        val autoFastestEnabled: Boolean? = null,
        val customDohUrl: String? = null,
        val tunStack: String? = null,
        val fingerprint: String? = null,
        val fragmentEnabled: Boolean? = null,
        val singMuxEnabled: Boolean? = null,
        val fixedMixedPort: Int? = null,
    )

    fun readOnlyImportFromRemontyashConnect(path: Path): Pair<List<Subscription>, List<ServerNode>>? =
        parseRemontyashConnectConfig(path)?.let { it.subscriptions to it.nodes }

    fun parseRemontyashConnectConfig(path: Path): RemontyashImportBundle? {
        if (!AssetIntegrity.isRegularNonReparseFile(path)) return null
        val size = runCatching { Files.size(path) }.getOrDefault(Long.MAX_VALUE)
        if (size <= 0L || size > MAX_STATE_BYTES) return null
        return runCatching {
            val root = json.parseToJsonElement(Files.readString(path, StandardCharsets.UTF_8)).jsonObject
            val subsArr = root["subscriptions"] as? JsonArray ?: JsonArray(emptyList())
            val nodesArr = root["nodes"] as? JsonArray ?: JsonArray(emptyList())

            val subs = subsArr.mapNotNull { el ->
                val o = el as? JsonObject ?: return@mapNotNull null
                val id = o.str("id") ?: return@mapNotNull null
                val name = o.str("name") ?: "Подписка"
                val used = o.lng("used_bytes") ?: 0L
                val total = o.lng("total_bytes") ?: 0L
                val interval = parseProfileUpdateIntervalHours(
                    o.str("update_interval_hours") ?: o.int("update_interval_hours")?.toString(),
                ) ?: DEFAULT_UPDATE_INTERVAL_HOURS
                Subscription(
                    id = id,
                    name = name,
                    url = o.str("url").orEmpty(),
                    urlHint = o.str("url").orEmpty().removePrefix("https://").removePrefix("http://").take(34),
                    updatedLabel = o.str("updated_at") ?: "импорт",
                    nodeCount = o.int("node_count") ?: 0,
                    usedGb = used / (1024f * 1024f * 1024f),
                    totalGb = if (total > 0L) total / (1024f * 1024f * 1024f) else 0f,
                    expireLabel = formatExpire(o.lng("expire_ts")),
                    updateIntervalHours = interval,
                )
            }

            val nodes = nodesArr.mapNotNull { el ->
                val o = el as? JsonObject ?: return@mapNotNull null
                val id = o.str("id") ?: return@mapNotNull null
                val server = o.str("server") ?: return@mapNotNull null
                val port = o.int("port") ?: return@mapNotNull null
                if (!isValidServerHost(server) || port !in 1..65535) return@mapNotNull null
                val rawName = o.str("name") ?: "$server:$port"
                val cc = o.str("country_code")?.uppercase(Locale.ROOT)?.ifBlank { null } ?: detectCountryCode(rawName)
                val city = cleanNodeName(rawName, cc)
                val protoRaw = o.str("protocol")?.lowercase(Locale.ROOT).orEmpty()
                val protoKind = when (protoRaw) {
                    "hysteria2" -> "hysteria2"
                    "vless" -> "vless"
                    "trojan" -> "trojan"
                    "shadowsocks", "ss" -> "ss"
                    "tuic" -> "tuic"
                    "wireguard" -> "wireguard"
                    "anytls" -> "anytls"
                    "socks5" -> "socks5"
                    "http" -> "http"
                    else -> protoRaw.ifBlank { "vless" }
                }
                val obfsObj = o["obfs"] as? JsonObject
                val realityObj = o["reality"] as? JsonObject
                val transportObj = o["transport"] as? JsonObject
                val net = transportObj?.str("network")?.lowercase(Locale.ROOT).orEmpty().ifBlank {
                    if (protoKind == "hysteria2" || protoKind == "tuic") "udp" else "tcp"
                }
                val obfsKind = obfsObj?.str("kind")?.ifBlank { null }
                val protoLabel = when (protoKind) {
                    "hysteria2" -> when {
                        obfsKind.equals("webrtc", true) -> "Hy2 · WebRTC"
                        obfsKind.equals("gecko", true) -> "Hysteria 2 + Gecko"
                        else -> "Hysteria 2"
                    }
                    "vless" -> when {
                        realityObj != null && (net == "xhttp" || net == "splithttp") -> "VLESS REALITY XHTTP"
                        realityObj != null -> "VLESS REALITY"
                        else -> "VLESS TLS"
                    }
                    "trojan" -> "Trojan TLS"
                    "ss" -> "Shadowsocks"
                    "tuic" -> "TUIC v5"
                    "wireguard" -> "WireGuard"
                    else -> protoKind.uppercase(Locale.ROOT)
                }
                val transportLabel = when {
                    protoKind == "hysteria2" -> "QUIC · UDP"
                    protoKind == "tuic" -> "QUIC · BBR"
                    net == "xhttp" || net == "splithttp" -> "XHTTP · TLS"
                    net == "ws" -> "WebSocket"
                    net == "grpc" -> "gRPC"
                    o.str("flow")?.contains("vision") == true -> "TCP · Vision"
                    else -> net.uppercase(Locale.ROOT)
                }
                val alpn = (o["alpn"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
                ServerNode(
                    id = id,
                    code = if (cc != "XX") cc else city.take(3).uppercase(Locale.ROOT),
                    countryCode = cc,
                    city = city,
                    country = countryLabel(cc),
                    protocolKind = protoKind,
                    protocolLabel = protoLabel,
                    transport = transportLabel,
                    security = obfsKind?.let { "Obfs: $it" }
                        ?: if (realityObj != null) "REALITY${o.str("fingerprint")?.let { " · $it" }.orEmpty()}" else "TLS 1.3",
                    sni = o.str("sni")?.ifBlank { null } ?: "—",
                    endpoint = "$server:$port",
                    server = server,
                    port = port,
                    basePingMs = (o.int("delay_ms") ?: 0).coerceAtLeast(0),
                    loadPercent = 0,
                    subscriptionId = o.str("sub_id") ?: subs.firstOrNull()?.id.orEmpty(),
                    credential = o.str("credential").orEmpty(),
                    flow = o.str("flow")?.ifBlank { null },
                    tls = o.bool("tls") ?: true,
                    alpn = alpn,
                    fingerprint = o.str("fingerprint")?.ifBlank { null },
                    skipCertVerify = o.bool("skip_cert_verify") ?: false,
                    insecure = o.bool("insecure") ?: false,
                    pinSha256 = o.str("pin_sha256")?.ifBlank { null },
                    mport = o.str("mport")?.ifBlank { null },
                    upMbps = o.int("up_mbps"),
                    downMbps = o.int("down_mbps"),
                    obfsKind = obfsKind,
                    obfsPassword = obfsObj?.str("password").orEmpty(),
                    obfsMinPacketSize = obfsObj?.int("min_packet_size"),
                    obfsMaxPacketSize = obfsObj?.int("max_packet_size"),
                    realityPublicKey = realityObj?.str("public_key")?.ifBlank { null },
                    realityShortId = realityObj?.str("short_id").orEmpty(),
                    network = net,
                    transportPath = transportObj?.str("path")?.ifBlank { null },
                    transportHost = transportObj?.str("host")?.ifBlank { null },
                    transportMode = transportObj?.str("mode")?.ifBlank { null },
                    serviceName = transportObj?.str("service_name")?.ifBlank { null },
                    cipher = o.str("cipher")?.ifBlank { null },
                    rawUri = o.str("raw_uri")?.ifBlank { null },
                    rawProxyJson = (o["raw_proxy_config"] as? JsonObject)?.toString(),
                    extraParamsJson = (o["extra_params"] as? JsonObject)?.toString(),
                )
            }

            val nodeIds = nodes.map { it.id }.toSet()
            val rulesArr = (root["rules"] as? JsonArray) ?: (root["custom_rules"] as? JsonArray) ?: JsonArray(emptyList())
            val rules = rulesArr.mapNotNull { el ->
                val o = el as? JsonObject ?: return@mapNotNull null
                val rawVal = (o.str("value") ?: o.str("pattern") ?: o.str("target"))?.trim().orEmpty()
                if (rawVal.isEmpty()) return@mapNotNull null
                val kindRaw = (o.str("kind") ?: o.str("type")).orEmpty().lowercase(Locale.ROOT)
                val kind = when (kindRaw) {
                    "domain", "exact" -> RuleKind.Domain
                    "domain_suffix", "domain-suffix", "domainsuffix", "suffix" -> RuleKind.DomainSuffix
                    "ip_cidr", "ip-cidr", "ipcidr", "cidr" -> RuleKind.IpCidr
                    "process", "process_name", "process-name", "processname", "app" -> RuleKind.ProcessName
                    else -> when {
                        rawVal.contains("/") -> RuleKind.IpCidr
                        rawVal.endsWith(".exe", true) -> RuleKind.ProcessName
                        else -> RuleKind.DomainSuffix
                    }
                }
                val actionRaw = (o.str("action") ?: o.str("policy")).orEmpty().lowercase(Locale.ROOT)
                val action = when (actionRaw) {
                    "direct", "bypass" -> RuleAction.Direct
                    "reject", "block" -> RuleAction.Reject
                    else -> RuleAction.Proxy
                }
                val enabled = o.bool("enabled") ?: true
                val id = o.str("id")?.takeIf { it.isNotBlank() } ?: "rc-${stableId("$kind|$rawVal|$action")}"
                CustomRule(id = id, kind = kind, value = rawVal, action = action, enabled = enabled)
            }

            val favArr = (root["favorite_ids"] as? JsonArray)
                ?: (root["favorites"] as? JsonArray)
                ?: (root["favorite_node_ids"] as? JsonArray)
            val favs = favArr?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                ?.filter { it in nodeIds }
                ?.toSet()
                .orEmpty()

            val selectedId = (root.str("selected_node_id") ?: root.str("active_node_id"))
                ?.takeIf { it in nodeIds }
                .orEmpty()

            val settingsObj = root["settings"] as? JsonObject
            fun sStr(vararg keys: String): String? =
                keys.firstNotNullOfOrNull { root.str(it)?.takeIf(String::isNotBlank) }
                    ?: keys.firstNotNullOfOrNull { settingsObj?.str(it)?.takeIf(String::isNotBlank) }
            fun sBool(vararg keys: String): Boolean? =
                keys.firstNotNullOfOrNull { root.bool(it) }
                    ?: keys.firstNotNullOfOrNull { settingsObj?.bool(it) }
            fun sInt(vararg keys: String): Int? =
                keys.firstNotNullOfOrNull { root.int(it) }
                    ?: keys.firstNotNullOfOrNull { settingsObj?.int(it) }

            val routingMode = when (sStr("routing_mode", "routingMode", "route_mode")?.lowercase(Locale.ROOT)) {
                "allexceptru", "all_except_ru", "bypass_ru", "ru_direct", "direct_ru" -> "AllExceptRu"
                "rublocked", "ru_blocked", "blocked", "split" -> "RuBlocked"
                "global", "all" -> "Global"
                "onlyru", "only_ru", "ru_only" -> "OnlyRu"
                else -> null
            }
            val connectionMode = when (sStr("connection_mode", "connectionMode", "mode")?.lowercase(Locale.ROOT)) {
                "vpntun", "vpn_tun", "tun", "wintun" -> "VpnTun"
                "systemproxy", "system_proxy", "proxy" -> "SystemProxy"
                "local", "socks" -> "Local"
                else -> null
            }
            val dnsPreset = when (sStr("dns_preset", "dnsPreset", "dns")?.lowercase(Locale.ROOT)) {
                "yandex", "yandexdoh", "yandex_doh" -> "YandexDoh"
                "cloudflare", "cf" -> "Cloudflare"
                "quad9" -> "Quad9"
                "adguard" -> "AdGuard"
                else -> null
            }
            val tunStack = when (sStr("tun_stack", "tunStack")?.lowercase(Locale.ROOT)) {
                "mixed" -> "Mixed"
                "system" -> "System"
                "gvisor" -> "Gvisor"
                else -> null
            }
            val fingerprint = when (sStr("fingerprint", "client_fingerprint")?.lowercase(Locale.ROOT)) {
                "chrome" -> "Chrome"
                "firefox" -> "Firefox"
                "safari" -> "Safari"
                "random" -> "Random"
                else -> null
            }
            val customDoh = sStr("custom_doh_url", "customDohUrl", "doh_url")?.let { candidate ->
                runCatching { validateCustomDohUrl(candidate, skipDnsLookup = true).toString() }.getOrNull()
            }
            val mixedPort = sInt("fixed_mixed_port", "fixedMixedPort", "mixed_port")?.takeIf { it in 1024..65535 }

            if (subs.isEmpty() && nodes.isEmpty() && rules.isEmpty()) null
            else RemontyashImportBundle(
                subscriptions = subs,
                nodes = nodes,
                rules = rules,
                favoriteIds = favs,
                selectedNodeId = selectedId,
                routingMode = routingMode,
                connectionMode = connectionMode,
                dnsPreset = dnsPreset,
                fakeIpEnabled = sBool("fake_ip", "fake_ip_enabled", "fakeIpEnabled"),
                adblockEnabled = sBool("adblock", "adblock_enabled", "adblockEnabled"),
                killSwitchEnabled = sBool("kill_switch", "kill_switch_enabled", "killSwitchEnabled"),
                allowLanEnabled = sBool("allow_lan", "allow_lan_enabled", "allowLanEnabled"),
                autoConnectOnStart = sBool("auto_connect", "auto_connect_on_start", "autoConnectOnStart"),
                autoStartWindows = sBool("auto_start", "autostart", "launch_on_startup", "auto_start_windows", "autoStartWindows"),
                autoFastestEnabled = sBool("auto_fastest", "auto_fastest_enabled", "autoFastestEnabled"),
                customDohUrl = customDoh,
                tunStack = tunStack,
                fingerprint = fingerprint,
                fragmentEnabled = sBool("fragment", "fragment_enabled", "fragmentEnabled"),
                singMuxEnabled = sBool("sing_mux", "sing_mux_enabled", "singMuxEnabled", "mux"),
                fixedMixedPort = mixedPort,
            )
        }.getOrNull()
    }

    fun atomicWrite(path: Path, text: String) {
        WindowsSystemBridge.writeProtectedFile(
            path = path,
            bytes = text.toByteArray(StandardCharsets.UTF_8),
            adminOnlyWhenElevated = false,
        )
    }

    fun loadState(path: Path): PersistedAppData? {
        if (!AssetIntegrity.isRegularNonReparseFile(path)) return null
        val size = runCatching { Files.size(path) }.getOrDefault(Long.MAX_VALUE)
        if (size <= 0L || size > MAX_STATE_BYTES * 2L) return null
        val raw = runCatching { Files.readString(path, StandardCharsets.UTF_8) }.getOrNull() ?: return null
        val decrypted = if (WindowsDpapiStorage.isEncrypted(raw)) {
            WindowsDpapiStorage.unprotectUtf8(raw) ?: return null
        } else {
            raw
        }
        val parsed = runCatching { json.decodeFromString<PersistedAppData>(decrypted) }.getOrNull() ?: return null
        // Transparently migrate legacy plaintext state.json to DPAPI-protected storage
        if (!WindowsDpapiStorage.isEncrypted(raw)) {
            runCatching { saveState(path, parsed) }
        }
        return parsed
    }

    fun saveState(path: Path, data: PersistedAppData): Boolean =
        saveStateWithProtector(path, data, WindowsDpapiStorage::protectUtf8)

    /**
     * Fail-closed state persistence (WIN-H4): NEVER writes plaintext credentials/URLs/UUIDs
     * to `state.json` when DPAPI protection fails. Returns `false` and preserves any existing
     * encrypted file on disk.
     */
    internal fun saveStateWithProtector(
        path: Path,
        data: PersistedAppData,
        protectFn: (String) -> String?,
    ): Boolean {
        return try {
            val plaintext = json.encodeToString(PersistedAppData.serializer(), data)
            val encrypted = protectFn(plaintext)
            if (encrypted.isNullOrBlank() || !WindowsDpapiStorage.isEncrypted(encrypted)) {
                return false
            }
            atomicWrite(path, encrypted)
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun JsonObject.str(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull
    private fun JsonObject.int(key: String): Int? = (this[key] as? JsonPrimitive)?.intOrNull
    private fun JsonObject.lng(key: String): Long? = (this[key] as? JsonPrimitive)?.longOrNull
    private fun JsonObject.bool(key: String): Boolean? = (this[key] as? JsonPrimitive)?.booleanOrNull
}

fun ServerNode.toPersisted() = PersistedNode(
    id = id, code = code, countryCode = countryCode, city = city, country = country,
    protocolKind = protocolKind, protocolLabel = protocolLabel, transport = transport,
    security = security, sni = sni, endpoint = endpoint, server = server, port = port,
    basePingMs = basePingMs, subscriptionId = subscriptionId, credential = credential,
    flow = flow, tls = tls, alpn = alpn, fingerprint = fingerprint,
    skipCertVerify = skipCertVerify, insecure = insecure, pinSha256 = pinSha256,
    mport = mport, upMbps = upMbps, downMbps = downMbps, obfsKind = obfsKind,
    obfsPassword = obfsPassword, obfsStrict = obfsStrict, backupPorts = backupPorts,
    congestionController = congestionController, obfsMinPacketSize = obfsMinPacketSize,
    obfsMaxPacketSize = obfsMaxPacketSize, realityPublicKey = realityPublicKey,
    realityShortId = realityShortId, network = network, transportPath = transportPath,
    transportHost = transportHost, transportMode = transportMode, serviceName = serviceName,
    cipher = cipher, turnSource = turnSource, turnLink = turnLink, turnStreams = turnStreams,
    turnTransport = turnTransport, turnMtu = turnMtu, turnWatchdogSec = turnWatchdogSec,
    turnInner = turnInner, turnIp = turnIp, turnBrokerUrl = turnBrokerUrl, turnBrokerKey = turnBrokerKey,
    rawUri = rawUri, rawProxyJson = rawProxyJson, extraParamsJson = extraParamsJson,
)

fun PersistedNode.toRuntime() = ServerNode(
    id = id, code = code, countryCode = countryCode, city = city, country = country,
    protocolKind = protocolKind, protocolLabel = protocolLabel, transport = transport,
    security = security, sni = sni, endpoint = endpoint, server = server, port = port,
    basePingMs = basePingMs, loadPercent = 0, subscriptionId = subscriptionId,
    credential = credential, flow = flow, tls = tls, alpn = alpn, fingerprint = fingerprint,
    skipCertVerify = skipCertVerify, insecure = insecure, pinSha256 = pinSha256,
    mport = mport, upMbps = upMbps, downMbps = downMbps, obfsKind = obfsKind,
    obfsPassword = obfsPassword, obfsStrict = obfsStrict, backupPorts = backupPorts,
    congestionController = congestionController, obfsMinPacketSize = obfsMinPacketSize,
    obfsMaxPacketSize = obfsMaxPacketSize, realityPublicKey = realityPublicKey,
    realityShortId = realityShortId, network = network, transportPath = transportPath,
    transportHost = transportHost, transportMode = transportMode, serviceName = serviceName,
    cipher = cipher, turnSource = turnSource, turnLink = turnLink, turnStreams = turnStreams,
    turnTransport = turnTransport, turnMtu = turnMtu, turnWatchdogSec = turnWatchdogSec,
    turnInner = turnInner, turnIp = turnIp, turnBrokerUrl = turnBrokerUrl, turnBrokerKey = turnBrokerKey,
    rawUri = rawUri, rawProxyJson = rawProxyJson, extraParamsJson = extraParamsJson,
)

fun Subscription.toPersisted() = PersistedSubscription(
    id = id, name = name, url = url, updatedLabel = updatedLabel,
    nodeCount = nodeCount, usedGb = usedGb, totalGb = totalGb, expireLabel = expireLabel,
    lastUpdatedEpochMs = lastUpdatedEpochMs,
    updateIntervalHours = updateIntervalHours.coerceIn(
        SubscriptionParser.MIN_UPDATE_INTERVAL_HOURS,
        SubscriptionParser.MAX_UPDATE_INTERVAL_HOURS,
    ),
)

fun PersistedSubscription.toRuntime() = Subscription(
    id = id, name = name, url = url,
    urlHint = url.removePrefix("https://").removePrefix("http://").take(34),
    updatedLabel = updatedLabel, nodeCount = nodeCount, usedGb = usedGb,
    totalGb = totalGb, expireLabel = expireLabel,
    lastUpdatedEpochMs = lastUpdatedEpochMs,
    updateIntervalHours = updateIntervalHours.coerceIn(
        SubscriptionParser.MIN_UPDATE_INTERVAL_HOURS,
        SubscriptionParser.MAX_UPDATE_INTERVAL_HOURS,
    ),
)

fun CustomRule.toPersisted() = PersistedRule(id, kind.name, value, action.name, enabled)
fun PersistedRule.toRuntime() = CustomRule(
    id = id,
    kind = runCatching { RuleKind.valueOf(kind) }.getOrDefault(RuleKind.DomainSuffix),
    value = value,
    action = runCatching { RuleAction.valueOf(action) }.getOrDefault(RuleAction.Proxy),
    enabled = enabled,
)
