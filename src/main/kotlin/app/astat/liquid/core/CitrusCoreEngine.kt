package app.astat.liquid.core

import app.astat.liquid.model.ActiveConnection
import app.astat.liquid.model.AutoGoal
import app.astat.liquid.model.BackdropPreset
import app.astat.liquid.model.BackdropShape
import app.astat.liquid.model.BypassRightTab
import app.astat.liquid.model.ClientFingerprint
import app.astat.liquid.model.ConnectionMode
import app.astat.liquid.model.CustomRule
import app.astat.liquid.model.DnsPreset
import app.astat.liquid.model.EngineLogLine
import app.astat.liquid.model.GraphicsMode
import app.astat.liquid.model.LogFilter
import app.astat.liquid.model.LogLevel
import app.astat.liquid.model.NodeHealth
import app.astat.liquid.model.RoutingMode
import app.astat.liquid.model.RuleAction
import app.astat.liquid.model.RuleKind
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.Subscription
import app.astat.liquid.model.TrafficSample
import app.astat.liquid.model.TunStack
import app.astat.liquid.model.VpnStatus
import app.astat.liquid.model.VpnUiState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.max

/**
 * Real Citrus VPN Core Engine for ASTAT Liquid PC:
 * - Unified `lifecycleMutex` + `operationGeneration` covering connect, disconnect, hot-switch,
 *   Zapret toggle/preset change, crash recovery, and shutdown (WIN-H1/H2/M3/M4/M5/M6).
 * - Strictly mutually exclusive Zapret vs ALL VPN modes (`VpnTun`, `SystemProxy`, `Local`).
 * - Lumen-style `ExternalConflictGuard` check inside `lifecycleMutex` before starting VPN or Zapret.
 * - Coalesced `persistMutex`-serialized DPAPI persistence (WIN-M2) with fail-closed encryption (WIN-H4).
 * - Real `HKCU\...\Run` autostart management (no Admin needed).
 * - Uses `ASTATService` Named Pipe IPC (`ServiceIpcClient`) when installed; safe direct fallback for Admin/portable dev.
 * - Dedicated daemon log reader threads (WIN-L7).
 */
class CitrusCoreEngine : Closeable {
    companion object {
        const val APP_VERSION = "7.0.0"
        const val APP_CODENAME = "Prism"
        private const val MAX_LOG_LINES = 2000
        internal const val PING_CONCURRENCY = 10
        internal const val PING_SILENT_RELEASE_MS = 1500L
        internal const val PING_MAX_OPEN_PROBES = 30
        internal const val CITRUS_DETAIL_DELAY_URL = "https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204"
        internal const val CITRUS_FALLBACK_DELAY_URL = "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"
        private const val ACTIVE_RETRY_WAIT_MS = 800L
        private const val DEAD_FAILURE_THRESHOLD = 2
        private val udpOnlyProtocols = setOf("hysteria2", "tuic", "wireguard", "vkturn")

        internal data class DelayProbeResult(
            val delayMs: Int,
            val jitterMs: Int = 0,
            val cached: Boolean = false,
            val url: String = "",
            val raced: Boolean = false,
        )

        internal fun parseDelayResponseJson(body: String): DelayProbeResult? = runCatching {
            val obj = SubscriptionParser.json.parseToJsonElement(body).jsonObject
            val delayMs = (obj["delay"] as? JsonPrimitive)?.intOrNull?.takeIf { it > 0 } ?: return null
            val jitterMs = (obj["jitterMs"] as? JsonPrimitive)?.intOrNull?.coerceAtLeast(0)
                ?: (obj["jitter_ms"] as? JsonPrimitive)?.intOrNull?.coerceAtLeast(0)
                ?: 0
            val cached = (obj["cached"] as? JsonPrimitive)?.booleanOrNull ?: false
            val url = (obj["url"] as? JsonPrimitive)?.contentOrNull ?: ""
            val raced = (obj["raced"] as? JsonPrimitive)?.booleanOrNull ?: false
            DelayProbeResult(delayMs = delayMs, jitterMs = jitterMs, cached = cached, url = url, raced = raced)
        }.getOrNull()

        internal fun parseInUseNames(root: JsonObject): Set<String> {
            val proxies = root["proxies"] as? JsonObject ?: return emptySet()
            val out = linkedSetOf<String>()
            proxies.forEach { (name, el) ->
                val obj = el as? JsonObject ?: return@forEach
                val inUseEl = obj["inUse"] ?: obj["in_use"]
                when (inUseEl) {
                    is JsonPrimitive -> {
                        if (inUseEl.booleanOrNull == true) out.add(name)
                        else inUseEl.contentOrNull?.trim()?.takeIf { it.isNotEmpty() && it != "false" && it != "0" }?.let(out::add)
                    }
                    is JsonArray -> {
                        inUseEl.forEach { item ->
                            (item as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }?.let(out::add)
                        }
                    }
                    else -> Unit
                }
            }
            return out
        }

        internal fun isSubscriptionFeedInput(raw: String): Boolean {
            val trimmed = raw.trim()
            if (!trimmed.startsWith("http://", true) && !trimmed.startsWith("https://", true)) return false
            if (trimmed.contains('\n') || trimmed.contains('\r')) return false
            val uri = runCatching { URI.create(trimmed) }.getOrNull() ?: return true
            // Plain http(s)://user:pass@host:port is a proxy node URI, NOT a subscription feed
            return uri.rawUserInfo.isNullOrEmpty()
        }

        // Pinned Ed25519 public key (Base64 raw 32 bytes) for signed manifest.json verification.
        internal const val PINNED_RELEASE_PUBKEY_BASE64 = "dfu9xgZXumuuJe9m1Il3knt1pLXkJIEaNkqL6OqjWRo="
        private const val AUTO_UPDATE_CHECK_INTERVAL_MS = 30L * 60L * 1000L
        private const val DEFAULT_RELEASE_URL = "https://github.com/TheFunder/ASTAT/releases/latest"
        private const val MAX_UPDATE_REDIRECTS = 5
        private const val PERSIST_DEBOUNCE_MS = 250L
        private const val DPAPI_WARN_COOLDOWN_NANOS = 30_000_000_000L

        private val releaseUrlRegex = Regex("""^https://github\.com/TheFunder/ASTAT/releases/(?:latest|tag/[A-Za-z0-9._-]+)$""")
        private val assetUrlRegex = Regex("""^https://github\.com/TheFunder/ASTAT/releases/download/[A-Za-z0-9._\-]+/[A-Za-z0-9._\-]+$""")
        private val allowedUpdateRedirectHosts = setOf(
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        )
        private val redirectStatusCodes = setOf(301, 302, 303, 307, 308)

        internal fun isAllowedUpdateUrl(raw: String, allowApiHost: Boolean = false): Boolean {
            if (raw.isEmpty() || raw.length > 2048) return false
            if (raw.any { it.code < 0x20 || it.code == 0x7F || it == '\\' }) return false
            val uri = runCatching { URI.create(raw) }.getOrNull() ?: return false
            if (!uri.scheme.equals("https", ignoreCase = true)) return false
            if (!uri.rawUserInfo.isNullOrEmpty()) return false
            if (uri.port != -1) return false
            val host = uri.host?.lowercase(Locale.ROOT) ?: return false
            val path = uri.rawPath.orEmpty()
            return when {
                host == "api.github.com" -> allowApiHost && path.startsWith("/repos/TheFunder/ASTAT/")
                host == "github.com" -> path.startsWith("/TheFunder/ASTAT/")
                host in allowedUpdateRedirectHosts -> true
                else -> false
            }
        }

        internal fun isNewerSemver(candidateRaw: String, currentRaw: String): Boolean {
            val trimmed = candidateRaw.trim().removePrefix("v").removePrefix("V")
            if (trimmed.contains('-')) return false
            fun parts(s: String): List<Int> = s
                .substringBefore('+')
                .split('.')
                .mapNotNull { it.toIntOrNull() }
            val a = parts(trimmed)
            val b = parts(currentRaw.trim().removePrefix("v").removePrefix("V"))
            if (a.isEmpty()) return false
            val len = max(a.size, b.size)
            for (i in 0 until len) {
                val av = a.getOrElse(i) { 0 }
                val bv = b.getOrElse(i) { 0 }
                if (av != bv) return av > bv
            }
            return false
        }

        /**
         * Pure helper for WIN-M1: returns `state` unchanged if `subId` was already deleted
         * while the refresh request was in flight (prevents node resurrection).
         */
        internal fun applySubscriptionRefreshResult(
            state: VpnUiState,
            subId: String,
            fetched: SubscriptionFetchOutput,
            updatedAtLabel: String = SubscriptionParser.nowShortTime(),
            updatedEpochMs: Long = System.currentTimeMillis(),
        ): VpnUiState {
            if (state.subscriptions.none { it.id == subId }) return state
            val nextNodes = state.nodes.filterNot { it.subscriptionId == subId } + fetched.nodes
            val selId = state.selectedNodeId.takeIf { id -> nextNodes.any { it.id == id } } ?: nextNodes.firstOrNull()?.id.orEmpty()
            val inspId = state.inspectedNodeId.takeIf { id -> nextNodes.any { it.id == id } } ?: selId
            return state.copy(
                subscriptions = state.subscriptions.map {
                    if (it.id == subId) it.copy(
                        name = fetched.title ?: it.name,
                        isUpdating = false,
                        lastError = null,
                        updatedLabel = updatedAtLabel,
                        lastUpdatedEpochMs = updatedEpochMs,
                        updateIntervalHours = (fetched.updateIntervalHours ?: it.updateIntervalHours)
                            .coerceIn(SubscriptionParser.MIN_UPDATE_INTERVAL_HOURS, SubscriptionParser.MAX_UPDATE_INTERVAL_HOURS),
                        nodeCount = fetched.nodes.size,
                        usedGb = fetched.usedBytes?.let { b -> b / (1024f * 1024f * 1024f) } ?: it.usedGb,
                        totalGb = fetched.totalBytes?.let { b -> b / (1024f * 1024f * 1024f) } ?: it.totalGb,
                        expireLabel = fetched.expireTs?.let(SubscriptionParser::formatExpire) ?: it.expireLabel,
                    ) else it
                },
                nodes = nextNodes,
                selectedNodeId = selId,
                inspectedNodeId = inspId,
            )
        }

        /**
         * Pure helper for redirect-validated HTTPS fetches (WIN-H6), injectable for unit tests.
         */
        internal fun fetchWithAllowlistedRedirects(
            initialUrl: String,
            maxRedirects: Int = MAX_UPDATE_REDIRECTS,
            execute: (String) -> Pair<Int, Map<String, String>>,
            readBody: ((String) -> String),
        ): String {
            var currentUrl = initialUrl
            require(isAllowedUpdateUrl(currentUrl, allowApiHost = true)) {
                "Запрещённый URL обновления"
            }
            var hops = 0
            while (true) {
                val (status, headers) = execute(currentUrl)
                if (status in redirectStatusCodes) {
                    hops++
                    if (hops > maxRedirects) {
                        error("Слишком много перенаправлений при проверке обновлений")
                    }
                    val location = headers.entries.firstOrNull { it.key.equals("location", ignoreCase = true) }?.value?.trim()
                        ?: error("Пустой Location в ответе редиректа")
                    val nextUrl = URI.create(currentUrl).resolve(location).toString()
                    if (!isAllowedUpdateUrl(nextUrl, allowApiHost = false)) {
                        throw SecurityException("Редирект обновления заблокирован (недопустимый хост/схема)")
                    }
                    currentUrl = nextUrl
                    continue
                }
                if (status !in 200..299) {
                    error("HTTP $status")
                }
                return readBody(currentUrl)
            }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val httpClient: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(2))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    private val controllerSecret: String = ByteArray(24).also { SecureRandom().nextBytes(it) }
        .joinToString("") { "%02x".format(it) }

    private val logTimeFmt = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault())

    private val _state = MutableStateFlow(VpnUiState(nodes = emptyList(), subscriptions = emptyList(), rules = emptyList(), connections = emptyList(), logs = emptyList()))
    val state: StateFlow<VpnUiState> = _state.asStateFlow()

    private val lifecycleMutex = Mutex()
    private val operationGeneration = AtomicLong(0L)
    private val persistMutex = Mutex()
    private val pendingPersistDirty = AtomicBoolean(false)
    private val lastDpapiWarnNanos = AtomicLong(0L)
    private val activeSubJobs = ConcurrentHashMap<String, Job>()

    @Volatile private var citrusProcess: Process? = null
    @Volatile private var usingService: Boolean = false
    @Volatile private var serviceVpnPid: Long = 0L
    @Volatile private var probeProcess: Process? = null
    @Volatile private var usingServiceProbe: Boolean = false
    @Volatile private var probePort: Int = 0
    @Volatile private var probeSecret: String = ""
    private val probeGeneration = AtomicLong(0L)
    private val consecutiveProbeFailures = ConcurrentHashMap<String, Int>()
    private val lastGoodPingMs = ConcurrentHashMap<String, Int>()
    @Volatile private var lastCitrusError: String? = null
    @Volatile private var zapretProcess: Process? = null
    @Volatile private var usingServiceZapret: Boolean = false
    @Volatile private var serviceZapretWatchJob: Job? = null
    @Volatile private var importedFromRemontyash: Boolean = false
    @Volatile private var activeMixedPort: Int = 17890
    @Volatile private var activeControllerPort: Int = 19090
    @Volatile private var idToProxyName: Map<String, String> = emptyMap()
    @Volatile private var activeAutoGroupEmitted: Boolean = false
    private val telemetryTickCount = AtomicInteger(0)
    @Volatile private var connectJob: Job? = null
    @Volatile private var telemetryJob: Job? = null
    @Volatile private var pulseJob: Job? = null
    @Volatile private var autoUpdateJob: Job? = null
    @Volatile private var persistDebounceJob: Job? = null
    @Volatile private var prevDownTotal: Long = 0L
    @Volatile private var prevUpTotal: Long = 0L
    @Volatile private var prevPollNanos: Long = 0L
    @Volatile private var windowMinimized: Boolean = false
    private val closed = AtomicBoolean(false)

    fun setWindowMinimized(minimized: Boolean) {
        windowMinimized = minimized
    }

    fun setBootStage(stage: String) {
        _state.update { it.copy(bootStage = stage) }
    }

    internal fun activeTunnelProxyPort(): Int? =
        activeMixedPort.takeIf { _state.value.status == VpnStatus.Connected && it in 1..65535 }

    private fun startAutoUpdateLoop() {
        autoUpdateJob?.cancel()
        autoUpdateJob = scope.launch {
            delay(8_000L)
            while (isActive && !closed.get()) {
                triggerDueSubscriptionUpdates()
                delay(AUTO_UPDATE_CHECK_INTERVAL_MS)
            }
        }
    }

    private fun triggerDueSubscriptionUpdates() {
        val s = _state.value
        if (!s.autoUpdateSubscriptions) return
        val nowMs = System.currentTimeMillis()
        val due = s.subscriptions.filter { SubscriptionParser.isSubscriptionDueForUpdate(it, nowMs) }
        if (due.isEmpty()) return
        val viaTunnel = activeTunnelProxyPort() != null
        pushLog("sub", LogLevel.INFO, "Автообновление подписок: ${due.size}${if (viaTunnel) " (через туннель)" else ""}")
        due.forEach { refreshSubscription(it.id) }
    }

    private inline fun runQuietly(block: () -> Unit) {
        try {
            block()
        } catch (_: Throwable) {
        }
    }

    private val shutdownHook = Thread {
        runQuietly { emergencyShutdown() }
    }

    init {
        Runtime.getRuntime().addShutdownHook(shutdownHook)
        bootstrap()
    }

    private fun bootstrap() {
        scope.launch {
            setBootStage("Проверка окружения…")
            val migrationDeferred = async {
                WindowsSystemBridge.migrateLegacyStateIfNeeded()
            }
            val elevatedDeferred = async { WindowsSystemBridge.isElevated() }
            val serviceDeferred = async { ServiceIpcClient.shared.isAvailable(forceRefresh = true) }
            val zapretPresetsDeferred = async { WindowsSystemBridge.discoverZapretPresets() }
            val autostartDeferred = async { WindowsSystemBridge.isAutostartEnabled() }

            val migrationRes = migrationDeferred.await()
            if (migrationRes.migratedState) {
                pushLog("sys", LogLevel.INFO, "Миграция данных v7: ASTAT-Liquid → ASTAT (state.json сохранён)")
            }
            if (migrationRes.cleanedLegacyRuntime > 0) {
                pushLog("sys", LogLevel.INFO, "Удалены устаревшие runtime-файлы: ${migrationRes.cleanedLegacyRuntime}")
            }
            if (migrationRes.error != null) {
                pushLog("sys", LogLevel.WARN, "Ошибка миграции legacy state.json: ${migrationRes.error}")
            }

            val elevated = elevatedDeferred.await()
            val serviceAvailable = serviceDeferred.await()
            val serviceStatus = if (serviceAvailable) ServiceIpcClient.shared.status().getOrNull() else null

            val persistedDeferred = async {
                setBootStage("Загрузка профилей…")
                SubscriptionParser.loadState(WindowsSystemBridge.stateFile())
            }
            val proxyCleanDeferred = async {
                WindowsSystemBridge.cleanupStaleProxyIfOurs(extraLegacyMarkerServer = migrationRes.staleLegacyProxyServer)
            }
            val coreDeferred = async {
                val dir = WindowsSystemBridge.findCoreDir()
                val citrusOrphans = if (dir != null && !serviceAvailable && serviceStatus?.vpnRunning != true) {
                    WindowsSystemBridge.cleanupOrphanCitrusProcesses(dir)
                } else 0
                val vkTurnOrphans = if (dir != null && !serviceAvailable && serviceStatus?.vpnRunning != true) {
                    WindowsSystemBridge.cleanupOrphanVkTurnProcesses(dir)
                } else 0
                Triple(dir, citrusOrphans, vkTurnOrphans)
            }
            val zapretOrphanDeferred = async {
                if (elevated && !serviceAvailable) {
                    // WIN-H5: clean up tracked orphan winws2.exe by PID file + exact toRealPath() BEFORE WinDivert cleanup
                    WindowsSystemBridge.cleanupZapretAndWinDivert(killAllWinws = false)
                }
            }

            val persisted = persistedDeferred.await()
            val (coreDir, citrusOrphansKilled, vkTurnOrphansKilled) = coreDeferred.await()
            val zapretPresets = zapretPresetsDeferred.await()
            var autostartEnabled = autostartDeferred.await()
            proxyCleanDeferred.await()
            zapretOrphanDeferred.await()

            // Recover stale persistent WFP Kill Switch filters left over from an unexpected crash
            val ksAvailable = serviceAvailable || WindowsKillSwitch.isAvailable()
            val ksRecovered = if (serviceAvailable) {
                if (serviceStatus != null && !serviceStatus.vpnRunning && serviceStatus.ksEngaged) {
                    ServiceIpcClient.shared.disengageKillSwitch().getOrDefault(false)
                } else false
            } else {
                runCatching { WindowsKillSwitch.recoverStaleIfDisconnected(vpnConnected = false) }.getOrDefault(false)
            }
            if (serviceAvailable) {
                pushLog("svc", LogLevel.INFO, "Подключена служба ASTATService (${serviceStatus?.version?.ifBlank { "7.0.0" } ?: "7.0.0"})")
            }
            if (ksRecovered) {
                pushLog("ks", LogLevel.INFO, "Восстановление: сняты устаревшие фильтры Kill Switch (WFP)")
            }
            if (citrusOrphansKilled > 0) {
                pushLog("core", LogLevel.INFO, "Завершены осиротевшие процессы citrus.exe: $citrusOrphansKilled")
            }
            if (vkTurnOrphansKilled > 0) {
                pushLog("turn", LogLevel.INFO, "Завершены осиротевшие процессы vkturn-client.exe: $vkTurnOrphansKilled")
            }

            var subs: List<Subscription>
            var nodes: List<ServerNode>
            var selectedId: String
            var favs: Set<String>
            var rules: List<CustomRule>
            var connMode: ConnectionMode
            var routeMode: RoutingMode
            var dnsPreset: DnsPreset
            var fakeIp: Boolean
            var tunStack: TunStack
            var killSwitch: Boolean
            var adblock: Boolean
            var rejectInsecure: Boolean
            var allowInsecureHttp: Boolean
            var autoUpdateSubs: Boolean
            var fp: ClientFingerprint
            var autoConnect: Boolean
            var autoFastest: Boolean
            var autoGoal: AutoGoal
            var manualNodePinned: Boolean
            var allowLanInKs: Boolean
            var fixedMixedPort: Int
            var allowLanEnabled: Boolean
            var lanPort: Int
            var lanPassword: String
            var customDohUrl: String
            var fragmentEnabled: Boolean
            var singMuxEnabled: Boolean
            var transferCheckEnabled: Boolean
            var zapretOn: Boolean
            var zapretPreset: String
            var bgPreset: BackdropPreset
            var bgShape: BackdropShape
            var bgHue: Float
            var bgIntensity: Float
            var fluteStr: Float
            var gfxMode: GraphicsMode
            var importedBundle: SubscriptionParser.RemontyashImportBundle? = null

            if (persisted != null) {
                importedFromRemontyash = persisted.importedFromRemontyash
                subs = persisted.subscriptions.map { it.toRuntime() }
                nodes = persisted.nodes.map { it.toRuntime() }
                selectedId = persisted.selectedNodeId
                favs = persisted.favoriteIds.toSet()
                rules = persisted.rules.map { it.toRuntime() }
                connMode = runCatching { ConnectionMode.valueOf(persisted.connectionMode) }.getOrDefault(ConnectionMode.SystemProxy)
                routeMode = runCatching { RoutingMode.valueOf(persisted.routingMode) }.getOrDefault(RoutingMode.AllExceptRu)
                dnsPreset = runCatching { DnsPreset.valueOf(persisted.dnsPreset) }.getOrDefault(DnsPreset.Cloudflare)
                fakeIp = persisted.fakeIpEnabled
                tunStack = runCatching { TunStack.valueOf(persisted.tunStack) }.getOrDefault(TunStack.Mixed)
                killSwitch = persisted.killSwitchEnabled
                allowLanInKs = persisted.allowLanInKillSwitch
                fixedMixedPort = persisted.fixedMixedPort.takeIf { it == 0 || it in 1024..65535 } ?: 0
                allowLanEnabled = persisted.allowLanEnabled
                lanPort = persisted.lanPort.takeIf { it == 0 || it in 1024..65535 } ?: 0
                lanPassword = persisted.lanPassword
                customDohUrl = persisted.customDohUrl
                fragmentEnabled = persisted.fragmentEnabled
                singMuxEnabled = persisted.singMuxEnabled
                transferCheckEnabled = persisted.transferCheckEnabled
                adblock = persisted.adblockEnabled
                rejectInsecure = persisted.rejectInsecureTls
                allowInsecureHttp = persisted.allowInsecureHttpSubscriptions
                autoUpdateSubs = persisted.autoUpdateSubscriptions
                fp = runCatching { ClientFingerprint.valueOf(persisted.fingerprint) }.getOrDefault(ClientFingerprint.Chrome)
                autoConnect = persisted.autoConnectOnStart
                autoFastest = persisted.autoFastestEnabled
                autoGoal = runCatching { AutoGoal.valueOf(persisted.autoGoal) }.getOrDefault(AutoGoal.Fastest)
                manualNodePinned = persisted.manualNodePinned
                zapretOn = persisted.zapretEnabled
                zapretPreset = persisted.selectedZapretPreset.ifEmpty { zapretPresets.firstOrNull()?.id.orEmpty() }
                bgPreset = BackdropPreset.entries.firstOrNull { it.id == persisted.backdropPreset } ?: BackdropPreset.AstatFrost
                bgShape = BackdropShape.entries.firstOrNull { it.id == persisted.backdropShape } ?: BackdropShape.Rings
                bgHue = persisted.backdropHueShiftDeg
                bgIntensity = persisted.backdropIntensity
                fluteStr = persisted.fluteStrength
                gfxMode = runCatching { GraphicsMode.valueOf(persisted.graphicsMode) }.getOrDefault(GraphicsMode.Auto)
            } else {
                importedFromRemontyash = false
                subs = emptyList()
                nodes = emptyList()
                selectedId = ""
                favs = emptySet()
                rules = emptyList()
                connMode = if (elevated || serviceAvailable) ConnectionMode.VpnTun else ConnectionMode.SystemProxy
                routeMode = RoutingMode.AllExceptRu
                dnsPreset = DnsPreset.Cloudflare
                fakeIp = true
                tunStack = TunStack.Mixed
                killSwitch = true
                allowLanInKs = true
                fixedMixedPort = 0
                allowLanEnabled = false
                lanPort = 0
                lanPassword = ""
                customDohUrl = ""
                fragmentEnabled = false
                singMuxEnabled = false
                transferCheckEnabled = false
                adblock = true
                rejectInsecure = true
                allowInsecureHttp = false
                autoUpdateSubs = true
                fp = ClientFingerprint.Chrome
                autoConnect = false
                autoFastest = true
                autoGoal = AutoGoal.Fastest
                manualNodePinned = false
                zapretOn = false
                zapretPreset = zapretPresets.firstOrNull()?.id.orEmpty()
                bgPreset = BackdropPreset.AstatFrost
                bgShape = BackdropShape.Rings
                bgHue = 0f
                bgIntensity = 0.96f
                fluteStr = 0.88f
                gfxMode = GraphicsMode.Auto
            }

            // Smart one-time import from %APPDATA%\RemontyashConnect\config.json if no subscriptions exist yet
            if (WindowsSystemBridge.shouldImportRemontyashOnce(
                    existingSubscriptionCount = subs.size,
                    persistedFlag = importedFromRemontyash,
                )
            ) {
                importedBundle = SubscriptionParser.parseRemontyashConnectConfig(
                    WindowsSystemBridge.legacyRemontyashConfigFile(),
                )
                if (importedBundle != null) {
                    subs = importedBundle.subscriptions
                    nodes = if (nodes.isEmpty()) importedBundle.nodes else (nodes + importedBundle.nodes).distinctBy { it.id }
                    if (importedBundle.rules.isNotEmpty() && rules.isEmpty()) {
                        rules = importedBundle.rules
                    }
                    if (importedBundle.favoriteIds.isNotEmpty()) {
                        favs = favs + importedBundle.favoriteIds
                    }
                    if (selectedId.isBlank() && importedBundle.selectedNodeId.isNotBlank()) {
                        selectedId = importedBundle.selectedNodeId
                    }
                    importedBundle.routingMode?.let { rm ->
                        routeMode = runCatching { RoutingMode.valueOf(rm) }.getOrDefault(routeMode)
                    }
                    importedBundle.connectionMode?.let { cm ->
                        val parsed = runCatching { ConnectionMode.valueOf(cm) }.getOrNull()
                        if (parsed != null && (parsed != ConnectionMode.VpnTun || elevated || serviceAvailable)) {
                            connMode = parsed
                        }
                    }
                    importedBundle.dnsPreset?.let { dp ->
                        dnsPreset = runCatching { DnsPreset.valueOf(dp) }.getOrDefault(dnsPreset)
                    }
                    importedBundle.tunStack?.let { ts ->
                        tunStack = runCatching { TunStack.valueOf(ts) }.getOrDefault(tunStack)
                    }
                    importedBundle.fingerprint?.let { fpName ->
                        fp = runCatching { ClientFingerprint.valueOf(fpName) }.getOrDefault(fp)
                    }
                    importedBundle.fakeIpEnabled?.let { fakeIp = it }
                    importedBundle.adblockEnabled?.let { adblock = it }
                    importedBundle.killSwitchEnabled?.let { killSwitch = it }
                    importedBundle.allowLanEnabled?.let { allowLanEnabled = it }
                    importedBundle.autoConnectOnStart?.let { autoConnect = it }
                    importedBundle.autoFastestEnabled?.let { autoFastest = it }
                    importedBundle.fragmentEnabled?.let { fragmentEnabled = it }
                    importedBundle.singMuxEnabled?.let { singMuxEnabled = it }
                    importedBundle.customDohUrl?.let { if (customDohUrl.isBlank()) customDohUrl = it }
                    importedBundle.fixedMixedPort?.let { if (fixedMixedPort == 0) fixedMixedPort = it }
                    if (importedBundle.autoStartWindows == true && !autostartEnabled) {
                        if (WindowsSystemBridge.setAutostartEnabled(true).isSuccess) {
                            autostartEnabled = true
                        }
                    }
                }
                // Always mark import attempted once so deleted items are never re-imported!
                importedFromRemontyash = true
                WindowsSystemBridge.markRemontyashImportCompleted()
            }

            if (selectedId.isBlank() || nodes.none { it.id == selectedId }) {
                selectedId = nodes.firstOrNull()?.id.orEmpty()
            }

            _state.update {
                it.copy(
                    subscriptions = subs,
                    nodes = nodes,
                    selectedNodeId = selectedId,
                    inspectedNodeId = selectedId,
                    currentPingMs = nodes.firstOrNull { n -> n.id == selectedId }?.basePingMs ?: 0,
                    favoriteIds = favs,
                    rules = rules,
                    connectionMode = connMode,
                    routingMode = routeMode,
                    dnsPreset = dnsPreset,
                    fakeIpEnabled = fakeIp,
                    tunStack = tunStack,
                    killSwitchEnabled = killSwitch,
                    allowLanInKillSwitch = allowLanInKs,
                    killSwitchAvailable = ksAvailable,
                    killSwitchEngaged = if (serviceAvailable) (serviceStatus?.ksEngaged == true) else WindowsKillSwitch.isEngaged(),
                    fixedMixedPort = fixedMixedPort,
                    allowLanEnabled = allowLanEnabled,
                    lanPort = lanPort,
                    lanPassword = lanPassword,
                    customDohUrl = customDohUrl,
                    fragmentEnabled = fragmentEnabled,
                    singMuxEnabled = singMuxEnabled,
                    transferCheckEnabled = transferCheckEnabled,
                    adblockEnabled = adblock,
                    rejectInsecureTls = rejectInsecure,
                    allowInsecureHttpSubscriptions = allowInsecureHttp,
                    autoUpdateSubscriptions = autoUpdateSubs,
                    fingerprint = fp,
                    autoConnectOnStart = autoConnect,
                    autoStartWindows = autostartEnabled,
                    autoFastestEnabled = autoFastest,
                    autoGoal = autoGoal,
                    manualNodePinned = manualNodePinned,
                    zapretEnabled = false,
                    selectedZapretPreset = zapretPreset,
                    zapretPresets = zapretPresets,
                    backdropPreset = bgPreset,
                    backdropShape = bgShape,
                    backdropHueShiftDeg = bgHue,
                    backdropIntensity = bgIntensity,
                    fluteStrength = fluteStr,
                    graphicsMode = gfxMode,
                    isElevated = elevated,
                    coreAvailable = coreDir != null,
                )
            }
            pushLog("core", LogLevel.INFO, if (coreDir != null) "Citrus найден: ${coreDir.fileName}/citrus.exe" else "Ядро core/citrus.exe не найдено!")
            if (importedBundle != null) {
                pushLog(
                    "sub",
                    LogLevel.INFO,
                    "Однократный импорт из RemontyashConnect: ${importedBundle.subscriptions.size} подписок, ${importedBundle.nodes.size} узлов, ${importedBundle.rules.size} правил",
                )
                persistAsync(immediate = true)
            }
            if (!elevated && !serviceAvailable) {
                pushLog("net", LogLevel.INFO, "Без прав администратора и без ASTATService — доступен System Proxy / Local")
            }
            if (autoConnect && nodes.isNotEmpty() && coreDir != null) {
                val city = nodes.firstOrNull { it.id == selectedId }?.city?.takeIf { it.isNotBlank() } ?: "серверу"
                setBootStage("Подключение к $city…")
                connect()
            } else if (nodes.isNotEmpty()) {
                setBootStage("Подготовка графики…")
                pingAllNodes()
            } else {
                setBootStage("Подготовка графики…")
            }
            startAutoUpdateLoop()
            if (!(autoConnect && nodes.isNotEmpty() && coreDir != null) && zapretOn && elevated && zapretPreset.isNotEmpty()) {
                pushLog("dpi", LogLevel.INFO, "Zapret сброшен после перезапуска — включите вручную при необходимости")
                persistAsync(immediate = true)
            }
        }
    }

    fun updateUi(transform: (VpnUiState) -> VpnUiState) {
        _state.update(transform)
    }

    fun setBackdropAndSave(transform: (VpnUiState) -> VpnUiState) {
        _state.update(transform)
        // WIN-M2: coalesce slider/theme changes with 250ms debounce to avoid DPAPI PowerShell stampede
        persistAsync(immediate = false)
    }

    fun toggleConnect() {
        when (_state.value.status) {
            VpnStatus.Disconnected -> connect()
            VpnStatus.Connecting, VpnStatus.Connected -> disconnect()
        }
    }

    private fun checkExternalConflictsOrNotify(actionLabel: String, ownZapretActive: Boolean): Boolean {
        val ownPids = buildSet {
            add(ProcessHandle.current().pid())
            citrusProcess?.takeIf { it.isAlive }?.pid()?.let(this::add)
            VkTurnBridgeManager.currentPid()?.let(this::add)
            addAll(WindowsSystemBridge.ownTrackedZapretPids())
            addAll(WindowsSystemBridge.ownTrackedVkTurnPids())
        }
        val report = ExternalConflictGuard.scanLive(
            ownPids = ownPids,
            ownRootDirs = WindowsSystemBridge.ownInstallRootDirs(),
            ownZapretActive = ownZapretActive,
        )
        if (!report.hasConflict) return true
        val msg = report.toUserMessage(actionLabel)
        _state.update { it.copy(statusNotice = msg) }
        val details = report.conflicts.joinToString("; ") { "${it.label}: ${it.detail}" }
        pushLog("guard", LogLevel.WARN, "$msg [$details]")
        return false
    }

    fun connect() {
        val gen = operationGeneration.incrementAndGet()
        connectJob?.cancel()
        connectJob = scope.launch {
            lifecycleMutex.withLock {
                if (closed.get() || gen != operationGeneration.get()) return@withLock
                val s = _state.value
                val coreDir = WindowsSystemBridge.findCoreDir()
                if (coreDir == null) {
                    _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = "Не найден core/citrus.exe") }
                    pushLog("core", LogLevel.WARN, "core/citrus.exe не найден рядом с приложением")
                    return@withLock
                }
                if (s.nodes.isEmpty()) {
                    _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = "Добавьте подписку или URI узла") }
                    return@withLock
                }

                // Lumen-style conflict guard enforced inside lifecycleMutex for ALL VPN modes (VpnTun, SystemProxy, Local)
                val ownZapretRunning = zapretProcess?.isAlive == true || s.zapretEnabled
                if (!checkExternalConflictsOrNotify("VPN", ownZapretActive = ownZapretRunning)) {
                    return@withLock
                }
                if (gen != operationGeneration.get()) return@withLock

                val selected = s.selectedNode
                val svcAvailable = ServiceIpcClient.shared.isAvailable()
                val elevated = WindowsSystemBridge.isElevated()
                val effectiveMode = s.connectionMode
                if (effectiveMode == ConnectionMode.VpnTun && !svcAvailable && !elevated) {
                    val msg = "Для режима TUN нужна служба ASTATService или запуск от имени администратора"
                    _state.update {
                        it.copy(
                            status = VpnStatus.Disconnected,
                            statusNotice = msg,
                        )
                    }
                    pushLog("tun", LogLevel.WARN, msg)
                    return@withLock
                }

                stopCitrusInternal()
                if (gen != operationGeneration.get()) return@withLock

                // Strictly mutually exclusive Zapret vs ALL VPN modes (Option A)
                if (zapretProcess != null || usingServiceZapret || _state.value.zapretEnabled) {
                    stopZapretInternal()
                    _state.update { it.copy(zapretEnabled = false, statusNotice = "Zapret остановлен для запуска VPN") }
                    pushLog("dpi", LogLevel.INFO, "Zapret остановлен перед запуском VPN")
                    persistAsync(immediate = true)
                } else if (!svcAvailable && elevated) {
                    WindowsSystemBridge.cleanupStaleWinDivertIfNoWinws()
                }
                if (gen != operationGeneration.get()) return@withLock

                lastCitrusError = null
                _state.update { it.copy(status = VpnStatus.Connecting, isNodePickerOpen = false, downloadMbps = 0f, uploadMbps = 0f) }

                // Fail-closed Allow LAN check before spawning core
                if (s.allowLanEnabled) {
                    val allowLanErr = runCatching { CitrusConfigBuilder.validateAllowLan(true, s.lanPassword) }.exceptionOrNull()
                    if (allowLanErr != null) {
                        val msg = ErrorHumanizer.humanize(allowLanErr.message).message
                        _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = msg) }
                        pushLog("sec", LogLevel.WARN, "Allow LAN отклонён: пароль отсутствует или слабый")
                        return@withLock
                    }
                }

                val preferredPort = when {
                    s.allowLanEnabled && s.lanPort in 1024..65535 -> s.lanPort
                    s.fixedMixedPort in 1024..65535 -> s.fixedMixedPort
                    else -> 0
                }
                // Stop any headless probe citrus.exe before allocating VPN ports / starting real core
                stopProbeCoreBlocking()
                val mixedPort = WindowsSystemBridge.findFreeLoopbackPort(preferredPort)
                if (preferredPort > 0 && mixedPort != preferredPort) {
                    pushLog("net", LogLevel.WARN, "Порт $preferredPort занят — выбран свободный $mixedPort")
                }
                val ctrlPort = WindowsSystemBridge.findFreeLoopbackPort(0)
                val dnsPort = WindowsSystemBridge.findFreeLoopbackTcpUdpPort(0)
                activeMixedPort = mixedPort
                activeControllerPort = ctrlPort

                var vkTurnLocalPort: Int? = null
                var vkTurnServiceParams: VkTurnServiceParams? = null
                if (selected.protocolKind == "vkturn") {
                    val bridgePort = WindowsSystemBridge.findFreeLoopbackTcpUdpPort(0)
                    if (svcAvailable) {
                        val brokerUrl = selected.turnBrokerUrl?.trim().orEmpty()
                        if (brokerUrl.isNotEmpty()) {
                            val brokerCheck = runCatching {
                                require(SubscriptionParser.isValidBrokerUrl(brokerUrl)) {
                                    "Недопустимый URL TURN-брокера"
                                }
                                val brokerHost = URI.create(brokerUrl).host
                                    ?: error("Недопустимый хост TURN-брокера")
                                SubscriptionParser.validateResolvedHostNotSsrf(brokerHost)
                            }.exceptionOrNull()
                            if (brokerCheck != null) {
                                _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = brokerCheck.message ?: "Ошибка TURN-брокера") }
                                pushLog("turn", LogLevel.WARN, brokerCheck.message ?: "Ошибка проверки TURN-брокера")
                                return@withLock
                            }
                        }
                        vkTurnLocalPort = bridgePort
                        vkTurnServiceParams = VkTurnServiceParams(
                            source = (selected.turnSource ?: "wb").lowercase(Locale.ROOT),
                            vkLink = selected.turnLink.orEmpty(),
                            brokerUrl = brokerUrl,
                            brokerKey = selected.turnBrokerKey.orEmpty(),
                            peer = "${selected.server}:${selected.port}",
                            listen = "127.0.0.1:$bridgePort",
                            streams = (selected.turnStreams ?: 4).coerceIn(1, 8),
                            udp = selected.turnTransport.equals("udp", ignoreCase = true),
                            watchdogSec = (selected.turnWatchdogSec ?: 5).coerceAtLeast(5),
                        )
                        pushLog("turn", LogLevel.INFO, "Подготовка ${selected.protocolLabel} через ASTATService на 127.0.0.1:$bridgePort…")
                    } else {
                        pushLog("turn", LogLevel.INFO, "Запуск ${selected.protocolLabel} моста на 127.0.0.1:$bridgePort…")
                        vkTurnLocalPort = try {
                            VkTurnBridgeManager.start(coreDir, selected, bridgePort) { msg ->
                                pushLog("turn", LogLevel.INFO, msg)
                            }
                        } catch (ce: CancellationException) {
                            VkTurnBridgeManager.stop()
                            _state.update { it.copy(status = VpnStatus.Disconnected) }
                            throw ce
                        } catch (err: Throwable) {
                            VkTurnBridgeManager.stop()
                            _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = err.message ?: "Ошибка TURN-моста") }
                            pushLog("turn", LogLevel.WARN, err.message ?: "Не удалось запустить VK/WB TURN мост")
                            return@withLock
                        }
                        // WIN-M3: check generation immediately after async TURN bridge startup
                        if (gen != operationGeneration.get()) {
                            VkTurnBridgeManager.stop()
                            return@withLock
                        }
                    }
                }

                // WIN-M3: re-read latest state snapshot right before building config
                val latestState = _state.value
                val latestSelected = latestState.nodes.firstOrNull { it.id == selected.id } ?: latestState.selectedNode
                val built = runCatching {
                    CitrusConfigBuilder.build(
                        state = latestState.copy(connectionMode = effectiveMode),
                        selected = latestSelected,
                        coreDir = coreDir,
                        mixedPort = mixedPort,
                        controllerPort = ctrlPort,
                        controllerSecret = controllerSecret,
                        dnsPort = dnsPort,
                        vkTurnLocalPort = vkTurnLocalPort,
                    )
                }.getOrElse { err ->
                    VkTurnBridgeManager.stop()
                    _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = err.message ?: "Ошибка конфига") }
                    pushLog("core", LogLevel.WARN, err.message ?: "Ошибка генерации citrus.json")
                    return@withLock
                }

                val citrusExe = coreDir.resolve("citrus.exe")
                if (!svcAvailable) {
                    val runtimeCfg = WindowsSystemBridge.runtimeConfigFile()
                    runCatching {
                        WindowsSystemBridge.writeProtectedFile(
                            path = runtimeCfg,
                            bytes = built.jsonText.toByteArray(StandardCharsets.UTF_8),
                            adminOnlyWhenElevated = true,
                        )
                    }.getOrElse { err ->
                        VkTurnBridgeManager.stop()
                        WindowsSystemBridge.removeRuntimeConfig()
                        _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = "Ошибка записи citrus.json") }
                        pushLog("core", LogLevel.WARN, "Запись защищённого конфига не удалась: ${err.message}")
                        return@withLock
                    }
                    runCatching {
                        AssetIntegrity.verifyFile("core/citrus.exe", citrusExe)
                        if (effectiveMode == ConnectionMode.VpnTun) {
                            AssetIntegrity.verifyFile("core/wintun.dll", coreDir.resolve("wintun.dll"))
                        }
                    }.onFailure { err ->
                        VkTurnBridgeManager.stop()
                        WindowsSystemBridge.removeRuntimeConfig()
                        _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = "Ошибка целостности ядра Citrus") }
                        pushLog("core", LogLevel.WARN, "Проверка целостности не пройдена: ${err.message}")
                        return@withLock
                    }
                }
                idToProxyName = built.idToProxyName
                activeAutoGroupEmitted = built.autoGroupEmitted

                if (closed.get() || gen != operationGeneration.get()) {
                    VkTurnBridgeManager.stop()
                    if (!svcAvailable) WindowsSystemBridge.removeRuntimeConfig()
                    return@withLock
                }

                // Real OS-level Windows Kill Switch (WFP): engage BEFORE spawning citrus.exe (zero leak window!),
                // strictly when VpnTun && !zapretEnabled. Re-engaged after API ready to attach ASTAT Wintun LUID.
                val realZapretActive = zapretProcess?.isAlive == true || usingServiceZapret || latestState.zapretEnabled
                val shouldEngageKs = WindowsKillSwitch.shouldEngageForMode(
                    killSwitchEnabled = latestState.killSwitchEnabled,
                    connectionMode = effectiveMode,
                    zapretEnabled = realZapretActive,
                )
                val serverIpsForKs = if (shouldEngageKs) resolveServerIpsForKillSwitch(latestState.nodes) else emptyList()
                if (shouldEngageKs) {
                    val ksPreRes: Result<Unit> = when {
                        svcAvailable -> ServiceIpcClient.shared.engageKillSwitch(
                            tunAlias = "ASTAT",
                            allowLan = latestState.allowLanInKillSwitch,
                            serverIps = serverIpsForKs,
                        ).map { Unit }
                        elevated -> WindowsKillSwitch.engage(
                            citrusExe = citrusExe,
                            tunAlias = "ASTAT",
                            allowLan = latestState.allowLanInKillSwitch,
                            serverIps = serverIpsForKs,
                        )
                        else -> Result.failure(
                            IllegalStateException("требуется служба ASTATService или права администратора"),
                        )
                    }
                    if (ksPreRes.isFailure) {
                        val ksErr = ksPreRes.exceptionOrNull()?.message ?: "недоступен (нужен core/astat_ks.dll)"
                        pushLog("ks", LogLevel.WARN, "Kill Switch (WFP) не активирован (fail-closed): $ksErr")
                        VkTurnBridgeManager.stop()
                        if (!svcAvailable) WindowsSystemBridge.removeRuntimeConfig()
                        _state.update {
                            it.copy(
                                status = VpnStatus.Disconnected,
                                killSwitchEngaged = false,
                                killSwitchAvailable = svcAvailable || WindowsKillSwitch.isAvailable(),
                                statusNotice = "Kill Switch (WFP): $ksErr",
                            )
                        }
                        return@withLock
                    }
                    _state.update { it.copy(killSwitchEngaged = true, killSwitchAvailable = true) }
                } else {
                    disengageKillSwitchIfActive()
                }

                var directProc: Process? = null
                val spawnedPid: Long
                if (svcAvailable) {
                    val svcRes = ServiceIpcClient.shared.startVpn(
                        configJson = built.jsonText,
                        controllerPort = ctrlPort,
                        vkturn = vkTurnServiceParams,
                    )
                    val started = svcRes.getOrElse { err ->
                        disengageKillSwitchIfActive()
                        _state.update {
                            it.copy(
                                status = VpnStatus.Disconnected,
                                statusNotice = err.message ?: "ASTATService не смог запустить VPN",
                            )
                        }
                        pushLog("svc", LogLevel.WARN, err.message ?: "vpn.start failed")
                        return@withLock
                    }
                    usingService = true
                    serviceVpnPid = started.pid
                    if (started.controllerPort in 1..65535) {
                        activeControllerPort = started.controllerPort
                    }
                    citrusProcess = null
                    spawnedPid = started.pid
                    pushLog("svc", LogLevel.INFO, "ASTATService запустил citrus.exe (pid=${started.pid})")
                } else {
                    val runtimeCfg = WindowsSystemBridge.runtimeConfigFile()
                    val proc = runCatching {
                        ProcessBuilder(citrusExe.toString(), "-d", coreDir.toString(), "-f", runtimeCfg.toString())
                            .directory(coreDir.toFile())
                            .redirectErrorStream(true)
                            .start()
                    }.getOrElse { err ->
                        disengageKillSwitchIfActive()
                        VkTurnBridgeManager.stop()
                        WindowsSystemBridge.removeRuntimeConfig()
                        _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = "Не удалось запустить citrus.exe") }
                        pushLog("core", LogLevel.WARN, "Запуск citrus.exe: ${err.message}")
                        return@withLock
                    }
                    usingService = false
                    serviceVpnPid = 0L
                    citrusProcess = proc
                    directProc = proc
                    spawnedPid = proc.pid()
                    streamProcessLogs(proc, "citrus")
                }

                // Poll Citrus REST controller only AFTER verifying listener PID matches spawned citrus.exe
                var ready = false
                var pidVerified = false
                repeat(45) {
                    val alive = if (usingService) serviceVpnPid > 0L else (directProc?.isAlive == true)
                    if (closed.get() || gen != operationGeneration.get() || !alive) return@repeat
                    if (!pidVerified) {
                        pidVerified = WindowsSystemBridge.isLoopbackTcpPortOwnedByPid(activeControllerPort, spawnedPid) ||
                            (usingService && ServiceIpcClient.shared.status().getOrNull()?.let {
                                it.vpnRunning && it.vpnPid == spawnedPid && it.vpnControllerPort == activeControllerPort
                            } == true)
                    }
                    if (pidVerified && controllerGet("/version") != null) {
                        ready = true
                        return@repeat
                    }
                    delay(200L)
                }

                if (closed.get() || gen != operationGeneration.get()) {
                    stopCitrusInternal()
                    return@withLock
                }

                val stillAlive = if (usingService) {
                    ServiceIpcClient.shared.status().getOrNull()?.vpnRunning == true
                } else {
                    directProc?.isAlive == true
                }
                if (!ready || !stillAlive) {
                    if (!stillAlive) delay(350L)
                    val detail = lastCitrusError?.take(120)?.ifBlank { null }
                    val isTlsFail = detail != null && (
                        detail.contains("x509", true) ||
                            detail.contains("certificate", true) ||
                            detail.contains("CRYPTO_ERROR", true)
                        )
                    val notice = when {
                        isTlsFail && latestState.rejectInsecureTls ->
                            "Ошибка проверки сертификата TLS — проверьте «Отклонять insecure TLS»"
                        detail != null -> "Citrus: $detail"
                        else -> "Ядро Citrus не запустилось — см. логи"
                    }
                    stopCitrusInternal()
                    _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = notice) }
                    pushLog("core", LogLevel.WARN, detail ?: "Citrus API не ответил вовремя")
                    return@withLock
                }

                val useAuto = !latestState.manualNodePinned && built.autoGroupEmitted && latestSelected.protocolKind != "vkturn"
                if (useAuto) {
                    selectProxyInternal("PROXY", "AUTO")
                    pushLog("router", LogLevel.INFO, "Выбран балансировщик AUTO (${latestState.autoGoal.label})")
                } else {
                    idToProxyName[latestSelected.id]?.let { proxyName ->
                        selectProxyInternal("PROXY", proxyName)
                    }
                }

                // Re-apply WFP filters ONLY AFTER ASTAT Wintun adapter is actually registered in IP Helper,
                // otherwise lookup_tun_luid("ASTAT") misses and WEIGHT_BLOCK_ALL permanently drops all TUN traffic!
                if (shouldEngageKs) {
                    var tunReady = false
                    repeat(25) {
                        val alive = if (usingService) serviceVpnPid > 0L else (directProc?.isAlive == true)
                        if (closed.get() || gen != operationGeneration.get() || !alive) return@repeat
                        val attached = if (usingService) {
                            ServiceIpcClient.shared.status().getOrNull()?.tunAttached == true
                        } else {
                            WindowsKillSwitch.isTunAttached("ASTAT")
                        }
                        if (attached) {
                            tunReady = true
                            return@repeat
                        }
                        delay(200L)
                    }
                    if (!tunReady) {
                        pushLog("ks", LogLevel.WARN, "Kill Switch (WFP): интерфейс ASTAT не найден за 5с — откат чтобы не заблокировать сеть")
                        stopCitrusInternal()
                        _state.update {
                            it.copy(
                                status = VpnStatus.Disconnected,
                                killSwitchEngaged = false,
                                statusNotice = "Kill Switch: Wintun ASTAT не успел подняться",
                            )
                        }
                        return@withLock
                    }
                    val ksPostRes: Result<Unit> = if (usingService) {
                        ServiceIpcClient.shared.engageKillSwitch(
                            tunAlias = "ASTAT",
                            allowLan = latestState.allowLanInKillSwitch,
                            serverIps = serverIpsForKs,
                        ).map { Unit }
                    } else {
                        WindowsKillSwitch.engage(
                            citrusExe = citrusExe,
                            tunAlias = "ASTAT",
                            allowLan = latestState.allowLanInKillSwitch,
                            serverIps = serverIpsForKs,
                        )
                    }
                    if (ksPostRes.isSuccess) {
                        _state.update { it.copy(killSwitchEngaged = true, killSwitchAvailable = true) }
                        pushLog("ks", LogLevel.INFO, "Kill Switch (WFP) активен (Wintun=OK, LAN=${if (latestState.allowLanInKillSwitch) "да" else "нет"}, IP=${serverIpsForKs.size})")
                    } else {
                        val ksErr = ksPostRes.exceptionOrNull()?.message ?: "ошибка привязки ASTAT"
                        pushLog("ks", LogLevel.WARN, "Kill Switch (WFP) LUID update: $ksErr")
                        stopCitrusInternal()
                        _state.update {
                            it.copy(
                                status = VpnStatus.Disconnected,
                                killSwitchEngaged = false,
                                statusNotice = "Kill Switch (WFP): $ksErr",
                            )
                        }
                        return@withLock
                    }
                }

                if (effectiveMode == ConnectionMode.SystemProxy) {
                    val pacUrl = WindowsSystemBridge.readPacAutoConfigUrl()
                    if (!pacUrl.isNullOrBlank()) {
                        pushLog("net", LogLevel.WARN, "Обнаружен активный PAC (AutoConfigURL) — браузер может обходить системный прокси")
                    }
                    WindowsSystemBridge.enableSystemProxy(mixedPort)
                    pushLog("net", LogLevel.INFO, "Системный прокси → 127.0.0.1:$mixedPort")
                } else if (effectiveMode == ConnectionMode.Local) {
                    WindowsSystemBridge.cleanupStaleProxyIfOurs()
                    pushLog("net", LogLevel.INFO, "Локальный SOCKS/HTTP → 127.0.0.1:$mixedPort")
                } else {
                    WindowsSystemBridge.cleanupStaleProxyIfOurs()
                    pushLog("tun", LogLevel.INFO, "Wintun интерфейс ASTAT активирован")
                }

                prevDownTotal = 0L
                prevUpTotal = 0L
                prevPollNanos = 0L

                _state.update {
                    it.copy(
                        status = VpnStatus.Connected,
                        connectedSinceSec = System.currentTimeMillis() / 1000L,
                        sessionDownMb = 0f,
                        sessionUpMb = 0f,
                        history = List(36) { TrafficSample(0f, 0f) },
                    )
                }
                pushLog("core", LogLevel.INFO, if (useAuto) "Подключено: Авто (${latestState.autoGoal.label})" else "Подключено: ${latestSelected.city} (${latestSelected.protocolLabel})")
                startTelemetryLoop(directProc, gen, serviceMode = usingService)
                pollProxiesInUse()
                measureActiveNodeDelay(latestSelected.id)
                if (_state.value.autoUpdateSubscriptions) {
                    scope.launch {
                        delay(4_000L)
                        if (gen == operationGeneration.get() && _state.value.status == VpnStatus.Connected) {
                            triggerDueSubscriptionUpdates()
                        }
                    }
                }
            }
        }
    }

    fun disconnect() {
        operationGeneration.incrementAndGet()
        connectJob?.cancel()
        scope.launch {
            lifecycleMutex.withLock {
                stopCitrusInternal()
                _state.update {
                    it.copy(
                        status = VpnStatus.Disconnected,
                        downloadMbps = 0f,
                        uploadMbps = 0f,
                        connections = emptyList(),
                        history = List(36) { TrafficSample(0f, 0f) },
                    )
                }
                pushLog("core", LogLevel.INFO, "Туннель остановлен")
            }
        }
    }

    private fun reconnectIfActive() {
        if (_state.value.status != VpnStatus.Disconnected) connect()
    }

    fun selectNode(node: ServerNode, autoConnectIfDisconnected: Boolean = false) {
        _state.update {
            it.copy(
                selectedNodeId = node.id,
                inspectedNodeId = node.id,
                manualNodePinned = true,
                currentPingMs = node.basePingMs,
                isNodePickerOpen = false,
            )
        }
        persistAsync(immediate = true)
        val genSnapshot = operationGeneration.get()
        if (_state.value.status == VpnStatus.Connected) {
            // WIN-M4: serialize hot-switch under lifecycleMutex with generation check
            scope.launch {
                var needsReconnect = false
                lifecycleMutex.withLock {
                    if (genSnapshot != operationGeneration.get() || _state.value.status != VpnStatus.Connected) {
                        return@withLock
                    }
                    val proxyName = idToProxyName[node.id]
                    if (proxyName != null && selectProxyInternal("PROXY", proxyName)) {
                        controllerDelete("/connections")
                        pushLog("router", LogLevel.INFO, "Переключено на ${node.city} (вручную)")
                        measureActiveNodeDelay(node.id)
                    } else {
                        needsReconnect = true
                    }
                }
                if (needsReconnect && genSnapshot == operationGeneration.get()) {
                    connect()
                }
            }
        } else if (autoConnectIfDisconnected) {
            connect()
        }
    }

    fun switchToAuto(goal: AutoGoal? = null) {
        val prevGoal = _state.value.autoGoal
        val nextGoal = goal ?: prevGoal
        val goalChanged = nextGoal != prevGoal
        _state.update {
            it.copy(
                manualNodePinned = false,
                autoFastestEnabled = true,
                autoGoal = nextGoal,
                isNodePickerOpen = false,
                statusNotice = "Авто (${nextGoal.label})",
            )
        }
        persistAsync(immediate = true)
        val genSnapshot = operationGeneration.get()
        if (_state.value.status == VpnStatus.Connected) {
            if (goalChanged || !activeAutoGroupEmitted) {
                connect()
            } else {
                scope.launch {
                    lifecycleMutex.withLock {
                        if (genSnapshot != operationGeneration.get() || _state.value.status != VpnStatus.Connected) return@withLock
                        if (selectProxyInternal("PROXY", "AUTO")) {
                            controllerDelete("/connections")
                            pushLog("router", LogLevel.INFO, "Переход на Авто (${nextGoal.label})")
                            pollProxiesInUse()
                        }
                    }
                }
            }
        }
    }

    fun setAutoGoal(goal: AutoGoal) {
        if (_state.value.autoGoal == goal && _state.value.autoFastestEnabled) return
        _state.update {
            it.copy(
                autoGoal = goal,
                autoFastestEnabled = true,
                manualNodePinned = false,
                statusNotice = "Цель Авто: ${goal.label}",
            )
        }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun autoFixPickFastest() {
        val s = _state.value
        if (s.nodes.isEmpty()) return
        if (s.autoFastestEnabled && s.nodes.count { it.protocolKind != "vkturn" } > 1) {
            switchToAuto(AutoGoal.Fastest)
            return
        }
        val best = s.nodes.filter { it.basePingMs > 0 }.minByOrNull { it.basePingMs } ?: s.nodes.first()
        _state.update {
            it.copy(statusNotice = "Быстрейший: ${best.city} (${if (best.basePingMs > 0) "${best.basePingMs} мс" else best.protocolLabel})")
        }
        selectNode(best, autoConnectIfDisconnected = false)
    }

    fun pingAllNodes() {
        if (_state.value.pingingAll || _state.value.nodes.isEmpty()) return
        val nodes = _state.value.nodes
        val connected = _state.value.status == VpnStatus.Connected
        val snapshotOrder = nodes.map { it.id }

        _state.update {
            it.copy(
                pingingAll = true,
                pinnedNodeOrder = snapshotOrder,
                nodeHealthMap = it.nodeHealthMap + nodes.associate { n -> n.id to NodeHealth.Testing },
                pingTestedCount = 0,
                pingTotalCount = nodes.size,
                pingNotice = if (connected) "Сквозной тест через ядро (мульти-URL)…" else "Подготовка сквозного теста через ядро…",
            )
        }

        scope.launch {
            var activeProbePort = activeControllerPort
            var activeProbeSecret = controllerSecret
            var probeNameMap: Map<String, String> = idToProxyName
            var usingHeadlessProbe = false
            var myProbeGen = 0L

            // Smarter than bare TCP: when disconnected, launch a passive headless citrus.exe
            // (no TUN, no system proxy, no Kill Switch) to run TRUE end-to-end protocol tests
            // across ALL nodes including UDP-only Hysteria2 / WebRTC / WireGuard / AmneziaWG!
            if (!connected) {
                myProbeGen = probeGeneration.incrementAndGet()
                val session = startEphemeralProbeCore(_state.value, myProbeGen)
                if (session != null) {
                    activeProbePort = session.port
                    activeProbeSecret = session.secret
                    probeNameMap = session.idToProxyName
                    usingHeadlessProbe = true
                    _state.update {
                        it.copy(pingNotice = "Сквозной тест через ядро (мульти-URL)…")
                    }
                }
            }

            val useRealCore = connected || usingHeadlessProbe
            val toProbe = if (useRealCore) {
                nodes
            } else {
                nodes.filter { it.protocolKind !in udpOnlyProtocols }
            }
            if (!useRealCore) {
                val skippedMap = nodes.filter { it.protocolKind in udpOnlyProtocols }
                    .associate { it.id to NodeHealth.Untested }
                _state.update {
                    it.copy(
                        nodeHealthMap = it.nodeHealthMap + skippedMap,
                        pingTotalCount = toProbe.size,
                        pingNotice = "Упрощённый TCP-замер (ядро недоступно)",
                    )
                }
            }

            val sem = Semaphore(PING_CONCURRENCY)
            val openExtra = AtomicInteger(0)
            val anyAlive = AtomicBoolean(false)
            val testedCounter = AtomicInteger(0)
            val aliveCounter = AtomicInteger(0)

            try {
                toProbe.map { node ->
                    async {
                        var releasedEarly = false
                        sem.acquire()
                        val releaseTimer = scope.launch {
                            delay(PING_SILENT_RELEASE_MS)
                            if (!anyAlive.get() && openExtra.get() < PING_MAX_OPEN_PROBES) {
                                openExtra.incrementAndGet()
                                releasedEarly = true
                                sem.release()
                            }
                        }
                        try {
                            val health: NodeHealth
                            val nextPing: Int
                            val pName = probeNameMap[node.id]
                            if (useRealCore && pName != null) {
                                var probe = measureCitrusDelayRich(pName, activeProbePort, activeProbeSecret)
                                if (probe == null) {
                                    // Retry once quickly if node was previously alive (anti-flap for QUIC/XHTTP)
                                    val prevAlive = (lastGoodPingMs[node.id] ?: 0) > 0
                                    if (prevAlive) {
                                        delay(ACTIVE_RETRY_WAIT_MS)
                                        probe = measureCitrusDelayRich(pName, activeProbePort, activeProbeSecret)
                                    }
                                }
                                if (probe != null && probe.delayMs > 0) {
                                    anyAlive.set(true)
                                    aliveCounter.incrementAndGet()
                                    consecutiveProbeFailures[node.id] = 0
                                    lastGoodPingMs[node.id] = probe.delayMs
                                    health = if (probe.cached) NodeHealth.Cached(probe.delayMs, probe.jitterMs)
                                    else NodeHealth.Alive(probe.delayMs, probe.jitterMs)
                                    nextPing = probe.delayMs
                                } else {
                                    val fails = consecutiveProbeFailures.merge(node.id, 1, Int::plus) ?: 1
                                    val st = _state.value
                                    val trafficActive = connected && node.id in st.inUseNodeIds && (st.downloadMbps + st.uploadMbps) > 0.05f
                                    val prevGood = lastGoodPingMs[node.id] ?: 0
                                    if (trafficActive && prevGood > 0) {
                                        health = NodeHealth.Cached(prevGood, 0)
                                        nextPing = prevGood
                                    } else if (fails >= DEAD_FAILURE_THRESHOLD || prevGood <= 0) {
                                        health = NodeHealth.Dead("тайм-аут")
                                        nextPing = -1
                                    } else {
                                        health = NodeHealth.Cached(prevGood, 0)
                                        nextPing = prevGood
                                    }
                                }
                            } else if (useRealCore) {
                                health = NodeHealth.Untested
                                nextPing = node.basePingMs
                            } else {
                                val tcpMs = measureTcpDelay(node.server, node.port)
                                if (tcpMs != null && tcpMs > 0) {
                                    anyAlive.set(true)
                                    aliveCounter.incrementAndGet()
                                    health = NodeHealth.Alive(tcpMs, 0)
                                    nextPing = tcpMs
                                } else {
                                    health = NodeHealth.Dead("не отвечает")
                                    nextPing = -1
                                }
                            }
                            val doneCount = testedCounter.incrementAndGet()
                            _state.update { s ->
                                val updatedNodes = s.nodes.map { n ->
                                    if (n.id == node.id) n.copy(basePingMs = nextPing) else n
                                }
                                val selPing = updatedNodes.firstOrNull { it.id == s.selectedNodeId }?.basePingMs ?: s.currentPingMs
                                s.copy(
                                    nodes = updatedNodes,
                                    currentPingMs = selPing,
                                    nodeHealthMap = s.nodeHealthMap + (node.id to health),
                                    pingTestedCount = doneCount,
                                )
                            }
                        } finally {
                            releaseTimer.cancel()
                            if (releasedEarly) {
                                openExtra.decrementAndGet()
                            } else {
                                sem.release()
                            }
                        }
                    }
                }.awaitAll()
            } finally {
                if (usingHeadlessProbe && probeGeneration.get() == myProbeGen) {
                    stopProbeCoreBlocking()
                }
            }

            val summaryNotice = if (useRealCore) {
                "Сквозной тест: ${aliveCounter.get()}/${toProbe.size} живых"
            } else {
                "Упрощённый TCP-тест: ${aliveCounter.get()}/${toProbe.size} открыты"
            }
            _state.update { it.copy(pingingAll = false, pinnedNodeOrder = emptyList(), pingNotice = summaryNotice) }
            val modeLabel = if (useRealCore) "True-Probe мульти-URL" else "TCP fallback"
            pushLog("net", LogLevel.INFO, "Замер ($modeLabel) завершён: ${aliveCounter.get()}/${toProbe.size} живых")
        }
    }

    private data class ProbeSession(
        val port: Int,
        val secret: String,
        val idToProxyName: Map<String, String>,
    )

    private suspend fun startEphemeralProbeCore(state: VpnUiState, gen: Long): ProbeSession? {
        if (closed.get() || state.status != VpnStatus.Disconnected || state.nodes.isEmpty()) return null
        val port = WindowsSystemBridge.findFreeLoopbackPort(0)
        val secret = ByteArray(24).also { SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        val built = runCatching {
            CitrusConfigBuilder.buildProbeConfig(state, port, secret)
        }.getOrNull() ?: return null
        if (built.idToProxyName.isEmpty()) return null

        stopProbeCoreBlocking()
        if (closed.get() || probeGeneration.get() != gen || _state.value.status != VpnStatus.Disconnected) return null

        val svcAvailable = ServiceIpcClient.shared.isAvailable()
        if (svcAvailable) {
            val started = ServiceIpcClient.shared.startProbe(built.jsonText, port).getOrNull() ?: return null
            usingServiceProbe = true
            probeProcess = null
            val activePort = started.controllerPort.takeIf { it in 1..65535 } ?: port
            probePort = activePort
            probeSecret = secret

            var ready = false
            repeat(30) {
                if (closed.get() || probeGeneration.get() != gen || _state.value.status != VpnStatus.Disconnected) {
                    stopProbeCoreBlocking()
                    return null
                }
                if (controllerGet("/version", timeoutMs = 800L, port = activePort, secret = secret) != null) {
                    ready = true
                    return@repeat
                }
                delay(150L)
            }
            if (!ready) {
                stopProbeCoreBlocking()
                return null
            }
            return ProbeSession(port = activePort, secret = secret, idToProxyName = built.idToProxyName)
        }

        val coreDir = WindowsSystemBridge.findCoreDir() ?: return null
        val citrusExe = coreDir.resolve("citrus.exe")
        if (!Files.isRegularFile(citrusExe)) return null
        if (runCatching { AssetIntegrity.verifyFile("core/citrus.exe", citrusExe) }.isFailure) return null

        val probeCfg = WindowsSystemBridge.prepareRuntimeDir().resolve("probe.json")
        runCatching {
            Files.writeString(probeCfg, built.jsonText, StandardCharsets.UTF_8)
        }.getOrElse { return null }

        val proc = runCatching {
            ProcessBuilder(citrusExe.toString(), "-d", coreDir.toString(), "-f", probeCfg.toString())
                .directory(coreDir.toFile())
                .redirectErrorStream(true)
                .start()
        }.getOrNull() ?: run {
            runCatching { Files.deleteIfExists(probeCfg) }
            return null
        }

        // Drain stdout quietly so probe pipe can never deadlock
        Thread({
            runCatching { proc.inputStream.bufferedReader().use { r -> while (r.readLine() != null) {} } }
        }, "astat-probe-drain").apply { isDaemon = true; start() }

        usingServiceProbe = false
        probeProcess = proc
        probePort = port
        probeSecret = secret

        val pid = proc.pid()
        var ready = false
        var pidOk = false
        repeat(30) {
            if (closed.get() || probeGeneration.get() != gen || !proc.isAlive || _state.value.status != VpnStatus.Disconnected) {
                stopProbeCoreBlocking()
                return null
            }
            if (!pidOk) pidOk = WindowsSystemBridge.isLoopbackTcpPortOwnedByPid(port, pid)
            if (pidOk && controllerGet("/version", timeoutMs = 800L, port = port, secret = secret) != null) {
                ready = true
                return@repeat
            }
            delay(150L)
        }
        if (!ready) {
            stopProbeCoreBlocking()
            return null
        }
        return ProbeSession(port = port, secret = secret, idToProxyName = built.idToProxyName)
    }

    private fun stopProbeCoreBlocking() {
        val wasService = usingServiceProbe
        usingServiceProbe = false
        val proc = probeProcess
        probeProcess = null
        probePort = 0
        probeSecret = ""
        if (wasService) {
            runQuietly { ServiceIpcClient.shared.stopProbe() }
        }
        if (proc != null && proc.isAlive) {
            terminateProcessTree(proc, 800L)
        }
        runCatching {
            Files.deleteIfExists(WindowsSystemBridge.runtimeDir().resolve("probe.json"))
        }
    }

    fun refreshSubscription(subId: String) {
        val sub = _state.value.subscriptions.firstOrNull { it.id == subId } ?: return
        if (sub.url.isBlank()) return
        _state.update { s ->
            s.copy(subscriptions = s.subscriptions.map { if (it.id == subId) it.copy(isUpdating = true, lastError = null) else it })
        }
        activeSubJobs.remove(subId)?.cancel()
        val job = scope.launch {
            val allowHttp = _state.value.allowInsecureHttpSubscriptions
            val proxyPort = activeTunnelProxyPort()
            val res = runCatching {
                SubscriptionParser.fetchSubscription(
                    url = sub.url,
                    subId = subId,
                    allowInsecureHttp = allowHttp,
                    proxyPort = proxyPort,
                )
            }
            res.onSuccess { fetched ->
                if (_state.value.subscriptions.none { it.id == subId }) return@onSuccess
                if (fetched.nodes.isEmpty()) {
                    val msg = "Пустой список серверов — кэш сохранён"
                    var stillExists = false
                    _state.update { s ->
                        if (s.subscriptions.none { it.id == subId }) return@update s
                        stillExists = true
                        s.copy(
                            subscriptions = s.subscriptions.map {
                                if (it.id == subId) it.copy(isUpdating = false, lastError = msg) else it
                            },
                            statusNotice = if (s.status == VpnStatus.Disconnected) "${sub.name}: $msg" else s.statusNotice,
                        )
                    }
                    if (stillExists) pushLog("sub", LogLevel.WARN, "${sub.name}: $msg")
                    return@onSuccess
                }
                var applied = false
                _state.update { s ->
                    // WIN-M1: never resurrect nodes of a subscription deleted while fetch was in flight
                    if (s.subscriptions.none { it.id == subId }) return@update s
                    applied = true
                    applySubscriptionRefreshResult(s, subId, fetched)
                }
                if (applied) {
                    persistCurrentState()
                    val via = if (proxyPort != null) " (через туннель)" else ""
                    pushLog("sub", LogLevel.INFO, "${sub.name}: получено ${fetched.nodes.size} узлов$via")
                    pingAllNodes()
                }
            }.onFailure { err ->
                if (err is CancellationException) throw err
                val safeMsg = CitrusConfigBuilder.redactSensitive(err.message.orEmpty()).take(48)
                var stillExists = false
                _state.update { s ->
                    if (s.subscriptions.none { it.id == subId }) return@update s
                    stillExists = true
                    s.copy(
                        subscriptions = s.subscriptions.map {
                            if (it.id == subId) it.copy(isUpdating = false, lastError = safeMsg) else it
                        },
                        statusNotice = if (s.status == VpnStatus.Disconnected) "Ошибка подписки: $safeMsg" else s.statusNotice,
                    )
                }
                if (stillExists) pushLog("sub", LogLevel.WARN, "${sub.name}: ${err.message}")
            }
        }
        activeSubJobs[subId] = job
        job.invokeOnCompletion { activeSubJobs.remove(subId, job) }
    }

    fun submitImport() {
        val raw = _state.value.importValue.trim()
        val label = _state.value.importName.trim()
        submitImportRaw(raw, label)
    }

    fun importFromClipboard() {
        val clip = WindowsSystemBridge.readFromClipboard()?.trim().orEmpty()
        if (clip.isEmpty()) {
            _state.update { it.copy(statusNotice = "Буфер обмена пуст") }
            return
        }
        submitImportRaw(clip, label = "")
    }

    fun importQrFromFile(path: Path) {
        scope.launch {
            val res = QrHelper.decodeQrFromFile(path)
            res.onSuccess { decoded ->
                submitImportRaw(decoded, label = "")
                pushLog("sub", LogLevel.INFO, "QR-код распознан офлайн (${decoded.length} симв.)")
            }.onFailure { err ->
                val msg = ErrorHumanizer.humanize(err.message).message
                _state.update { it.copy(statusNotice = msg) }
                pushLog("sub", LogLevel.WARN, "QR импорт: ${err.message}")
            }
        }
    }

    fun submitImportRaw(rawInput: String, label: String = "") {
        val raw = rawInput.trim()
        if (raw.isEmpty()) return
        scope.launch {
            if (isSubscriptionFeedInput(raw)) {
                val subId = "sub-${SubscriptionParser.stableId(raw)}"
                val placeholderName = label.ifEmpty { runCatching { URI.create(raw).host }.getOrNull() ?: "Подписка" }
                _state.update { it.copy(showImportForm = false, importName = "", importValue = "", statusNotice = "Загрузка подписки…") }
                val allowHttp = _state.value.allowInsecureHttpSubscriptions
                val proxyPort = activeTunnelProxyPort()
                runCatching {
                    SubscriptionParser.fetchSubscription(
                        url = raw,
                        subId = subId,
                        allowInsecureHttp = allowHttp,
                        proxyPort = proxyPort,
                    )
                }
                    .onSuccess { fetched ->
                        if (fetched.nodes.isEmpty()) {
                            _state.update { it.copy(statusNotice = "В подписке не найдены серверы") }
                            pushLog("sub", LogLevel.WARN, "Подписка загружена, но валидные узлы не найдены")
                            return@onSuccess
                        }
                        val sub = Subscription(
                            id = subId,
                            name = label.ifEmpty { fetched.title ?: placeholderName },
                            url = raw,
                            urlHint = raw.removePrefix("https://").removePrefix("http://").take(34),
                            updatedLabel = SubscriptionParser.nowShortTime(),
                            lastUpdatedEpochMs = System.currentTimeMillis(),
                            updateIntervalHours = (fetched.updateIntervalHours ?: SubscriptionParser.DEFAULT_UPDATE_INTERVAL_HOURS)
                                .coerceIn(SubscriptionParser.MIN_UPDATE_INTERVAL_HOURS, SubscriptionParser.MAX_UPDATE_INTERVAL_HOURS),
                            nodeCount = fetched.nodes.size,
                            usedGb = fetched.usedBytes?.let { b -> b / (1024f * 1024f * 1024f) } ?: 0f,
                            totalGb = fetched.totalBytes?.let { b -> b / (1024f * 1024f * 1024f) } ?: 0f,
                            expireLabel = SubscriptionParser.formatExpire(fetched.expireTs),
                        )
                        _state.update { s ->
                            val nextSubs = s.subscriptions.filterNot { it.id == subId } + sub
                            val nextNodes = s.nodes.filterNot { it.subscriptionId == subId } + fetched.nodes
                            val selId = s.selectedNodeId.takeIf { id -> nextNodes.any { it.id == id } } ?: nextNodes.first().id
                            s.copy(subscriptions = nextSubs, nodes = nextNodes, selectedNodeId = selId, inspectedNodeId = selId, statusNotice = "Добавлено ${fetched.nodes.size} серверов")
                        }
                        persistCurrentState()
                        pushLog("sub", LogLevel.INFO, "Импортирована подписка: ${fetched.nodes.size} узлов")
                        pingAllNodes()
                    }
                    .onFailure { err ->
                        val human = ErrorHumanizer.humanize(err.message)
                        _state.update { it.copy(statusNotice = human.title) }
                        pushLog("sub", LogLevel.WARN, "Ошибка импорта подписки: ${err.message}")
                    }
            } else {
                val parsed = SubscriptionParser.parsePayload(raw, "manual")
                if (parsed.isEmpty()) {
                    _state.update { it.copy(statusNotice = "Не удалось распознать URI / Base64 / AmneziaWG") }
                    return@launch
                }
                val finalNodes = if (label.isNotEmpty() && parsed.size == 1) listOf(parsed.first().copy(city = label)) else parsed
                _state.update { s ->
                    val nextNodes = finalNodes + s.nodes.filterNot { n -> finalNodes.any { it.id == n.id } }
                    s.copy(
                        nodes = nextNodes,
                        selectedNodeId = finalNodes.first().id,
                        inspectedNodeId = finalNodes.first().id,
                        showImportForm = false,
                        importName = "",
                        importValue = "",
                        statusNotice = "Добавлено ${finalNodes.size} серверов",
                    )
                }
                persistCurrentState()
                pushLog("sub", LogLevel.INFO, "Импортированы ручные узлы: ${finalNodes.size}")
                pingAllNodes()
            }
        }
    }

    fun deleteSubscription(subId: String) {
        activeSubJobs.remove(subId)?.cancel()
        val current = _state.value
        val targetSub = current.subscriptions.firstOrNull { it.id == subId } ?: return
        val wasConnectedNodeDeleted = current.status != VpnStatus.Disconnected &&
            current.nodes.any { it.id == current.selectedNodeId && it.subscriptionId == subId }
        _state.update { s ->
            val nextSubs = s.subscriptions.filterNot { it.id == subId }
            val nextNodes = s.nodes.filterNot { it.subscriptionId == subId }
            val nextFavs = s.favoriteIds.filter { id -> nextNodes.any { it.id == id } }.toSet()
            val nextFilter = if (s.nodeFilterSubId == subId) null else s.nodeFilterSubId
            val nextSel = if (nextNodes.any { it.id == s.selectedNodeId }) s.selectedNodeId else nextNodes.firstOrNull()?.id.orEmpty()
            val nextInsp = if (nextNodes.any { it.id == s.inspectedNodeId }) s.inspectedNodeId else nextSel
            s.copy(
                subscriptions = nextSubs,
                nodes = nextNodes,
                favoriteIds = nextFavs,
                nodeFilterSubId = nextFilter,
                selectedNodeId = nextSel,
                inspectedNodeId = nextInsp,
                currentPingMs = nextNodes.firstOrNull { it.id == nextSel }?.basePingMs ?: 0,
                statusNotice = "Подписка «${targetSub.name}» удалена",
            )
        }
        persistAsync(immediate = true)
        pushLog("sub", LogLevel.INFO, "Удалена подписка: ${targetSub.name}")
        if (wasConnectedNodeDeleted) {
            disconnect()
        }
    }

    fun checkForUpdates() {
        if (_state.value.updateChecking) return
        _state.update { it.copy(updateChecking = true, updateStatus = "Проверка…") }
        scope.launch {
            val result = runCatching {
                val body = fetchHttpsTextCapped(
                    url = "https://api.github.com/repos/TheFunder/ASTAT/releases/latest",
                    maxBytes = 1024 * 1024,
                    timeoutSec = 8,
                    accept = "application/vnd.github+json",
                )
                val obj = SubscriptionParser.json.parseToJsonElement(body).jsonObject
                val isPrerelease = (obj["prerelease"] as? JsonPrimitive)?.contentOrNull?.equals("true", true) == true
                val tag = (obj["tag_name"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
                val rawUrl = (obj["html_url"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
                val safeUrl = if (releaseUrlRegex.matches(rawUrl)) rawUrl else DEFAULT_RELEASE_URL

                var sigStatusSuffix = ""
                if (PINNED_RELEASE_PUBKEY_BASE64.isNotBlank()) {
                    val assets = obj["assets"] as? JsonArray
                    val manifestUrl = findAssetUrl(assets, "manifest.json")
                    val sigUrl = findAssetUrl(assets, "manifest.json.sig")
                    if (manifestUrl != null && sigUrl != null) {
                        val manifestBytes = fetchHttpsTextCapped(manifestUrl, 256 * 1024, 8, "*/*")
                            .toByteArray(StandardCharsets.UTF_8)
                        val sigB64 = fetchHttpsTextCapped(sigUrl, 4096, 8, "*/*").trim().removePrefix("ed25519:").trim()
                        if (!Ed25519Verifier.verifyBase64(manifestBytes, sigB64, PINNED_RELEASE_PUBKEY_BASE64)) {
                            throw SecurityException("Подпись Ed25519 манифеста релиза недействительна")
                        }
                        sigStatusSuffix = " (подпись OK)"
                    }
                }
                Triple(if (isPrerelease) "" else tag, safeUrl, sigStatusSuffix)
            }
            result.onSuccess { (tag, url, sigNote) ->
                val newer = tag.isNotEmpty() && isNewerSemver(tag, APP_VERSION)
                _state.update {
                    it.copy(
                        updateChecking = false,
                        updateAvailableTag = if (newer) tag else null,
                        latestReleaseUrl = url,
                        updateStatus = if (newer) "Доступна $tag$sigNote" else "Обновлений нет",
                    )
                }
                pushLog("core", LogLevel.INFO, if (newer) "Найдено обновление: $tag$sigNote" else "Установлена актуальная версия v$APP_VERSION")
            }.onFailure { err ->
                _state.update {
                    it.copy(
                        updateChecking = false,
                        updateStatus = "Ошибка проверки",
                    )
                }
                pushLog("core", LogLevel.WARN, "Проверка обновлений: ${err.message}")
            }
        }
    }

    private fun findAssetUrl(assets: JsonArray?, fileName: String): String? {
        if (assets == null) return null
        for (el in assets) {
            val o = el as? JsonObject ?: continue
            val name = (o["name"] as? JsonPrimitive)?.contentOrNull ?: continue
            if (!name.equals(fileName, ignoreCase = false)) continue
            val dl = (o["browser_download_url"] as? JsonPrimitive)?.contentOrNull?.trim() ?: continue
            if (assetUrlRegex.matches(dl)) return dl
        }
        return null
    }

    private fun fetchHttpsTextCapped(url: String, maxBytes: Int, timeoutSec: Long, accept: String): String {
        var lastResp: HttpResponse<java.io.InputStream>? = null
        return try {
            fetchWithAllowlistedRedirects(
                initialUrl = url,
                maxRedirects = MAX_UPDATE_REDIRECTS,
                execute = { currentUrl ->
                    val req = HttpRequest.newBuilder(URI.create(currentUrl))
                        .timeout(Duration.ofSeconds(timeoutSec))
                        .header("User-Agent", "ASTAT/$APP_VERSION (Windows)")
                        .header("Accept", accept)
                        .GET()
                        .build()
                    val r = httpClient.send(req, HttpResponse.BodyHandlers.ofInputStream())
                    val status = r.statusCode()
                    val headerMap = buildMap {
                        r.headers().firstValue("location").ifPresent { put("location", it) }
                    }
                    if (status in redirectStatusCodes) {
                        r.body().use { }
                    } else {
                        lastResp = r
                    }
                    status to headerMap
                },
                readBody = {
                    val finalResp = lastResp ?: error("Пустой ответ обновления")
                    lastResp = null
                    finalResp.body().use { stream ->
                        val out = ByteArrayOutputStream(minOf(8192, maxBytes))
                        val buf = ByteArray(4096)
                        var total = 0
                        while (true) {
                            val n = stream.read(buf)
                            if (n <= 0) break
                            total += n
                            if (total > maxBytes) error("Ответ слишком большой")
                            out.write(buf, 0, n)
                        }
                        out.toString(StandardCharsets.UTF_8)
                    }
                },
            )
        } finally {
            lastResp?.body()?.let { s -> runQuietly { s.close() } }
        }
    }

    fun openLatestRelease() {
        val url = _state.value.latestReleaseUrl
            ?.takeIf { releaseUrlRegex.matches(it) }
            ?: DEFAULT_RELEASE_URL
        runQuietly {
            val sysRoot = System.getenv("SystemRoot")?.takeIf { it.isNotBlank() } ?: "C:\\Windows"
            val explorer = Paths.get(sysRoot, "explorer.exe").toString()
            ProcessBuilder(explorer, url)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start()
        }
    }

    fun deleteNode(id: String) {
        _state.update { s ->
            val next = s.nodes.filterNot { it.id == id }
            val nextSel = if (s.selectedNodeId == id) next.firstOrNull()?.id.orEmpty() else s.selectedNodeId
            val nextInsp = if (s.inspectedNodeId == id) nextSel else s.inspectedNodeId
            s.copy(nodes = next, selectedNodeId = nextSel, inspectedNodeId = nextInsp, favoriteIds = s.favoriteIds - id)
        }
        persistAsync(immediate = true)
    }

    fun toggleFavorite(id: String) {
        _state.update { s -> s.copy(favoriteIds = if (id in s.favoriteIds) s.favoriteIds - id else s.favoriteIds + id) }
        persistAsync(immediate = true)
    }

    fun setConnectionMode(mode: ConnectionMode) {
        _state.update { it.copy(connectionMode = mode) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun setRoutingMode(mode: RoutingMode) {
        _state.update { it.copy(routingMode = mode) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun setDnsPreset(preset: DnsPreset) {
        _state.update { it.copy(dnsPreset = preset) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun setTunStack(stack: TunStack) {
        _state.update { it.copy(tunStack = stack) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun setFingerprint(fp: ClientFingerprint) {
        _state.update { it.copy(fingerprint = fp) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun setGraphicsMode(mode: GraphicsMode) {
        _state.update { it.copy(graphicsMode = mode) }
        persistAsync(immediate = true)
    }

    fun toggleSetting(transform: (VpnUiState) -> VpnUiState, requiresRestart: Boolean = false) {
        _state.update(transform)
        persistAsync(immediate = true)
        if (requiresRestart) reconnectIfActive()
    }

    fun setKillSwitchEnabled(enabled: Boolean) {
        _state.update { it.copy(killSwitchEnabled = enabled) }
        persistAsync(immediate = true)
        if (!enabled) {
            scope.launch {
                lifecycleMutex.withLock {
                    disengageKillSwitchIfActive()
                }
            }
        } else if (_state.value.status == VpnStatus.Connected) {
            reconnectIfActive()
        }
    }

    fun setAllowLanInKillSwitch(allow: Boolean) {
        _state.update { it.copy(allowLanInKillSwitch = allow) }
        persistAsync(immediate = true)
        if (_state.value.killSwitchEngaged && _state.value.status == VpnStatus.Connected) {
            reconnectIfActive()
        }
    }

    fun setAllowLanEnabled(enabled: Boolean) {
        val currentPw = _state.value.lanPassword
        val nextPw = if (enabled && currentPw.trim().length < CitrusConfigBuilder.MIN_LAN_PASSWORD_LEN) {
            CitrusConfigBuilder.generateLanPassword(24)
        } else currentPw
        _state.update {
            it.copy(
                allowLanEnabled = enabled,
                lanPassword = nextPw,
                statusNotice = if (enabled) "Allow LAN включён (защищён паролем)" else "Allow LAN выключен",
            )
        }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun regenerateLanPassword() {
        val nextPw = CitrusConfigBuilder.generateLanPassword(24)
        _state.update { it.copy(lanPassword = nextPw, statusNotice = "Создан новый пароль Allow LAN") }
        persistAsync(immediate = true)
        if (_state.value.allowLanEnabled) reconnectIfActive()
    }

    fun copyLanPassword() {
        val pw = _state.value.lanPassword
        if (pw.isBlank()) return
        if (WindowsSystemBridge.copyToClipboard(pw, sensitive = true)) {
            _state.update { it.copy(statusNotice = "Пароль Allow LAN скопирован (автоочистка 45с)") }
        }
    }

    fun setFixedMixedPort(port: Int) {
        val clean = if (port in 1024..65535) port else 0
        _state.update { it.copy(fixedMixedPort = clean) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun setLanPort(port: Int) {
        val clean = if (port in 1024..65535) port else 0
        _state.update { it.copy(lanPort = clean) }
        persistAsync(immediate = true)
        if (_state.value.allowLanEnabled) reconnectIfActive()
    }

    fun setCustomDohUrl(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isNotEmpty()) {
            val check = runCatching { SubscriptionParser.validateCustomDohUrl(trimmed, skipDnsLookup = true) }
            if (check.isFailure) {
                _state.update { it.copy(statusNotice = ErrorHumanizer.humanize(check.exceptionOrNull()?.message).message) }
                return
            }
        }
        _state.update {
            it.copy(
                customDohUrl = trimmed,
                statusNotice = if (trimmed.isEmpty()) "Используется стандартный DoH" else "Пользовательский DoH сохранён",
            )
        }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun fetchExitIp() {
        if (_state.value.exitIpLoading) return
        _state.update { it.copy(exitIpLoading = true) }
        scope.launch {
            val proxyPort = activeTunnelProxyPort()
            val info = PulseEngine.fetchExitIpInfo(proxyPort)
            _state.update {
                it.copy(
                    exitIpLoading = false,
                    exitIpInfo = info,
                    exitIpRevealed = false,
                    statusNotice = if (info == null) "Не удалось определить Exit IP" else null,
                )
            }
            if (info != null) {
                pushLog("net", LogLevel.INFO, "Exit IP проверен (${info.countryCode ?: "—"})")
            }
        }
    }

    fun runPulseDiagnostic() {
        if (_state.value.pulseUiState.stage == PulseStage.RUNNING_SAMPLE) return
        val s = _state.value
        val isConnected = s.status == VpnStatus.Connected
        val isTun = s.connectionMode == ConnectionMode.VpnTun
        val proxyPort = activeTunnelProxyPort()
        val modeLabel = if (isConnected) "${s.connectionMode.label} (${s.routingMode.label})" else "Прямой канал"
        _state.update {
            it.copy(
                showPulseDrawer = true,
                pulseUiState = PulseUiState(stage = PulseStage.RUNNING_SAMPLE, progressPct = 5, currentStep = "Запуск Pulse…"),
            )
        }
        pulseJob?.cancel()
        pulseJob = scope.launch {
            try {
                val (sample, verdict) = PulseEngine.runFullDiagnostic(
                    modeLabel = modeLabel,
                    isConnected = isConnected,
                    isTunMode = isTun,
                    proxyPort = proxyPort,
                    routingMode = s.routingMode,
                    onProgress = { pct, step ->
                        _state.update { st ->
                            st.copy(pulseUiState = st.pulseUiState.copy(progressPct = pct, currentStep = step))
                        }
                    },
                )
                _state.update {
                    it.copy(
                        pulseUiState = PulseUiState(
                            stage = PulseStage.COMPLETED,
                            progressPct = 100,
                            currentStep = "Готово",
                            sample = sample,
                            verdict = verdict,
                        ),
                    )
                }
                pushLog("pulse", LogLevel.INFO, "Pulse: ${verdict.score}/10 (${verdict.grade})")
            } catch (ce: CancellationException) {
                throw ce
            } catch (err: Throwable) {
                val human = ErrorHumanizer.humanize(err.message)
                _state.update {
                    it.copy(
                        pulseUiState = PulseUiState(
                            stage = PulseStage.ERROR,
                            progressPct = 0,
                            errorMessage = human.message,
                        ),
                    )
                }
                pushLog("pulse", LogLevel.WARN, "Ошибка Pulse: ${err.message}")
            }
        }
    }

    fun copyPulseReport() {
        val report = _state.value.pulseUiState.verdict?.anonymizedReport ?: return
        if (WindowsSystemBridge.copyToClipboard(report)) {
            _state.update { it.copy(statusNotice = "Обезличенный отчёт Pulse скопирован") }
        }
    }

    fun exportEncryptedBackup(dest: Path, passphrase: String) {
        scope.launch {
            runCatching {
                val plaintext = SubscriptionParser.json.encodeToString(PersistedAppData.serializer(), buildPersistedAppData())
                val container = BackupCrypto.encrypt(plaintext.toByteArray(StandardCharsets.UTF_8), passphrase)
                WindowsSystemBridge.writeProtectedFile(dest, container, adminOnlyWhenElevated = false)
            }.onSuccess {
                _state.update { it.copy(statusNotice = "Резервная копия ASTATBAK1 сохранена") }
                pushLog("sec", LogLevel.INFO, "Экспортирована зашифрованная резервная копия ASTATBAK1")
            }.onFailure { err ->
                val human = ErrorHumanizer.humanize(err.message)
                _state.update { it.copy(statusNotice = human.message) }
                pushLog("sec", LogLevel.WARN, "Экспорт бэкапа: ${err.message}")
            }
        }
    }

    fun importEncryptedBackup(src: Path, passphrase: String) {
        scope.launch {
            runCatching {
                require(AssetIntegrity.isRegularNonReparseFile(src)) { "Файл резервной копии недоступен" }
                val bytes = Files.readAllBytes(src)
                val decrypted = BackupCrypto.decrypt(bytes, passphrase).toString(StandardCharsets.UTF_8)
                SubscriptionParser.json.decodeFromString<PersistedAppData>(decrypted)
            }.onSuccess { data ->
                val nextSubs = data.subscriptions.map { it.toRuntime() }
                val nextNodes = data.nodes.map { it.toRuntime() }
                val selId = data.selectedNodeId.takeIf { id -> nextNodes.any { it.id == id } } ?: nextNodes.firstOrNull()?.id.orEmpty()
                _state.update { s ->
                    s.copy(
                        subscriptions = nextSubs,
                        nodes = nextNodes,
                        selectedNodeId = selId,
                        inspectedNodeId = selId,
                        favoriteIds = data.favoriteIds.toSet(),
                        rules = data.rules.map { it.toRuntime() },
                        dnsPreset = runCatching { DnsPreset.valueOf(data.dnsPreset) }.getOrDefault(s.dnsPreset),
                        customDohUrl = data.customDohUrl,
                        autoGoal = runCatching { AutoGoal.valueOf(data.autoGoal) }.getOrDefault(s.autoGoal),
                        manualNodePinned = data.manualNodePinned,
                        fragmentEnabled = data.fragmentEnabled,
                        singMuxEnabled = data.singMuxEnabled,
                        transferCheckEnabled = data.transferCheckEnabled,
                        statusNotice = "Импортирован бэкап: ${nextNodes.size} серверов",
                    )
                }
                persistCurrentState()
                pushLog("sec", LogLevel.INFO, "Восстановлена резервная копия ASTATBAK1 (${nextNodes.size} серверов)")
                pingAllNodes()
            }.onFailure { err ->
                val human = ErrorHumanizer.humanize(err.message)
                _state.update { it.copy(statusNotice = human.message) }
                pushLog("sec", LogLevel.WARN, "Импорт бэкапа: ${err.message}")
            }
        }
    }

    fun copyFilteredLogs() {
        val s = _state.value
        val q = s.logSearch.trim().lowercase(Locale.ROOT)
        val lines = s.logs.filter { log ->
            val lvlOk = when (s.logFilter) {
                LogFilter.All -> true
                LogFilter.Info -> log.level == LogLevel.INFO
                LogFilter.Warn -> log.level == LogLevel.WARN
            }
            val qOk = q.isEmpty() ||
                log.message.lowercase(Locale.ROOT).contains(q) ||
                log.source.lowercase(Locale.ROOT).contains(q)
            lvlOk && qOk
        }
        val text = lines.joinToString("\n") {
            "[${it.time}][${it.source}][${it.level}] ${CitrusConfigBuilder.redactSensitive(it.message)}"
        }
        if (WindowsSystemBridge.copyToClipboard(text)) {
            _state.update { it.copy(logsCopied = true, statusNotice = "Скопировано строк: ${lines.size}") }
        }
    }

    /**
     * Wires the "Запускать с Windows" toggle directly to standard `HKCU\...\Run`
     * (works completely without Administrator rights).
     */
    fun toggleAutostartWindows() {
        val target = !_state.value.autoStartWindows
        scope.launch {
            val res = WindowsSystemBridge.setAutostartEnabled(target)
            val actual = WindowsSystemBridge.isAutostartEnabled()
            _state.update {
                it.copy(
                    autoStartWindows = actual,
                    statusNotice = res.exceptionOrNull()?.message
                        ?: if (actual) "Автозапуск с Windows включён" else "Автозапуск с Windows выключен",
                )
            }
            res.onSuccess {
                pushLog("sys", LogLevel.INFO, if (actual) "Автозапуск добавлен в HKCU\\...\\Run (--minimized)" else "Автозапуск удалён из HKCU\\...\\Run")
            }.onFailure { err ->
                pushLog("sys", LogLevel.WARN, "Автозапуск: ${err.message}")
            }
        }
    }

    fun refreshRunningApps() {
        if (_state.value.runningAppsLoading) return
        _state.update { it.copy(runningAppsLoading = true) }
        scope.launch {
            val apps = WindowsSystemBridge.enumerateRunningDesktopApps()
            _state.update { it.copy(runningApps = apps, runningAppsLoading = false) }
        }
    }

    fun setProcessRule(exeName: String, action: RuleAction?) {
        val clean = exeName.trim().substringAfterLast('\\').substringAfterLast('/')
        if (clean.isEmpty()) return
        val protectedEntry = WindowsSystemBridge.sanitizeRunningProcessEntries(sequenceOf(clean)).firstOrNull()
        if (protectedEntry == null) {
            _state.update { it.copy(statusNotice = "Недопустимое имя процесса: $clean") }
            return
        }
        if (protectedEntry.isProtectedCore) {
            _state.update { it.copy(statusNotice = "${protectedEntry.exeName} — системный процесс ASTAT (защищён от зацикливания)") }
            return
        }
        _state.update { s ->
            val without = s.rules.filterNot {
                it.kind == RuleKind.ProcessName && it.value.equals(protectedEntry.exeName, ignoreCase = true)
            }
            val next = if (action == null) {
                without
            } else {
                without + CustomRule("app-${System.nanoTime()}", RuleKind.ProcessName, protectedEntry.exeName, action, enabled = true)
            }
            s.copy(
                rules = next,
                statusNotice = if (action == null) "Правило для ${protectedEntry.exeName} удалено" else "${protectedEntry.exeName} → ${action.label}",
            )
        }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun addRule() {
        val s = _state.value
        val v = s.newRuleValue.trim()
        if (v.isEmpty()) return
        val kind = when {
            v.contains("/") -> RuleKind.IpCidr
            v.endsWith(".exe", true) -> RuleKind.ProcessName
            else -> RuleKind.DomainSuffix
        }
        val rule = CustomRule("r-${System.nanoTime()}", kind, v, s.newRuleAction)
        if (CitrusConfigBuilder.formatValidRule(rule) == null) {
            _state.update { it.copy(statusNotice = "Некорректное правило: проверьте домен, CIDR или имя .exe") }
            return
        }
        _state.update { it.copy(rules = it.rules + rule, newRuleValue = "") }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun addQuickRule(conn: ActiveConnection, action: RuleAction) {
        val host = conn.host.trim()
        if (host.isEmpty() || host == "—") return
        val rule = CustomRule("qc-${System.nanoTime()}", RuleKind.DomainSuffix, host, action)
        _state.update { it.copy(rules = it.rules + rule, bypassRightTab = BypassRightTab.Rules) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun toggleRule(id: String) {
        _state.update { s -> s.copy(rules = s.rules.map { if (it.id == id) it.copy(enabled = !it.enabled) else it }) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun removeRule(id: String) {
        _state.update { s -> s.copy(rules = s.rules.filterNot { it.id == id }) }
        persistAsync(immediate = true)
        reconnectIfActive()
    }

    fun closeAllConnections() {
        scope.launch {
            controllerDelete("/connections")
            _state.update { it.copy(connections = emptyList()) }
        }
    }

    fun toggleZapret() {
        val gen = operationGeneration.incrementAndGet()
        connectJob?.cancel()
        scope.launch {
            lifecycleMutex.withLock {
                if (closed.get() || gen != operationGeneration.get()) return@withLock
                val s = _state.value
                if (s.zapretEnabled || zapretProcess != null || usingServiceZapret) {
                    stopZapretInternal()
                    _state.update { it.copy(zapretEnabled = false) }
                    pushLog("dpi", LogLevel.INFO, "Zapret DPI и WinDivert остановлены")
                    persistCurrentState()
                } else {
                    // Lumen-style conflict guard enforced inside lifecycleMutex before starting Zapret
                    if (!checkExternalConflictsOrNotify("Zapret", ownZapretActive = false)) {
                        return@withLock
                    }
                    if (gen != operationGeneration.get()) return@withLock

                    // WIN-H1 Option A: strictly mutually exclusive Zapret vs ALL VPN modes (VpnTun, SystemProxy, Local)
                    if (citrusProcess != null || usingService || _state.value.status != VpnStatus.Disconnected) {
                        stopCitrusInternal()
                        _state.update {
                            it.copy(
                                status = VpnStatus.Disconnected,
                                downloadMbps = 0f,
                                uploadMbps = 0f,
                                connections = emptyList(),
                                statusNotice = "VPN остановлен — включён Zapret DPI",
                            )
                        }
                        pushLog("core", LogLevel.INFO, "VPN остановлен во избежание конфликта с Zapret / WinDivert")
                    }
                    if (gen != operationGeneration.get()) return@withLock

                    val preset = s.selectedZapretPreset.ifEmpty { s.zapretPresets.firstOrNull()?.id.orEmpty() }
                    startZapretInternal(preset, gen)
                    persistCurrentState()
                }
            }
        }
    }

    fun selectZapretPreset(presetId: String) {
        val gen = operationGeneration.incrementAndGet()
        scope.launch {
            lifecycleMutex.withLock {
                _state.update { it.copy(selectedZapretPreset = presetId) }
                if (closed.get() || gen != operationGeneration.get()) {
                    persistCurrentState()
                    return@withLock
                }
                val active = _state.value.zapretEnabled || zapretProcess != null || usingServiceZapret
                if (active) {
                    if (!checkExternalConflictsOrNotify("Zapret", ownZapretActive = true)) {
                        persistCurrentState()
                        return@withLock
                    }
                    stopZapretInternal()
                    if (gen == operationGeneration.get()) {
                        startZapretInternal(presetId, gen)
                    }
                }
                persistCurrentState()
            }
        }
    }

    private suspend fun startZapretInternal(presetId: String, gen: Long) {
        if (presetId.isEmpty()) {
            pushLog("dpi", LogLevel.WARN, "Нет доступных профилей zapret/*.bat")
            return
        }
        stopZapretInternal()

        val svcAvailable = ServiceIpcClient.shared.isAvailable()
        if (svcAvailable) {
            val svcRes = ServiceIpcClient.shared.startZapret(presetId)
            val started = svcRes.getOrElse { err ->
                val msg = err.message ?: "ASTATService не смог запустить Zapret"
                _state.update { it.copy(zapretEnabled = false, statusNotice = msg.take(64)) }
                pushLog("dpi", LogLevel.WARN, msg)
                return
            }
            if (closed.get() || gen != operationGeneration.get()) {
                runQuietly { ServiceIpcClient.shared.stopZapret() }
                return
            }
            usingServiceZapret = true
            zapretProcess = null
            _state.update { it.copy(zapretEnabled = true) }
            pushLog("dpi", LogLevel.INFO, "Zapret запущен через ASTATService: ${started.preset} (pid=${started.pid})")
            serviceZapretWatchJob?.cancel()
            serviceZapretWatchJob = scope.launch {
                while (isActive && usingServiceZapret && gen == operationGeneration.get()) {
                    delay(1_800L)
                    val st = ServiceIpcClient.shared.status().getOrNull() ?: continue
                    if (!st.zapretRunning && usingServiceZapret && gen == operationGeneration.get()) {
                        lifecycleMutex.withLock {
                            if (usingServiceZapret && gen == operationGeneration.get()) {
                                usingServiceZapret = false
                                _state.update { it.copy(zapretEnabled = false) }
                                pushLog("dpi", LogLevel.INFO, "Zapret завершён (служба ASTATService)")
                                persistCurrentState()
                            }
                        }
                        return@launch
                    }
                }
            }
            return
        }

        if (!WindowsSystemBridge.isElevated()) {
            val msg = "Для Zapret DPI нужна служба ASTATService или запуск от имени администратора"
            _state.update { it.copy(zapretEnabled = false, statusNotice = msg) }
            pushLog("dpi", LogLevel.WARN, msg)
            return
        }

        val proc = WindowsSystemBridge.launchZapret(presetId) { msg ->
            _state.update { it.copy(zapretEnabled = false, statusNotice = CitrusConfigBuilder.redactSensitive(msg).take(52)) }
            pushLog("dpi", LogLevel.WARN, msg)
        } ?: return
        usingServiceZapret = false
        zapretProcess = proc
        streamProcessLogs(proc, "dpi")
        delay(400L)
        if (closed.get() || gen != operationGeneration.get()) {
            stopZapretInternal()
            return
        }
        if (!proc.isAlive) {
            val code = runCatching { proc.exitValue() }.getOrNull()
            WindowsSystemBridge.untrackZapretPid(proc.pid())
            zapretProcess = null
            WindowsSystemBridge.cleanupStaleWinDivertIfNoWinws()
            _state.update { it.copy(zapretEnabled = false, statusNotice = "Zapret не запустился — см. логи") }
            pushLog("dpi", LogLevel.WARN, "winws2.exe завершился сразу (код $code)")
            return
        }
        _state.update { it.copy(zapretEnabled = true) }
        pushLog("dpi", LogLevel.INFO, "Zapret запущен: $presetId")

        // Dedicated waiter thread (does not occupy Dispatchers.IO!) cleans up under lifecycleMutex on exit (WIN-M5/L7)
        val pid = proc.pid()
        Thread({
            runQuietly { proc.waitFor() }
            if (closed.get()) {
                if (!proc.isAlive) WindowsSystemBridge.untrackZapretPid(pid)
                return@Thread
            }
            scope.launch {
                lifecycleMutex.withLock {
                    if (zapretProcess === proc) {
                        zapretProcess = null
                        if (!proc.isAlive) {
                            WindowsSystemBridge.untrackZapretPid(pid)
                        }
                        WindowsSystemBridge.cleanupStaleWinDivertIfNoWinws()
                        _state.update { it.copy(zapretEnabled = false) }
                        pushLog("dpi", LogLevel.INFO, "Процесс winws2.exe завершён — WinDivert очищен")
                        persistCurrentState()
                    }
                }
            }
        }, "astat-zapret-watch-$pid").apply { isDaemon = true; start() }
    }

    private fun stopZapretInternal() {
        serviceZapretWatchJob?.cancel()
        serviceZapretWatchJob = null
        val wasService = usingServiceZapret
        usingServiceZapret = false
        if (wasService) {
            runQuietly { ServiceIpcClient.shared.stopZapret() }
        }
        val proc = zapretProcess
        zapretProcess = null
        if (proc != null) {
            val pid = proc.pid()
            val dead = terminateProcessTree(proc, 800L)
            // WIN-H5: only untrack PID after confirmed exit
            if (dead) {
                WindowsSystemBridge.untrackZapretPid(pid)
            }
        }
        if (!wasService) {
            WindowsSystemBridge.cleanupZapretAndWinDivert(killAllWinws = false)
        }
    }

    /**
     * Stops process tree and waits up to [waitMs] after `destroyForcibly()` (WIN-M7).
     * Returns `true` when process exit is confirmed.
     */
    private fun terminateProcessTree(proc: Process, waitMs: Long): Boolean {
        runQuietly {
            proc.descendants().forEach { child ->
                runQuietly { child.destroy() }
            }
        }
        runQuietly { proc.destroy() }
        var exited = runCatching { proc.waitFor(waitMs, TimeUnit.MILLISECONDS) }.getOrDefault(!proc.isAlive)
        if (!exited) {
            runQuietly {
                proc.descendants().forEach { child ->
                    runQuietly { child.destroyForcibly() }
                }
            }
            runQuietly { proc.destroyForcibly() }
            exited = runCatching { proc.waitFor(800L, TimeUnit.MILLISECONDS) }.getOrDefault(!proc.isAlive)
            runQuietly {
                proc.descendants().forEach { child ->
                    runCatching { child.onExit().get(800L, TimeUnit.MILLISECONDS) }
                }
            }
        }
        return exited || !proc.isAlive
    }

    fun copyNodeUri(nodeId: String) {
        val node = _state.value.nodes.firstOrNull { it.id == nodeId } ?: return
        val text = node.rawUri ?: "${node.protocolKind}://${node.endpoint}"
        if (WindowsSystemBridge.copyToClipboard(text, sensitive = true)) {
            _state.update { it.copy(uriCopiedId = nodeId) }
        }
    }

    fun copyDiagnosticsReport() {
        val s = _state.value
        val report = buildString {
            appendLine("ASTAT v$APP_VERSION ($APP_CODENAME) Core Diagnostic Report")
            appendLine("Status=${s.status} Mode=${s.connectionMode} Routing=${s.routingMode} AutoGoal=${s.autoGoal} Pinned=${s.manualNodePinned}")
            appendLine("Elevated=${s.isElevated} CoreAvailable=${s.coreAvailable} Nodes=${s.nodes.size} Subs=${s.subscriptions.size}")
            appendLine("DNS=${s.dnsPreset} CustomDoH=${if (s.customDohUrl.isBlank()) "none" else "set"} FakeIP=${s.fakeIpEnabled} TunStack=${s.tunStack} AdBlock=${s.adblockEnabled} KillSwitch=${s.killSwitchEnabled}(engaged=${s.killSwitchEngaged})")
            appendLine("AllowLAN=${s.allowLanEnabled} Fragment=${s.fragmentEnabled} SingMux=${s.singMuxEnabled} TransferCheck=${s.transferCheckEnabled}")
            appendLine("--- Logs (${s.logs.size}) ---")
            s.logs.forEach { appendLine("[${it.time}][${it.source}][${it.level}] ${CitrusConfigBuilder.redactSensitive(it.message)}") }
        }
        if (WindowsSystemBridge.copyToClipboard(report)) {
            _state.update { it.copy(diagCopied = true) }
        }
    }

    private fun startTelemetryLoop(proc: Process?, gen: Long, serviceMode: Boolean = false) {
        telemetryJob?.cancel()
        telemetryTickCount.set(0)
        telemetryJob = scope.launch {
            while (isActive && gen == operationGeneration.get()) {
                val alive = if (serviceMode) {
                    usingService && serviceVpnPid > 0L
                } else {
                    proc != null && proc.isAlive && citrusProcess === proc
                }
                if (!alive) break
                delay(if (windowMinimized) 2500L else 900L)
                if (gen != operationGeneration.get()) break
                val tick = telemetryTickCount.incrementAndGet()
                if (serviceMode && tick % 3 == 0) {
                    val st = ServiceIpcClient.shared.status().getOrNull()
                    if (st != null && !st.vpnRunning) break
                }
                if (!windowMinimized && gen == operationGeneration.get()) {
                    pollConnections()
                    if (tick % 3 == 0) {
                        pollProxiesInUse()
                    }
                }
            }
            if (!isActive || closed.get()) return@launch
            // WIN-H2: crash recovery runs under lifecycleMutex checking exact session owner
            lifecycleMutex.withLock {
                val stillOurs = if (serviceMode) usingService else (proc != null && citrusProcess === proc)
                if (stillOurs && gen == operationGeneration.get() && _state.value.status != VpnStatus.Disconnected) {
                    stopCitrusInternal()
                    _state.update {
                        it.copy(
                            status = VpnStatus.Disconnected,
                            downloadMbps = 0f,
                            uploadMbps = 0f,
                            connections = emptyList(),
                            history = List(36) { TrafficSample(0f, 0f) },
                            statusNotice = "Citrus остановился — проверьте логи",
                        )
                    }
                    pushLog("core", LogLevel.WARN, "Процесс citrus.exe неожиданно завершился — ресурсы очищены")
                }
            }
        }
    }

    private fun pollConnections() {
        val body = controllerGet("/connections") ?: return
        val root = runCatching { SubscriptionParser.json.parseToJsonElement(body).jsonObject }.getOrNull() ?: return
        val downTot = (root["downloadTotal"] as? JsonPrimitive)?.longOrNull ?: 0L
        val upTot = (root["uploadTotal"] as? JsonPrimitive)?.longOrNull ?: 0L
        val nowNs = System.nanoTime()

        val (downMbps, upMbps) = if (prevPollNanos > 0L) {
            val dt = max((nowNs - prevPollNanos) / 1_000_000_000.0, 0.1)
            val dDown = (downTot - prevDownTotal).coerceAtLeast(0L)
            val dUp = (upTot - prevUpTotal).coerceAtLeast(0L)
            ((dDown * 8.0) / (dt * 1_000_000.0)).toFloat() to ((dUp * 8.0) / (dt * 1_000_000.0)).toFloat()
        } else 0f to 0f

        prevDownTotal = downTot
        prevUpTotal = upTot
        prevPollNanos = nowNs

        val arr = root["connections"] as? JsonArray ?: JsonArray(emptyList())
        val nameToId = idToProxyName.entries.associate { (id, name) -> name to id }
        val chainInUseIds = linkedSetOf<String>()
        val parsedConns = arr.mapNotNull { el ->
            val o = el as? JsonObject ?: return@mapNotNull null
            val id = (o["id"] as? JsonPrimitive)?.contentOrNull ?: return@mapNotNull null
            val meta = o["metadata"] as? JsonObject
            val host = meta?.let { (it["host"] as? JsonPrimitive)?.contentOrNull }?.ifBlank { null }
                ?: meta?.let { (it["destinationIP"] as? JsonPrimitive)?.contentOrNull }?.ifBlank { null }
                ?: "—"
            val proc = meta?.let { (it["process"] as? JsonPrimitive)?.contentOrNull }?.ifBlank { null }
                ?: meta?.let { (it["processPath"] as? JsonPrimitive)?.contentOrNull }?.substringAfterLast('\\')
                ?: "system"
            val proto = meta?.let { (it["network"] as? JsonPrimitive)?.contentOrNull }?.uppercase() ?: "TCP"
            val chains = (o["chains"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
            chains.forEach { ch -> nameToId[ch]?.let(chainInUseIds::add) }
            val action = when {
                chains.any { it.contains("REJECT", true) } -> RuleAction.Reject
                chains.any { it.contains("DIRECT", true) } -> RuleAction.Direct
                else -> RuleAction.Proxy
            }
            val bytes = ((o["download"] as? JsonPrimitive)?.longOrNull ?: 0L) + ((o["upload"] as? JsonPrimitive)?.longOrNull ?: 0L)
            ActiveConnection(id, host, proc, proto, action, bytes / (1024f * 1024f))
        }.sortedByDescending { it.trafficMb }.take(12)

        _state.update { s ->
            if (s.status != VpnStatus.Connected) s
            else s.copy(
                downloadMbps = downMbps,
                uploadMbps = upMbps,
                sessionDownMb = downTot / (1024f * 1024f),
                sessionUpMb = upTot / (1024f * 1024f),
                history = s.history.drop(1) + TrafficSample(downMbps, upMbps),
                connections = parsedConns,
                inUseNodeIds = if (chainInUseIds.isNotEmpty()) chainInUseIds else s.inUseNodeIds,
            )
        }
    }

    private fun pollProxiesInUse() {
        val body = controllerGet("/proxies", timeoutMs = 1500L) ?: return
        val root = runCatching { SubscriptionParser.json.parseToJsonElement(body).jsonObject }.getOrNull() ?: return
        val proxies = root["proxies"] as? JsonObject ?: return
        val nameToId = idToProxyName.entries.associate { (id, name) -> name to id }

        val autoObj = proxies["AUTO"] as? JsonObject
        val autoNowName = (autoObj?.get("now") as? JsonPrimitive)?.contentOrNull
        val autoNowId = autoNowName?.let { nameToId[it] }

        val inUseNames = parseInUseNames(root)
        val inUseIds = inUseNames.mapNotNull { nameToId[it] }.toSet()

        _state.update { s ->
            if (s.status != VpnStatus.Connected) s
            else s.copy(
                autoActiveNodeId = autoNowId ?: s.autoActiveNodeId,
                inUseNodeIds = if (inUseIds.isNotEmpty()) (s.inUseNodeIds + inUseIds) else s.inUseNodeIds,
            )
        }
    }

    private fun measureActiveNodeDelay(nodeId: String) {
        scope.launch {
            val proxyName = idToProxyName[nodeId] ?: return@launch
            var res = measureCitrusDelayRich(proxyName)
            if (res == null) {
                val st = _state.value
                val trafficActive = nodeId in st.inUseNodeIds && (st.downloadMbps + st.uploadMbps) > 0.05f
                if (trafficActive) {
                    // Real traffic is flowing through this node right now — don't falsely cry Dead!
                    val prevGood = lastGoodPingMs[nodeId] ?: st.currentPingMs.takeIf { it > 0 } ?: 0
                    if (prevGood > 0) {
                        _state.update { s ->
                            s.copy(nodeHealthMap = s.nodeHealthMap + (nodeId to NodeHealth.Cached(prevGood, 0)))
                        }
                    }
                    return@launch
                }
                // One fast retry before penalizing transient QUIC/XHTTP jitter
                delay(ACTIVE_RETRY_WAIT_MS)
                res = measureCitrusDelayRich(proxyName)
            }
            _state.update { s ->
                if (res != null && res.delayMs > 0) {
                    consecutiveProbeFailures[nodeId] = 0
                    lastGoodPingMs[nodeId] = res.delayMs
                    val health = if (res.cached) NodeHealth.Cached(res.delayMs, res.jitterMs)
                    else NodeHealth.Alive(res.delayMs, res.jitterMs)
                    s.copy(
                        currentPingMs = if (s.selectedNodeId == nodeId) res.delayMs else s.currentPingMs,
                        nodes = s.nodes.map { if (it.id == nodeId) it.copy(basePingMs = res.delayMs) else it },
                        nodeHealthMap = s.nodeHealthMap + (nodeId to health),
                    )
                } else {
                    val fails = consecutiveProbeFailures.merge(nodeId, 1, Int::plus) ?: 1
                    val prevGood = lastGoodPingMs[nodeId] ?: 0
                    if (fails < DEAD_FAILURE_THRESHOLD && prevGood > 0) {
                        // Keep LastGood while confirming suspected outage (anti-flap!)
                        s.copy(
                            nodeHealthMap = s.nodeHealthMap + (nodeId to NodeHealth.Cached(prevGood, 0)),
                        )
                    } else {
                        s.copy(
                            currentPingMs = if (s.selectedNodeId == nodeId) -1 else s.currentPingMs,
                            nodes = s.nodes.map { if (it.id == nodeId) it.copy(basePingMs = -1) else it },
                            nodeHealthMap = s.nodeHealthMap + (nodeId to NodeHealth.Dead("тайм-аут")),
                        )
                    }
                }
            }
        }
    }

    private fun measureCitrusDelayRich(
        proxyName: String,
        port: Int = activeControllerPort,
        secret: String = controllerSecret,
    ): DelayProbeResult? = runCatching {
        val enc = URLEncoder.encode(proxyName, StandardCharsets.UTF_8).replace("+", "%20")
        val racedBody = controllerGet(
            "/proxies/$enc/delay?timeout=4000&detail=1&race=1&url=$CITRUS_DETAIL_DELAY_URL",
            timeoutMs = 4600L,
            port = port,
            secret = secret,
        )
        val parsed = racedBody?.let(::parseDelayResponseJson)
        if (parsed != null) return parsed
        // Secondary URL fallback in case an older core ignored race=1 or primary endpoint was blocked
        val fbBody = controllerGet(
            "/proxies/$enc/delay?timeout=3500&detail=1&url=$CITRUS_FALLBACK_DELAY_URL",
            timeoutMs = 4100L,
            port = port,
            secret = secret,
        ) ?: return null
        parseDelayResponseJson(fbBody)
    }.getOrNull()

    private fun measureCitrusDelay(proxyName: String): Int? = measureCitrusDelayRich(proxyName)?.delayMs

    private fun measureTcpDelay(host: String, port: Int): Int? = runCatching {
        val start = System.nanoTime()
        Socket().use { s ->
            s.connect(InetSocketAddress(host, port), 1800)
        }
        ((System.nanoTime() - start) / 1_000_000L).toInt().coerceAtLeast(1)
    }.getOrNull()

    private fun selectProxyInternal(group: String, proxyName: String): Boolean = runCatching {
        val enc = URLEncoder.encode(group, StandardCharsets.UTF_8).replace("+", "%20")
        val jsonBody = """{"name":${SubscriptionParser.json.encodeToString(kotlinx.serialization.serializer<String>(), proxyName)}}"""
        val req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$activeControllerPort/proxies/$enc"))
            .timeout(Duration.ofSeconds(3))
            .header("Authorization", "Bearer $controllerSecret")
            .header("Content-Type", "application/json")
            .PUT(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
            .build()
        httpClient.send(req, HttpResponse.BodyHandlers.discarding()).statusCode() in 200..299
    }.getOrDefault(false)

    private fun controllerGet(
        path: String,
        timeoutMs: Long = 1200L,
        port: Int = activeControllerPort,
        secret: String = controllerSecret,
    ): String? = runCatching {
        val req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$port$path"))
            .timeout(Duration.ofMillis(timeoutMs))
            .header("Authorization", "Bearer $secret")
            .GET()
            .build()
        val resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
        if (resp.statusCode() in 200..299) resp.body() else null
    }.getOrNull()

    private fun controllerDelete(path: String) {
        runQuietly {
            val req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$activeControllerPort$path"))
                .timeout(Duration.ofMillis(800))
                .header("Authorization", "Bearer $controllerSecret")
                .DELETE()
                .build()
            httpClient.send(req, HttpResponse.BodyHandlers.discarding())
        }
    }

    /**
     * WIN-L7: reads child process stdout/stderr on a dedicated bounded daemon thread
     * so long-lived `citrus.exe`/`winws2.exe` log pipes never pin `Dispatchers.IO` threads.
     */
    private fun streamProcessLogs(proc: Process, source: String) {
        Thread({
            runQuietly {
                BufferedReader(InputStreamReader(proc.inputStream, StandardCharsets.UTF_8)).use { br ->
                    while (true) {
                        val raw = VkTurnBridgeManager.readLineCapped(br, VkTurnBridgeManager.MAX_LOG_LINE_CHARS) ?: break
                        val clean = CitrusConfigBuilder.redactSensitive(raw).trim()
                        if (clean.isNotEmpty()) {
                            val isErr = clean.contains("fatal", true) || clean.contains("error", true) || clean.contains("err=", true) || clean.contains("failed", true)
                            if (source == "citrus" && isErr) {
                                lastCitrusError = clean.substringAfter("msg=").trim('"', ' ').ifBlank { clean }
                                val isTlsVerifyErr = clean.contains("x509", true) ||
                                    clean.contains("certificate", true) ||
                                    clean.contains("tls handshake", true) ||
                                    clean.contains("CRYPTO_ERROR", true)
                                if (isTlsVerifyErr && _state.value.rejectInsecureTls) {
                                    val tlsMsg = "Ошибка проверки TLS-сертификата (включено «Отклонять insecure TLS»)"
                                    _state.update { it.copy(statusNotice = tlsMsg) }
                                }
                            }
                            val lvl = if (isErr || clean.contains("warn", true)) {
                                LogLevel.WARN
                            } else LogLevel.INFO
                            pushLog(source, lvl, clean.take(180))
                        }
                    }
                }
            }
        }, "astat-log-$source-${proc.pid()}").apply {
            isDaemon = true
            start()
        }
    }

    private fun resolveServerIpsForKillSwitch(nodes: List<ServerNode>): List<String> {
        val raw = buildList {
            nodes.forEach { n ->
                if (n.protocolKind == "vkturn") return@forEach
                val host = n.server.trim().trim('[', ']')
                if (host.isEmpty()) return@forEach
                val addrs = runCatching { InetAddress.getAllByName(host) }.getOrNull() ?: return@forEach
                addrs.forEach { addr ->
                    addr.hostAddress?.takeIf { it.isNotBlank() }?.let(this::add)
                }
            }
        }
        return WindowsKillSwitch.normalizeServerIps(raw)
    }

    private fun disengageKillSwitchIfActive() {
        val svcAvailable = usingService || ServiceIpcClient.shared.isAvailable()
        if (svcAvailable) {
            val engaged = _state.value.killSwitchEngaged ||
                ServiceIpcClient.shared.status().getOrNull()?.ksEngaged == true
            if (!engaged) return
            val res = ServiceIpcClient.shared.disengageKillSwitch()
            if (res.isSuccess) {
                _state.update { it.copy(killSwitchEngaged = false) }
                pushLog("ks", LogLevel.INFO, "Kill Switch (WFP) снят")
            } else {
                pushLog("ks", LogLevel.WARN, "Не удалось снять Kill Switch (WFP): ${res.exceptionOrNull()?.message}")
            }
            return
        }
        val engaged = _state.value.killSwitchEngaged || runCatching { WindowsKillSwitch.isEngaged() }.getOrDefault(false)
        if (!engaged) return
        val res = WindowsKillSwitch.disengage()
        if (res.isSuccess) {
            _state.update { it.copy(killSwitchEngaged = false) }
            pushLog("ks", LogLevel.INFO, "Kill Switch (WFP) снят")
        } else {
            pushLog("ks", LogLevel.WARN, "Не удалось снять Kill Switch (WFP): ${res.exceptionOrNull()?.message}")
        }
    }

    private suspend fun stopCitrusInternal() {
        val currentJob = currentCoroutineContext()[Job]
        val tJob = telemetryJob
        telemetryJob = null
        if (tJob !== currentJob) {
            tJob?.cancel()
        }
        stopCitrusInternalBlocking(disengageKs = true)
    }

    private fun stopCitrusInternalBlocking(disengageKs: Boolean = true) {
        if (disengageKs) {
            disengageKillSwitchIfActive()
        }
        val wasService = usingService
        usingService = false
        serviceVpnPid = 0L
        val proc = citrusProcess
        citrusProcess = null
        if (wasService) {
            WindowsSystemBridge.emergencySyncDisableTun(activeControllerPort, controllerSecret)
            runQuietly { ServiceIpcClient.shared.stopVpn() }
        }
        if (proc != null && proc.isAlive) {
            WindowsSystemBridge.emergencySyncDisableTun(activeControllerPort, controllerSecret)
            terminateProcessTree(proc, 1200L)
        }
        if (!wasService) {
            WindowsSystemBridge.findCoreDir()?.let { coreDir ->
                WindowsSystemBridge.cleanupOrphanCitrusProcesses(coreDir)
                WindowsSystemBridge.cleanupOrphanVkTurnProcesses(coreDir)
            }
        }
        WindowsSystemBridge.restoreSystemProxy()
        if (!wasService) {
            WindowsSystemBridge.removeRuntimeConfig()
        }
        VkTurnBridgeManager.stop()
        idToProxyName = emptyMap()
        activeAutoGroupEmitted = false
        _state.update { it.copy(inUseNodeIds = emptySet(), autoActiveNodeId = null) }
    }

    private fun emergencyShutdown() {
        telemetryJob?.cancel()
        telemetryJob = null
        pulseJob?.cancel()
        pulseJob = null
        // Disengage KS on explicit shutdown when disabled by user; on disconnect it is already disengaged
        stopProbeCoreBlocking()
        stopCitrusInternalBlocking(disengageKs = !_state.value.killSwitchEnabled)
        stopZapretInternal()
    }

    private fun pushLog(source: String, level: LogLevel, msg: String) {
        val line = EngineLogLine(logTimeFmt.format(Instant.now()), source, level, CitrusConfigBuilder.redactSensitive(msg))
        _state.update { it.copy(logs = (it.logs + line).takeLast(MAX_LOG_LINES)) }
    }

    private fun persistAsync(immediate: Boolean = false) {
        pendingPersistDirty.set(true)
        persistDebounceJob?.cancel()
        persistDebounceJob = scope.launch {
            if (!immediate) {
                delay(PERSIST_DEBOUNCE_MS)
            }
            persistCurrentState()
        }
    }

    private suspend fun persistCurrentState() {
        persistMutex.withLock {
            pendingPersistDirty.set(false)
            persistCurrentStateLocked()
        }
    }

    private fun buildPersistedAppData(): PersistedAppData {
        val s = _state.value
        return PersistedAppData(
            subscriptions = s.subscriptions.map { it.toPersisted() },
            nodes = s.nodes.map { it.toPersisted() },
            selectedNodeId = s.selectedNodeId,
            favoriteIds = s.favoriteIds.toList(),
            rules = s.rules.map { it.toPersisted() },
            connectionMode = s.connectionMode.name,
            routingMode = s.routingMode.name,
            dnsPreset = s.dnsPreset.name,
            fakeIpEnabled = s.fakeIpEnabled,
            tunStack = s.tunStack.name,
            killSwitchEnabled = s.killSwitchEnabled,
            allowLanInKillSwitch = s.allowLanInKillSwitch,
            fixedMixedPort = s.fixedMixedPort,
            allowLanEnabled = s.allowLanEnabled,
            lanPort = s.lanPort,
            lanPassword = s.lanPassword,
            customDohUrl = s.customDohUrl,
            fragmentEnabled = s.fragmentEnabled,
            singMuxEnabled = s.singMuxEnabled,
            transferCheckEnabled = s.transferCheckEnabled,
            adblockEnabled = s.adblockEnabled,
            rejectInsecureTls = s.rejectInsecureTls,
            allowInsecureHttpSubscriptions = s.allowInsecureHttpSubscriptions,
            autoUpdateSubscriptions = s.autoUpdateSubscriptions,
            fingerprint = s.fingerprint.name,
            autoConnectOnStart = s.autoConnectOnStart,
            autoFastestEnabled = s.autoFastestEnabled,
            autoGoal = s.autoGoal.name,
            manualNodePinned = s.manualNodePinned,
            zapretEnabled = s.zapretEnabled,
            selectedZapretPreset = s.selectedZapretPreset,
            backdropPreset = s.backdropPreset.id,
            backdropShape = s.backdropShape.id,
            backdropHueShiftDeg = s.backdropHueShiftDeg,
            backdropIntensity = s.backdropIntensity,
            fluteStrength = s.fluteStrength,
            graphicsMode = s.graphicsMode.name,
            importedFromRemontyash = importedFromRemontyash,
        )
    }

    private fun persistCurrentStateLocked(): Boolean {
        val data = buildPersistedAppData()
        val ok = SubscriptionParser.saveState(WindowsSystemBridge.stateFile(), data)
        if (!ok) {
            val now = System.nanoTime()
            val prev = lastDpapiWarnNanos.get()
            if (prev == 0L || now - prev >= DPAPI_WARN_COOLDOWN_NANOS) {
                if (lastDpapiWarnNanos.compareAndSet(prev, now)) {
                    pushLog("sec", LogLevel.WARN, "Ошибка шифрования DPAPI — state.json не перезаписан открытым текстом")
                }
            }
        }
        return ok
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runQuietly { Runtime.getRuntime().removeShutdownHook(shutdownHook) }
        operationGeneration.incrementAndGet()
        connectJob?.cancel()
        telemetryJob?.cancel()
        autoUpdateJob?.cancel()
        persistDebounceJob?.cancel()
        activeSubJobs.values.forEach { runQuietly { it.cancel() } }
        activeSubJobs.clear()

        // WIN-M6: wait briefly for lifecycleMutex so no concurrent citrus.exe/winws2.exe launch races with exit
        runQuietly {
            runBlocking {
                if (pendingPersistDirty.get()) {
                    withTimeoutOrNull(1500L) {
                        persistMutex.withLock {
                            pendingPersistDirty.set(false)
                            persistCurrentStateLocked()
                        }
                    }
                }
                val acquired = withTimeoutOrNull(2000L) {
                    lifecycleMutex.withLock {
                        emergencyShutdown()
                        true
                    }
                }
                if (acquired != true) {
                    emergencyShutdown()
                }
            }
        }
        scope.cancel()
    }
}
