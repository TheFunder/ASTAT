package app.astat.liquid.core

import app.astat.liquid.model.ActiveConnection
import app.astat.liquid.model.BackdropPreset
import app.astat.liquid.model.BackdropShape
import app.astat.liquid.model.BypassRightTab
import app.astat.liquid.model.ClientFingerprint
import app.astat.liquid.model.ConnectionMode
import app.astat.liquid.model.CustomRule
import app.astat.liquid.model.DnsPreset
import app.astat.liquid.model.EngineLogLine
import app.astat.liquid.model.LogLevel
import app.astat.liquid.model.NodeSort
import app.astat.liquid.model.RoutingMode
import app.astat.liquid.model.RuleAction
import app.astat.liquid.model.RuleKind
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.Subscription
import app.astat.liquid.model.TrafficSample
import app.astat.liquid.model.TunStack
import app.astat.liquid.model.VpnStatus
import app.astat.liquid.model.VpnUiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Paths
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.max

/**
 * Real Citrus VPN Core Engine for ASTAT Liquid PC:
 * - Spawns bundled `core/citrus.exe` with hardened `citrus.json` & `.mrs` rule-sets.
 * - Live `/connections` telemetry (Mbps, session MB, 36-sample sparkline, active sockets).
 * - Hot node switching (`PUT /proxies/PROXY`), real proxy/TCP ping, subscription refresh/import.
 * - Safe Windows System Proxy save/restore, graceful TUN teardown, Zapret DPI lifecycle.
 * - Atomic persistence in `%APPDATA%\ASTAT-Liquid\state.json` + read-only seed from RemontyashConnect.
 */
class CitrusCoreEngine : Closeable {
    companion object {
        const val APP_VERSION = "6.2.3"
        // Optional pinned Ed25519 public key (Base64 raw 32 bytes) for signed manifest.json verification.
        // When configured, any release manifest present in GitHub assets must carry a valid signature.
        private const val PINNED_RELEASE_PUBKEY_BASE64 = ""
        private const val DEFAULT_RELEASE_URL = "https://github.com/TheFunder/ASTAT/releases/latest"
        private val releaseUrlRegex = Regex("""^https://github\.com/TheFunder/ASTAT/releases/(?:latest|tag/[A-Za-z0-9._-]+)$""")
        private val assetUrlRegex = Regex("""^https://github\.com/TheFunder/ASTAT/releases/download/[A-Za-z0-9._\-]+/[A-Za-z0-9._\-]+$""")

        internal fun isNewerSemver(candidateRaw: String, currentRaw: String): Boolean {
            val trimmed = candidateRaw.trim().removePrefix("v").removePrefix("V")
            // Ignore pre-release tags when checking stable releases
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
    private val connectGeneration = AtomicLong(0L)
    @Volatile private var citrusProcess: Process? = null
    @Volatile private var lastCitrusError: String? = null
    @Volatile private var zapretProcess: Process? = null
    @Volatile private var activeMixedPort: Int = 17890
    @Volatile private var activeControllerPort: Int = 19090
    @Volatile private var idToProxyName: Map<String, String> = emptyMap()
    @Volatile private var connectJob: Job? = null
    @Volatile private var telemetryJob: Job? = null
    @Volatile private var prevDownTotal: Long = 0L
    @Volatile private var prevUpTotal: Long = 0L
    @Volatile private var prevPollNanos: Long = 0L
    @Volatile private var windowMinimized: Boolean = false
    private val closed = AtomicBoolean(false)

    fun setWindowMinimized(minimized: Boolean) {
        windowMinimized = minimized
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
            // Run slow OS/disk/DPAPI checks in parallel so auto-connect starts ASAP on cold boots!
            val elevatedDeferred = async { WindowsSystemBridge.isElevated() }
            val persistedDeferred = async { SubscriptionParser.loadState(WindowsSystemBridge.stateFile()) }
            val proxyCleanDeferred = async { WindowsSystemBridge.cleanupStaleProxyIfOurs() }
            val zapretPresetsDeferred = async { WindowsSystemBridge.discoverZapretPresets() }
            val coreDeferred = async {
                val dir = WindowsSystemBridge.findCoreDir()
                val orphans = if (dir != null) WindowsSystemBridge.cleanupOrphanCitrusProcesses(dir) else 0
                dir to orphans
            }
            val winDivertDeferred = async {
                if (elevatedDeferred.await()) {
                    WindowsSystemBridge.cleanupStaleWinDivertIfNoWinws()
                }
            }

            val elevated = elevatedDeferred.await()
            val persisted = persistedDeferred.await()
            val (coreDir, orphansKilled) = coreDeferred.await()
            val zapretPresets = zapretPresetsDeferred.await()
            proxyCleanDeferred.await()
            winDivertDeferred.await()
            if (orphansKilled > 0) {
                pushLog("core", LogLevel.INFO, "Завершены осиротевшие процессы citrus.exe: $orphansKilled")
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
            var fp: ClientFingerprint
            var autoConnect: Boolean
            var autoFastest: Boolean
            var zapretOn: Boolean
            var zapretPreset: String
            var bgPreset: BackdropPreset
            var bgShape: BackdropShape
            var rgbRibbon: Float
            var bgHue: Float
            var bgIntensity: Float
            var fluteStr: Float

            if (persisted != null) {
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
                adblock = persisted.adblockEnabled
                rejectInsecure = persisted.rejectInsecureTls
                allowInsecureHttp = persisted.allowInsecureHttpSubscriptions
                fp = runCatching { ClientFingerprint.valueOf(persisted.fingerprint) }.getOrDefault(ClientFingerprint.Chrome)
                autoConnect = persisted.autoConnectOnStart
                autoFastest = persisted.autoFastestEnabled
                zapretOn = persisted.zapretEnabled
                zapretPreset = persisted.selectedZapretPreset.ifEmpty { zapretPresets.firstOrNull()?.id.orEmpty() }
                bgPreset = BackdropPreset.entries.firstOrNull { it.id == persisted.backdropPreset } ?: BackdropPreset.AstatFrost
                bgShape = BackdropShape.entries.firstOrNull { it.id == persisted.backdropShape } ?: BackdropShape.Rings
                rgbRibbon = persisted.rgbRibbonStrength.coerceIn(0f, 1f)
                bgHue = persisted.backdropHueShiftDeg
                bgIntensity = persisted.backdropIntensity
                fluteStr = persisted.fluteStrength
            } else {
                // First run: read-only seed from existing RemontyashConnect config.json (never writes to it!)
                val imported = SubscriptionParser.readOnlyImportFromRemontyashConnect(WindowsSystemBridge.legacyRemontyashConfigFile())
                subs = imported?.first ?: emptyList()
                nodes = imported?.second ?: emptyList()
                selectedId = nodes.firstOrNull()?.id.orEmpty()
                favs = emptySet()
                rules = emptyList()
                connMode = if (elevated) ConnectionMode.VpnTun else ConnectionMode.SystemProxy
                routeMode = RoutingMode.AllExceptRu
                dnsPreset = DnsPreset.Cloudflare
                fakeIp = true
                tunStack = TunStack.Mixed
                killSwitch = true
                adblock = true
                rejectInsecure = true
                allowInsecureHttp = false
                fp = ClientFingerprint.Chrome
                autoConnect = false
                autoFastest = true
                zapretOn = false
                zapretPreset = zapretPresets.firstOrNull()?.id.orEmpty()
                bgPreset = BackdropPreset.AstatFrost
                bgShape = BackdropShape.Rings
                rgbRibbon = 0.45f
                bgHue = 0f
                bgIntensity = 0.96f
                fluteStr = 0.88f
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
                    adblockEnabled = adblock,
                    rejectInsecureTls = rejectInsecure,
                    allowInsecureHttpSubscriptions = allowInsecureHttp,
                    fingerprint = fp,
                    autoConnectOnStart = autoConnect,
                    autoFastestEnabled = autoFastest,
                    zapretEnabled = false,
                    selectedZapretPreset = zapretPreset,
                    zapretPresets = zapretPresets,
                    backdropPreset = bgPreset,
                    backdropShape = bgShape,
                    rgbRibbonStrength = rgbRibbon,
                    backdropHueShiftDeg = bgHue,
                    backdropIntensity = bgIntensity,
                    fluteStrength = fluteStr,
                    isElevated = elevated,
                    coreAvailable = coreDir != null,
                )
            }
            pushLog("core", LogLevel.INFO, if (coreDir != null) "Citrus найден: ${coreDir.fileName}/citrus.exe" else "Ядро core/citrus.exe не найдено!")
            if (nodes.isNotEmpty() && persisted == null) {
                pushLog("sub", LogLevel.INFO, "Импортировано (read-only) из ASTAT: ${nodes.size} узлов")
                persistCurrentState()
            }
            if (!elevated) {
                pushLog("net", LogLevel.INFO, "Без прав администратора — по умолчанию System Proxy")
            }
            if (autoConnect && nodes.isNotEmpty() && coreDir != null) {
                connect()
            } else if (nodes.isNotEmpty()) {
                pingAllNodes()
            }
            if (!(autoConnect && nodes.isNotEmpty() && coreDir != null) && zapretOn && elevated && zapretPreset.isNotEmpty()) {
                // Avoid resurrecting Zapret after reboot/reinstall if it previously got stuck;
                // clear persisted flag so users always opt in cleanly.
                pushLog("dpi", LogLevel.INFO, "Zapret сброшен после перезапуска — включите вручную при необходимости")
                persistAsync()
            }
        }
    }

    fun updateUi(transform: (VpnUiState) -> VpnUiState) {
        _state.update(transform)
    }

    fun setBackdropAndSave(transform: (VpnUiState) -> VpnUiState) {
        _state.update(transform)
        persistAsync()
    }

    fun toggleConnect() {
        when (_state.value.status) {
            VpnStatus.Disconnected -> connect()
            VpnStatus.Connecting, VpnStatus.Connected -> disconnect()
        }
    }

    fun connect() {
        val gen = connectGeneration.incrementAndGet()
        connectJob?.cancel()
        connectJob = scope.launch {
            lifecycleMutex.withLock {
                if (gen != connectGeneration.get()) return@withLock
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
                val selected = s.selectedNode
                var effectiveMode = s.connectionMode
                if (effectiveMode == ConnectionMode.VpnTun && !WindowsSystemBridge.isElevated()) {
                    effectiveMode = ConnectionMode.SystemProxy
                    _state.update {
                        it.copy(
                            connectionMode = ConnectionMode.SystemProxy,
                            statusNotice = "TUN требует прав админа — включён System Proxy",
                        )
                    }
                    pushLog("tun", LogLevel.WARN, "Нет прав администратора для Wintun — переключено на System Proxy")
                }

                stopCitrusInternal()
                if (gen != connectGeneration.get()) return@withLock
                if (zapretProcess != null || _state.value.zapretEnabled) {
                    stopZapretInternal()
                    _state.update { it.copy(zapretEnabled = false, statusNotice = "Zapret остановлен для запуска VPN") }
                    pushLog("dpi", LogLevel.INFO, "Zapret остановлен перед запуском VPN")
                    persistAsync()
                } else {
                    WindowsSystemBridge.cleanupStaleWinDivertIfNoWinws()
                }
                lastCitrusError = null
                _state.update { it.copy(status = VpnStatus.Connecting, isNodePickerOpen = false, downloadMbps = 0f, uploadMbps = 0f) }

                val mixedPort = WindowsSystemBridge.findFreeLoopbackPort(0)
                val ctrlPort = WindowsSystemBridge.findFreeLoopbackPort(0)
                val dnsPort = WindowsSystemBridge.findFreeLoopbackTcpUdpPort(0)
                activeMixedPort = mixedPort
                activeControllerPort = ctrlPort

                var vkTurnLocalPort: Int? = null
                if (selected.protocolKind == "vkturn") {
                    val bridgePort = WindowsSystemBridge.findFreeLoopbackTcpUdpPort(0)
                    pushLog("turn", LogLevel.INFO, "Запуск ${selected.protocolLabel} моста на 127.0.0.1:$bridgePort…")
                    vkTurnLocalPort = runCatching {
                        VkTurnBridgeManager.start(coreDir, selected, bridgePort) { msg ->
                            pushLog("turn", LogLevel.INFO, msg)
                        }
                    }.getOrElse { err ->
                        _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = err.message ?: "Ошибка TURN-моста") }
                        pushLog("turn", LogLevel.WARN, err.message ?: "Не удалось запустить VK/WB TURN мост")
                        return@withLock
                    }
                }

                val built = runCatching {
                    CitrusConfigBuilder.build(
                        state = s.copy(connectionMode = effectiveMode),
                        selected = selected,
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
                idToProxyName = built.idToProxyName

                val citrusExe = coreDir.resolve("citrus.exe")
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

                if (gen != connectGeneration.get()) {
                    VkTurnBridgeManager.stop()
                    WindowsSystemBridge.removeRuntimeConfig()
                    return@withLock
                }

                val proc = runCatching {
                    ProcessBuilder(citrusExe.toString(), "-d", coreDir.toString(), "-f", runtimeCfg.toString())
                        .directory(coreDir.toFile())
                        .redirectErrorStream(true)
                        .start()
                }.getOrElse { err ->
                    VkTurnBridgeManager.stop()
                    WindowsSystemBridge.removeRuntimeConfig()
                    _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = "Не удалось запустить citrus.exe") }
                    pushLog("core", LogLevel.WARN, "Запуск citrus.exe: ${err.message}")
                    return@withLock
                }
                citrusProcess = proc
                streamProcessLogs(proc, "citrus")

                // Poll Citrus REST controller only AFTER verifying the listener PID matches our spawned citrus.exe
                // (eliminates sending Authorization: Bearer <controllerSecret> to a squatting process — M-01).
                val citrusPid = proc.pid()
                var ready = false
                var pidVerified = false
                repeat(45) {
                    if (gen != connectGeneration.get() || !proc.isAlive) return@repeat
                    if (!pidVerified) {
                        pidVerified = WindowsSystemBridge.isLoopbackTcpPortOwnedByPid(ctrlPort, citrusPid)
                    }
                    if (pidVerified && controllerGet("/version") != null) {
                        ready = true
                        return@repeat
                    }
                    delay(200L)
                }

                if (gen != connectGeneration.get()) {
                    stopCitrusInternal()
                    return@withLock
                }

                if (!ready || !proc.isAlive) {
                    if (!proc.isAlive) delay(350L)
                    val detail = lastCitrusError?.take(120)?.ifBlank { null }
                    val notice = if (detail != null) "Citrus: $detail" else "Ядро Citrus не запустилось — см. логи"
                    stopCitrusInternal()
                    _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = notice) }
                    pushLog("core", LogLevel.WARN, detail ?: "Citrus API не ответил вовремя")
                    return@withLock
                }

                // Select active node explicitly
                idToProxyName[selected.id]?.let { proxyName ->
                    selectProxyInternal("PROXY", proxyName)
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
                pushLog("core", LogLevel.INFO, "Подключено: ${selected.city} (${selected.protocolLabel})")
                startTelemetryLoop()
                measureActiveNodeDelay(selected.id)
            }
        }
    }

    fun disconnect() {
        connectGeneration.incrementAndGet()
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
                currentPingMs = node.basePingMs,
                isNodePickerOpen = false,
            )
        }
        persistAsync()
        if (_state.value.status == VpnStatus.Connected) {
            scope.launch {
                val proxyName = idToProxyName[node.id]
                if (proxyName != null && selectProxyInternal("PROXY", proxyName)) {
                    controllerDelete("/connections")
                    pushLog("router", LogLevel.INFO, "Переключено на ${node.city} (hot-switch)")
                    measureActiveNodeDelay(node.id)
                } else {
                    connect()
                }
            }
        } else if (autoConnectIfDisconnected) {
            connect()
        }
    }

    fun autoFixPickFastest() {
        val nodes = _state.value.nodes
        if (nodes.isEmpty()) return
        val best = nodes.filter { it.basePingMs > 0 }.minByOrNull { it.basePingMs } ?: nodes.first()
        _state.update {
            it.copy(statusNotice = "SmartRouter: ${best.city} (${if (best.basePingMs > 0) "${best.basePingMs} мс" else best.protocolLabel})")
        }
        selectNode(best, autoConnectIfDisconnected = false)
    }

    fun pingAllNodes() {
        if (_state.value.pingingAll || _state.value.nodes.isEmpty()) return
        _state.update { it.copy(pingingAll = true) }
        scope.launch {
            val connected = _state.value.status == VpnStatus.Connected
            val nodes = _state.value.nodes
            val sem = Semaphore(6)
            val results = nodes.map { node ->
                async {
                    sem.withPermit {
                        val delayMs = if (connected && node.id in idToProxyName) {
                            measureCitrusDelay(idToProxyName.getValue(node.id))
                        } else {
                            measureTcpDelay(node.server, node.port)
                        }
                        node.id to (delayMs ?: 0)
                    }
                }
            }.awaitAll().toMap()

            _state.update { s ->
                val nextNodes = s.nodes.map { n ->
                    val d = results[n.id] ?: n.basePingMs
                    if (d > 0) n.copy(basePingMs = d) else n
                }
                val selPing = nextNodes.firstOrNull { it.id == s.selectedNodeId }?.basePingMs ?: s.currentPingMs
                s.copy(nodes = nextNodes, currentPingMs = selPing, pingingAll = false)
            }
            pushLog("net", LogLevel.INFO, "Замер пинга завершён (${results.values.count { it > 0 }}/${nodes.size} доступно)")
        }
    }

    fun refreshSubscription(subId: String) {
        val sub = _state.value.subscriptions.firstOrNull { it.id == subId } ?: return
        if (sub.url.isBlank()) return
        _state.update { s ->
            s.copy(subscriptions = s.subscriptions.map { if (it.id == subId) it.copy(isUpdating = true, lastError = null) else it })
        }
        scope.launch {
            val allowHttp = _state.value.allowInsecureHttpSubscriptions
            val res = runCatching { SubscriptionParser.fetchSubscription(sub.url, subId, allowInsecureHttp = allowHttp) }
            res.onSuccess { fetched ->
                if (fetched.nodes.isEmpty()) {
                    val msg = "Пустой список серверов — кэш сохранён"
                    _state.update { s ->
                        s.copy(
                            subscriptions = s.subscriptions.map {
                                if (it.id == subId) it.copy(isUpdating = false, lastError = msg) else it
                            },
                            statusNotice = if (s.status == VpnStatus.Disconnected) "${sub.name}: $msg" else s.statusNotice,
                        )
                    }
                    pushLog("sub", LogLevel.WARN, "${sub.name}: $msg")
                    return@onSuccess
                }
                _state.update { s ->
                    val nextNodes = s.nodes.filterNot { it.subscriptionId == subId } + fetched.nodes
                    val selId = s.selectedNodeId.takeIf { id -> nextNodes.any { it.id == id } } ?: nextNodes.firstOrNull()?.id.orEmpty()
                    val inspId = s.inspectedNodeId.takeIf { id -> nextNodes.any { it.id == id } } ?: selId
                    s.copy(
                        subscriptions = s.subscriptions.map {
                            if (it.id == subId) it.copy(
                                name = fetched.title ?: it.name,
                                isUpdating = false,
                                lastError = null,
                                updatedLabel = SubscriptionParser.nowShortTime(),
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
                persistCurrentState()
                pushLog("sub", LogLevel.INFO, "${sub.name}: получено ${fetched.nodes.size} узлов")
                pingAllNodes()
            }.onFailure { err ->
                val safeMsg = CitrusConfigBuilder.redactSensitive(err.message.orEmpty()).take(48)
                _state.update { s ->
                    s.copy(
                        subscriptions = s.subscriptions.map {
                            if (it.id == subId) it.copy(isUpdating = false, lastError = safeMsg) else it
                        },
                        statusNotice = if (s.status == VpnStatus.Disconnected) "Ошибка подписки: $safeMsg" else s.statusNotice,
                    )
                }
                pushLog("sub", LogLevel.WARN, "${sub.name}: ${err.message}")
            }
        }
    }

    fun submitImport() {
        val raw = _state.value.importValue.trim()
        val label = _state.value.importName.trim()
        if (raw.isEmpty()) return
        scope.launch {
            if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) {
                val subId = "sub-${SubscriptionParser.stableId(raw)}"
                val placeholderName = label.ifEmpty { runCatching { URI.create(raw).host }.getOrNull() ?: "Подписка" }
                _state.update { it.copy(showImportForm = false, importName = "", importValue = "", statusNotice = "Загрузка подписки…") }
                val allowHttp = _state.value.allowInsecureHttpSubscriptions
                runCatching { SubscriptionParser.fetchSubscription(raw, subId, allowInsecureHttp = allowHttp) }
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
                            nodeCount = fetched.nodes.size,
                            usedGb = fetched.usedBytes?.let { b -> b / (1024f * 1024f * 1024f) } ?: 0f,
                            totalGb = fetched.totalBytes?.let { b -> b / (1024f * 1024f * 1024f) } ?: 0f,
                            expireLabel = SubscriptionParser.formatExpire(fetched.expireTs),
                        )
                        _state.update { s ->
                            val nextSubs = s.subscriptions.filterNot { it.id == subId } + sub
                            val nextNodes = s.nodes.filterNot { it.subscriptionId == subId } + fetched.nodes
                            val selId = s.selectedNodeId.takeIf { id -> nextNodes.any { it.id == id } } ?: nextNodes.first().id
                            s.copy(subscriptions = nextSubs, nodes = nextNodes, selectedNodeId = selId, inspectedNodeId = selId, statusNotice = "Добавлено ${fetched.nodes.size} узлов")
                        }
                        persistCurrentState()
                        pushLog("sub", LogLevel.INFO, "Импортирована подписка: ${fetched.nodes.size} узлов")
                        pingAllNodes()
                    }
                    .onFailure { err ->
                        val safeMsg = CitrusConfigBuilder.redactSensitive(err.message.orEmpty()).take(48)
                        _state.update { it.copy(statusNotice = "Ошибка загрузки: $safeMsg") }
                        pushLog("sub", LogLevel.WARN, "Ошибка импорта подписки: ${err.message}")
                    }
            } else {
                val parsed = SubscriptionParser.parsePayload(raw, "manual")
                if (parsed.isEmpty()) {
                    _state.update { it.copy(statusNotice = "Не удалось распознать URI / Base64") }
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
                        statusNotice = "Добавлено ${finalNodes.size} узлов",
                    )
                }
                persistCurrentState()
                pushLog("sub", LogLevel.INFO, "Импортированы ручные узлы: ${finalNodes.size}")
                pingAllNodes()
            }
        }
    }

    fun deleteSubscription(subId: String) {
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
        persistAsync()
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

                // Optional Ed25519 manifest verification hook (fails closed if pinned pubkey is configured
                // and manifest.json / manifest.json.sig assets are present with an invalid signature).
                var sigStatusSuffix = ""
                if (PINNED_RELEASE_PUBKEY_BASE64.isNotBlank()) {
                    val assets = obj["assets"] as? JsonArray
                    val manifestUrl = findAssetUrl(assets, "manifest.json")
                    val sigUrl = findAssetUrl(assets, "manifest.json.sig")
                    if (manifestUrl != null && sigUrl != null) {
                        val manifestBytes = fetchHttpsTextCapped(manifestUrl, 256 * 1024, 8, "*/*")
                            .toByteArray(StandardCharsets.UTF_8)
                        val sigB64 = fetchHttpsTextCapped(sigUrl, 4096, 8, "*/*").trim()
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
        val req = HttpRequest.newBuilder(URI.create(url))
            .timeout(Duration.ofSeconds(timeoutSec))
            .header("User-Agent", "ASTAT/$APP_VERSION (Windows)")
            .header("Accept", accept)
            .GET()
            .build()
        val resp = httpClient.send(req, HttpResponse.BodyHandlers.ofInputStream())
        val status = resp.statusCode()
        return resp.body().use { stream ->
            if (status !in 200..299) error("HTTP $status")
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
    }

    fun openLatestRelease() {
        val url = _state.value.latestReleaseUrl
            ?.takeIf { releaseUrlRegex.matches(it) }
            ?: DEFAULT_RELEASE_URL
        // Launch via explorer.exe so an elevated ASTAT.exe does not spawn an Administrator browser (M-11).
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
        persistAsync()
    }

    fun toggleFavorite(id: String) {
        _state.update { s -> s.copy(favoriteIds = if (id in s.favoriteIds) s.favoriteIds - id else s.favoriteIds + id) }
        persistAsync()
    }

    fun setConnectionMode(mode: ConnectionMode) {
        _state.update { it.copy(connectionMode = mode) }
        persistAsync()
        reconnectIfActive()
    }

    fun setRoutingMode(mode: RoutingMode) {
        _state.update { it.copy(routingMode = mode) }
        persistAsync()
        reconnectIfActive()
    }

    fun setDnsPreset(preset: DnsPreset) {
        _state.update { it.copy(dnsPreset = preset) }
        persistAsync()
        reconnectIfActive()
    }

    fun setTunStack(stack: TunStack) {
        _state.update { it.copy(tunStack = stack) }
        persistAsync()
        reconnectIfActive()
    }

    fun setFingerprint(fp: ClientFingerprint) {
        _state.update { it.copy(fingerprint = fp) }
        persistAsync()
        reconnectIfActive()
    }

    fun toggleSetting(transform: (VpnUiState) -> VpnUiState, requiresRestart: Boolean = false) {
        _state.update(transform)
        persistAsync()
        if (requiresRestart) reconnectIfActive()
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
        _state.update { it.copy(rules = it.rules + rule, newRuleValue = "") }
        persistAsync()
        reconnectIfActive()
    }

    fun addQuickRule(conn: ActiveConnection, action: RuleAction) {
        val host = conn.host.trim()
        if (host.isEmpty() || host == "—") return
        val rule = CustomRule("qc-${System.nanoTime()}", RuleKind.DomainSuffix, host, action)
        _state.update { it.copy(rules = it.rules + rule, bypassRightTab = BypassRightTab.Rules) }
        persistAsync()
        reconnectIfActive()
    }

    fun toggleRule(id: String) {
        _state.update { s -> s.copy(rules = s.rules.map { if (it.id == id) it.copy(enabled = !it.enabled) else it }) }
        persistAsync()
        reconnectIfActive()
    }

    fun removeRule(id: String) {
        _state.update { s -> s.copy(rules = s.rules.filterNot { it.id == id }) }
        persistAsync()
        reconnectIfActive()
    }

    fun closeAllConnections() {
        scope.launch {
            controllerDelete("/connections")
            _state.update { it.copy(connections = emptyList()) }
        }
    }

    fun toggleZapret() {
        val s = _state.value
        if (s.zapretEnabled || zapretProcess != null) {
            scope.launch {
                stopZapretInternal()
                _state.update { it.copy(zapretEnabled = false) }
                pushLog("dpi", LogLevel.INFO, "Zapret DPI и WinDivert остановлены")
                persistCurrentState()
            }
        } else {
            scope.launch {
                if (_state.value.status != VpnStatus.Disconnected && _state.value.connectionMode == ConnectionMode.VpnTun) {
                    connectJob?.cancel()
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
                    pushLog("core", LogLevel.INFO, "TUN остановлен во избежание конфликта с WinDivert")
                }
                val preset = s.selectedZapretPreset.ifEmpty { s.zapretPresets.firstOrNull()?.id.orEmpty() }
                startZapretInternal(preset)
                persistCurrentState()
            }
        }
    }

    fun selectZapretPreset(presetId: String) {
        _state.update { it.copy(selectedZapretPreset = presetId) }
        persistAsync()
        if (_state.value.zapretEnabled) {
            scope.launch {
                stopZapretInternal()
                startZapretInternal(presetId)
                persistCurrentState()
            }
        }
    }

    private fun startZapretInternal(presetId: String) {
        if (presetId.isEmpty()) {
            pushLog("dpi", LogLevel.WARN, "Нет доступных профилей zapret/*.bat")
            return
        }
        stopZapretInternal()
        val proc = WindowsSystemBridge.launchZapret(presetId) { msg ->
            _state.update { it.copy(zapretEnabled = false, statusNotice = CitrusConfigBuilder.redactSensitive(msg).take(52)) }
            pushLog("dpi", LogLevel.WARN, msg)
        } ?: return
        zapretProcess = proc
        streamProcessLogs(proc, "dpi")
        runQuietly { Thread.sleep(400L) }
        if (!proc.isAlive) {
            zapretProcess = null
            WindowsSystemBridge.cleanupStaleWinDivertIfNoWinws()
            _state.update { it.copy(zapretEnabled = false, statusNotice = "Zapret не запустился — см. логи") }
            pushLog("dpi", LogLevel.WARN, "winws2.exe завершился сразу (код ${runCatching { proc.exitValue() }.getOrNull()})")
            return
        }
        _state.update { it.copy(zapretEnabled = true) }
        pushLog("dpi", LogLevel.INFO, "Zapret запущен: $presetId")
        scope.launch {
            runQuietly { proc.waitFor() }
            if (zapretProcess === proc) {
                zapretProcess = null
                WindowsSystemBridge.cleanupStaleWinDivertIfNoWinws()
                _state.update { it.copy(zapretEnabled = false) }
                pushLog("dpi", LogLevel.INFO, "Процесс winws2.exe завершён — WinDivert очищен")
                persistCurrentState()
            }
        }
    }

    private fun stopZapretInternal() {
        val pid = zapretProcess?.pid()
        zapretProcess?.let { p ->
            terminateProcessTree(p, 800L)
        }
        zapretProcess = null
        if (pid != null) {
            WindowsSystemBridge.untrackZapretPid(pid)
        }
        WindowsSystemBridge.cleanupZapretAndWinDivert(killAllWinws = false)
    }

    private fun terminateProcessTree(proc: Process, waitMs: Long) {
        runQuietly {
            proc.descendants().forEach { child ->
                runQuietly { child.destroy() }
            }
        }
        runQuietly { proc.destroy() }
        val exited = runCatching { proc.waitFor(waitMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
        if (!exited) {
            runQuietly {
                proc.descendants().forEach { child ->
                    runQuietly { child.destroyForcibly() }
                }
            }
            runQuietly { proc.destroyForcibly() }
        }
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
            appendLine("ASTAT v$APP_VERSION Core Diagnostic Report")
            appendLine("Status=${s.status} Mode=${s.connectionMode} Routing=${s.routingMode}")
            appendLine("Elevated=${s.isElevated} CoreAvailable=${s.coreAvailable} Nodes=${s.nodes.size} Subs=${s.subscriptions.size}")
            appendLine("DNS=${s.dnsPreset} FakeIP=${s.fakeIpEnabled} TunStack=${s.tunStack} AdBlock=${s.adblockEnabled} KillSwitch=${s.killSwitchEnabled}")
            appendLine("--- Logs ---")
            s.logs.forEach { appendLine("[${it.time}][${it.source}][${it.level}] ${CitrusConfigBuilder.redactSensitive(it.message)}") }
        }
        if (WindowsSystemBridge.copyToClipboard(report)) {
            _state.update { it.copy(diagCopied = true) }
        }
    }

    private fun startTelemetryLoop() {
        telemetryJob?.cancel()
        telemetryJob = scope.launch {
            while (isActive && citrusProcess?.isAlive == true) {
                delay(if (windowMinimized) 2500L else 900L)
                if (!windowMinimized) {
                    pollConnections()
                }
            }
            if (isActive && _state.value.status == VpnStatus.Connected) {
                // Unexpected citrus exit
                WindowsSystemBridge.restoreSystemProxy()
                WindowsSystemBridge.removeRuntimeConfig()
                _state.update { it.copy(status = VpnStatus.Disconnected, statusNotice = "Citrus остановился — проверьте логи") }
                pushLog("core", LogLevel.WARN, "Процесс citrus.exe неожиданно завершился")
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
            )
        }
    }

    private fun measureActiveNodeDelay(nodeId: String) {
        scope.launch {
            val proxyName = idToProxyName[nodeId] ?: return@launch
            val d = measureCitrusDelay(proxyName) ?: return@launch
            _state.update { s ->
                s.copy(
                    currentPingMs = if (s.selectedNodeId == nodeId) d else s.currentPingMs,
                    nodes = s.nodes.map { if (it.id == nodeId) it.copy(basePingMs = d) else it },
                )
            }
        }
    }

    private fun measureCitrusDelay(proxyName: String): Int? = runCatching {
        val enc = URLEncoder.encode(proxyName, StandardCharsets.UTF_8).replace("+", "%20")
        val body = controllerGet("/proxies/$enc/delay?timeout=4000&url=http%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204", timeoutMs = 4500L) ?: return null
        val obj = SubscriptionParser.json.parseToJsonElement(body).jsonObject
        (obj["delay"] as? JsonPrimitive)?.intOrNull?.takeIf { it > 0 }
    }.getOrNull()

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

    private fun controllerGet(path: String, timeoutMs: Long = 1200L): String? = runCatching {
        val req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$activeControllerPort$path"))
            .timeout(Duration.ofMillis(timeoutMs))
            .header("Authorization", "Bearer $controllerSecret")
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

    private fun streamProcessLogs(proc: Process, source: String) {
        scope.launch {
            runQuietly {
                BufferedReader(InputStreamReader(proc.inputStream, StandardCharsets.UTF_8)).useLines { seq ->
                    seq.forEach { raw ->
                        val clean = CitrusConfigBuilder.redactSensitive(raw).trim()
                        if (clean.isNotEmpty()) {
                            val isErr = clean.contains("fatal", true) || clean.contains("error", true) || clean.contains("err=", true) || clean.contains("failed", true)
                            if (source == "citrus" && isErr) {
                                lastCitrusError = clean.substringAfter("msg=").trim('"', ' ').ifBlank { clean }
                            }
                            val lvl = if (isErr || clean.contains("warn", true)) {
                                LogLevel.WARN
                            } else LogLevel.INFO
                            pushLog(source, lvl, clean.take(180))
                        }
                    }
                }
            }
        }
    }

    private fun stopCitrusInternal() {
        telemetryJob?.cancel()
        telemetryJob = null
        val proc = citrusProcess
        citrusProcess = null
        if (proc != null && proc.isAlive) {
            WindowsSystemBridge.emergencySyncDisableTun(activeControllerPort, controllerSecret)
            terminateProcessTree(proc, 1200L)
        }
        WindowsSystemBridge.findCoreDir()?.let { coreDir ->
            WindowsSystemBridge.cleanupOrphanCitrusProcesses(coreDir)
        }
        WindowsSystemBridge.restoreSystemProxy()
        WindowsSystemBridge.removeRuntimeConfig()
        VkTurnBridgeManager.stop()
        idToProxyName = emptyMap()
    }

    private fun emergencyShutdown() {
        stopCitrusInternal()
        stopZapretInternal()
    }

    private fun pushLog(source: String, level: LogLevel, msg: String) {
        val line = EngineLogLine(logTimeFmt.format(Instant.now()), source, level, CitrusConfigBuilder.redactSensitive(msg))
        _state.update { it.copy(logs = (it.logs + line).takeLast(40)) }
    }

    private fun persistAsync() {
        scope.launch { persistCurrentState() }
    }

    private fun persistCurrentState() {
        val s = _state.value
        val data = PersistedAppData(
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
            adblockEnabled = s.adblockEnabled,
            rejectInsecureTls = s.rejectInsecureTls,
            allowInsecureHttpSubscriptions = s.allowInsecureHttpSubscriptions,
            fingerprint = s.fingerprint.name,
            autoConnectOnStart = s.autoConnectOnStart,
            autoFastestEnabled = s.autoFastestEnabled,
            zapretEnabled = s.zapretEnabled,
            selectedZapretPreset = s.selectedZapretPreset,
            backdropPreset = s.backdropPreset.id,
            backdropShape = s.backdropShape.id,
            rgbRibbonStrength = s.rgbRibbonStrength,
            backdropHueShiftDeg = s.backdropHueShiftDeg,
            backdropIntensity = s.backdropIntensity,
            fluteStrength = s.fluteStrength,
        )
        SubscriptionParser.saveState(WindowsSystemBridge.stateFile(), data)
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runQuietly { Runtime.getRuntime().removeShutdownHook(shutdownHook) }
        connectJob?.cancel()
        emergencyShutdown()
        scope.cancel()
    }
}
