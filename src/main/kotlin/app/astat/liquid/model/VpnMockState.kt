package app.astat.liquid.model

import androidx.compose.runtime.Immutable

enum class AstatTab(val label: String) {
    Home("Главная"),
    Servers("Серверы"),
    Bypass("Обход"),
    Settings("Настройки"),
}

enum class VpnStatus {
    Disconnected,
    Connecting,
    Connected,
}

enum class ConnectionMode(val label: String, val tag: String, val subtitle: String) {
    Local("Local", "Local", "Локальный SOCKS/HTTP"),
    SystemProxy("Proxy", "Proxy", "Системный прокси"),
    VpnTun("TUN", "Wintun", "Системный перехват трафика"),
}

enum class RoutingMode(val label: String, val shortTag: String, val caption: String) {
    AllExceptRu("Без РФ", "Без РФ", "Прямой доступ к РФ сервисам"),
    RuBlocked("Список", "Список", "Только заблокированные ресурсы"),
    Global("Global", "Global", "Весь трафик через туннель"),
    OnlyRu("Только РФ", "РФ", "Обратная маршрутизация"),
}

enum class DnsPreset(val label: String) {
    YandexDoh("Yandex"),
    Cloudflare("Cloudflare"),
    Quad9("Quad9"),
    AdGuard("AdGuard"),
}

enum class TunStack(val label: String) {
    Mixed("mixed"),
    System("system"),
    Gvisor("gvisor"),
}

enum class ClientFingerprint(val label: String) {
    Chrome("chrome"),
    Firefox("firefox"),
    Safari("safari"),
    Random("random"),
}

enum class NodeSort(val label: String) {
    Default("Обычный"),
    Ping("Пинг"),
    Name("Имя"),
    Protocol("Протокол"),
}

enum class AutoGoal(val wireValue: String, val label: String, val hint: String) {
    Fastest("fastest", "Быстрый", "Мин. задержка"),
    Stable("stable", "Стабильный", "Без скачков"),
    Gaming("gaming", "Игры", "Низкий джиттер"),
    Streaming("streaming", "Стриминг", "Скорость"),
    Balance("balance", "Баланс", "Распределение"),
}

enum class NodeHealthFilter(val label: String) {
    All("Все"),
    Alive("Живые"),
    HideDead("Скрыть мёртвые"),
}

enum class LogFilter(val label: String) {
    All("Все"),
    Info("INFO"),
    Warn("WARN"),
}

sealed interface NodeHealth {
    data object Untested : NodeHealth
    data object Testing : NodeHealth
    data class Alive(val ms: Int, val jitterMs: Int = 0) : NodeHealth
    data class Cached(val ms: Int, val jitterMs: Int = 0) : NodeHealth
    data class Dead(val reason: String) : NodeHealth

    val pingMsOrNull: Int?
        get() = when (this) {
            is Alive -> ms
            is Cached -> ms
            else -> null
        }

    val isAlive: Boolean
        get() = this is Alive || this is Cached
}

enum class RuleKind(val label: String) {
    DomainSuffix("SUFFIX"),
    Domain("DOMAIN"),
    IpCidr("IP-CIDR"),
    ProcessName("PROCESS"),
}

enum class RuleAction(val label: String) {
    Direct("DIRECT"),
    Proxy("PROXY"),
    Reject("REJECT"),
}

enum class BypassRightTab(val label: String) {
    Rules("Правила"),
    Connections("Соединения"),
}

enum class LogLevel { INFO, WARN }

enum class GraphicsMode(val label: String) {
    Auto("Авто"),
    Optical("Оптика"),
    Lite("Лёгкий"),
}

enum class BackdropShape(val id: String, val label: String, val shaderIndex: Float) {
    Rings("rings", "Кольца", 0f),
    Torus("torus", "Тор", 1f),
    Mobius("mobius", "Мёбиус", 2f),
    Sphere("sphere", "Сфера", 3f),
    Cube("cube", "Куб", 4f),
    Capsule("capsule", "Капсулы", 5f),
    Wave("wave", "Волна", 6f),
    Crystal("crystal", "Кристалл", 7f),
}

enum class BackdropPreset(
    val id: String,
    val label: String,
    val baseHex: Int,
    val primaryHex: Int,
    val secondaryHex: Int,
    val highlightHex: Int,
    val accentHex: Int,
    val seed: Float,
) {
    AstatFrost(
        id = "astat",
        label = "Астат",
        baseHex = 0x05060A,
        primaryHex = 0x1048D6,
        secondaryHex = 0x2694FF,
        highlightHex = 0xDCEEFF,
        accentHex = 0x5CC8FF,
        seed = 0.0f,
    ),
    NothingMist(
        id = "mist",
        label = "Лунный дым",
        baseHex = 0x06070A,
        primaryHex = 0x5B6878,
        secondaryHex = 0x99ABB8,
        highlightHex = 0xF0DFC8,
        accentHex = 0xE0CCB4,
        seed = 1.6f,
    ),
    AuroraTeal(
        id = "aurora",
        label = "Северный лёд",
        baseHex = 0x040709,
        primaryHex = 0x0B7A72,
        secondaryHex = 0x26D0B0,
        highlightHex = 0xD2FFF4,
        accentHex = 0x4BE8C0,
        seed = 2.9f,
    ),
    SolarAmber(
        id = "amber",
        label = "Янтарь",
        baseHex = 0x070506,
        primaryHex = 0xB83C18,
        secondaryHex = 0xF08832,
        highlightHex = 0xFFE2B8,
        accentHex = 0xF4A261,
        seed = 4.1f,
    ),
    Amethyst(
        id = "amethyst",
        label = "Аметист",
        baseHex = 0x06050B,
        primaryHex = 0x5232C8,
        secondaryHex = 0x9868F2,
        highlightHex = 0xEADDFB,
        accentHex = 0xB392F0,
        seed = 5.3f,
    ),
    TokyoSakura(
        id = "tokyo",
        label = "Токио",
        baseHex = 0x08050A,
        primaryHex = 0x9E2668,
        secondaryHex = 0xF068A8,
        highlightHex = 0xFFE0F0,
        accentHex = 0xFF88C2,
        seed = 6.7f,
    ),
    NeonMint(
        id = "mint",
        label = "Мята",
        baseHex = 0x040807,
        primaryHex = 0x108E62,
        secondaryHex = 0x4CE8B0,
        highlightHex = 0xDAFFF2,
        accentHex = 0x6AF2C2,
        seed = 8.1f,
    ),
    VelvetSunset(
        id = "sunset",
        label = "Закат",
        baseHex = 0x090507,
        primaryHex = 0xC43B4E,
        secondaryHex = 0xFF8864,
        highlightHex = 0xFFE2D4,
        accentHex = 0xFF9C7A,
        seed = 9.4f,
    ),
    AbyssBlue(
        id = "abyss",
        label = "Глубина",
        baseHex = 0x03060C,
        primaryHex = 0x0B2B8C,
        secondaryHex = 0x1C7AE8,
        highlightHex = 0xC4E4FF,
        accentHex = 0x4FA8FF,
        seed = 10.8f,
    ),
    MagmaCore(
        id = "magma",
        label = "Магма",
        baseHex = 0x090404,
        primaryHex = 0xB81E1E,
        secondaryHex = 0xF25C28,
        highlightHex = 0xFFD6BE,
        accentHex = 0xFF7043,
        seed = 12.2f,
    ),
    MatchaDew(
        id = "matcha",
        label = "Матча",
        baseHex = 0x050805,
        primaryHex = 0x2F7E44,
        secondaryHex = 0x86D87E,
        highlightHex = 0xE2FCE0,
        accentHex = 0x9AE38E,
        seed = 13.5f,
    ),
    ChampagneGold(
        id = "gold",
        label = "Золото",
        baseHex = 0x080604,
        primaryHex = 0xA86A22,
        secondaryHex = 0xF0BE68,
        highlightHex = 0xFFF0CC,
        accentHex = 0xF4C878,
        seed = 14.9f,
    ),
}

@Immutable
data class Subscription(
    val id: String,
    val name: String,
    val urlHint: String,
    val updatedLabel: String,
    val nodeCount: Int,
    val usedGb: Float,
    val totalGb: Float,
    val expireLabel: String,
    val isUpdating: Boolean = false,
    val url: String = "",
    val lastError: String? = null,
    val lastUpdatedEpochMs: Long = 0L,
    val updateIntervalHours: Int = 6,
)

@Immutable
data class ServerNode(
    val id: String,
    val code: String,
    val countryCode: String,
    val city: String,
    val country: String,
    val protocolLabel: String,
    val transport: String,
    val security: String,
    val sni: String,
    val endpoint: String,
    val basePingMs: Int,
    val loadPercent: Int,
    val subscriptionId: String,
    val server: String = "",
    val port: Int = 443,
    val protocolKind: String = "vless",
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

@Immutable
data class ZapretPreset(
    val id: String,
    val name: String,
    val note: String,
)

@Immutable
data class CustomRule(
    val id: String,
    val kind: RuleKind,
    val value: String,
    val action: RuleAction,
    val enabled: Boolean = true,
)

@Immutable
data class ActiveConnection(
    val id: String,
    val host: String,
    val process: String,
    val proto: String,
    val action: RuleAction,
    val trafficMb: Float,
)

@Immutable
data class EngineLogLine(
    val time: String,
    val source: String,
    val level: LogLevel,
    val message: String,
)

@Immutable
data class TrafficSample(
    val downMbps: Float,
    val upMbps: Float,
)

@Immutable
data class VpnUiState(
    val activeTab: AstatTab = AstatTab.Home,
    val status: VpnStatus = VpnStatus.Disconnected,
    val statusNotice: String? = null,
    val connectedSinceSec: Long = 0L,
    val connectionMode: ConnectionMode = ConnectionMode.VpnTun,
    val routingMode: RoutingMode = RoutingMode.AllExceptRu,
    val selectedNodeId: String = MockNodes.first().id,
    val inspectedNodeId: String = MockNodes.first().id,
    val favoriteIds: Set<String> = setOf("ams", "hel"),
    val nodes: List<ServerNode> = MockNodes,
    val subscriptions: List<Subscription> = MockSubscriptions,
    val currentPingMs: Int = MockNodes.first().basePingMs,
    val downloadMbps: Float = 0f,
    val uploadMbps: Float = 0f,
    val sessionDownMb: Float = 0f,
    val sessionUpMb: Float = 0f,
    val history: List<TrafficSample> = List(36) { TrafficSample(0f, 0f) },
    val isNodePickerOpen: Boolean = false,
    val homeDrawerSearch: String = "",
    // Prism v7 Balancer-first AUTO state
    val autoGoal: AutoGoal = AutoGoal.Fastest,
    val manualNodePinned: Boolean = false,
    val autoActiveNodeId: String? = null,
    val inUseNodeIds: Set<String> = emptySet(),
    val nodeHealthMap: Map<String, NodeHealth> = emptyMap(),
    val pinnedNodeOrder: List<String> = emptyList(),
    val nodeHealthFilter: NodeHealthFilter = NodeHealthFilter.All,
    val pingTestedCount: Int = 0,
    val pingTotalCount: Int = 0,
    val pingNotice: String? = null,
    // Servers tab controls
    val nodeSearch: String = "",
    val nodeFilterSubId: String? = null,
    val onlyFavorites: Boolean = false,
    val nodeSort: NodeSort = NodeSort.Default,
    val pingingAll: Boolean = false,
    val showImportForm: Boolean = false,
    val importName: String = "",
    val importValue: String = "",
    val uriCopiedId: String? = null,
    // Bypass / Zapret 2.0 / Rules / Live connections
    val zapretEnabled: Boolean = true,
    val selectedZapretPreset: String = "zapret-auto (circular)",
    val zapretPresets: List<ZapretPreset> = MockZapretPresets,
    val bypassRightTab: BypassRightTab = BypassRightTab.Rules,
    val rules: List<CustomRule> = MockRules,
    val newRuleValue: String = "",
    val newRuleAction: RuleAction = RuleAction.Proxy,
    val showAppPicker: Boolean = false,
    val runningApps: List<app.astat.liquid.core.RunningAppEntry> = emptyList(),
    val runningAppsLoading: Boolean = false,
    val appPickerSearch: String = "",
    val connections: List<ActiveConnection> = MockConnections,
    // Settings & Live Backdrop Palette Customization
    val advancedSettings: Boolean = false,
    val backdropPreset: BackdropPreset = BackdropPreset.AstatFrost,
    val backdropShape: BackdropShape = BackdropShape.Rings,
    val backdropHueShiftDeg: Float = 0f,
    val backdropIntensity: Float = 0.96f,
    val fluteStrength: Float = 0.88f,
    val graphicsMode: GraphicsMode = GraphicsMode.Auto,
    val bootStage: String = "Проверка окружения…",
    val dnsPreset: DnsPreset = DnsPreset.Cloudflare,
    val customDohUrl: String = "",
    val fakeIpEnabled: Boolean = true,
    val tunStack: TunStack = TunStack.Mixed,
    val killSwitchEnabled: Boolean = false,
    val allowLanInKillSwitch: Boolean = true,
    val killSwitchEngaged: Boolean = false,
    val killSwitchAvailable: Boolean = false,
    val fixedMixedPort: Int = 0,
    val allowLanEnabled: Boolean = false,
    val lanPort: Int = 0,
    val lanPassword: String = "",
    val showLanPassword: Boolean = false,
    val fragmentEnabled: Boolean = false,
    val singMuxEnabled: Boolean = false,
    val transferCheckEnabled: Boolean = false,
    val exitIpInfo: app.astat.liquid.core.ExitIpInfo? = null,
    val exitIpLoading: Boolean = false,
    val exitIpRevealed: Boolean = false,
    val pulseUiState: app.astat.liquid.core.PulseUiState = app.astat.liquid.core.PulseUiState(),
    val showPulseDrawer: Boolean = false,
    val adblockEnabled: Boolean = true,
    val allowInsecureHttpSubscriptions: Boolean = false,
    val autoUpdateSubscriptions: Boolean = true,
    val rejectInsecureTls: Boolean = true,
    val fingerprint: ClientFingerprint = ClientFingerprint.Chrome,
    val autoConnectOnStart: Boolean = false,
    val autoStartWindows: Boolean = false,
    val autoFastestEnabled: Boolean = true,
    val diagCopied: Boolean = false,
    val logsCopied: Boolean = false,
    val logFilter: LogFilter = LogFilter.All,
    val logSearch: String = "",
    val showLogsDrawer: Boolean = false,
    val logs: List<EngineLogLine> = MockLogs,
    val isElevated: Boolean = false,
    val coreAvailable: Boolean = false,
    val updateChecking: Boolean = false,
    val updateStatus: String = "v7.0.0 · Prism",
    val latestReleaseUrl: String? = null,
    val updateAvailableTag: String? = null,
) {
    val selectedNode: ServerNode
        get() = nodes.firstOrNull { it.id == selectedNodeId } ?: nodes.firstOrNull() ?: EmptyServerNode

    val inspectedNode: ServerNode
        get() = nodes.firstOrNull { it.id == inspectedNodeId } ?: selectedNode

    val effectiveAutoNode: ServerNode?
        get() = autoActiveNodeId?.let { id -> nodes.firstOrNull { it.id == id } }
            ?: nodes.filter { it.protocolKind != "vkturn" && it.basePingMs > 0 }
                .minByOrNull { it.basePingMs }
            ?: nodes.firstOrNull { it.protocolKind != "vkturn" }

    fun healthOf(node: ServerNode): NodeHealth =
        nodeHealthMap[node.id] ?: when {
            node.basePingMs > 0 -> NodeHealth.Alive(node.basePingMs)
            node.basePingMs < 0 -> NodeHealth.Dead("тайм-аут")
            else -> NodeHealth.Untested
        }

    val shouldShowAutoRescuePill: Boolean
        get() {
            if (!manualNodePinned || !autoFastestEnabled) return false
            val manualHealth = healthOf(selectedNode)
            val manualDead = manualHealth is NodeHealth.Dead || selectedNode.basePingMs < 0
            if (!manualDead) return false
            return nodes.any { it.id != selectedNode.id && it.protocolKind != "vkturn" && healthOf(it).isAlive }
        }
}

val EmptyServerNode = ServerNode(
    id = "",
    code = "—",
    countryCode = "—",
    city = "Нет серверов",
    country = "Импортируйте подписку",
    protocolLabel = "—",
    transport = "—",
    security = "—",
    sni = "—",
    endpoint = "—",
    basePingMs = 0,
    loadPercent = 0,
    subscriptionId = "",
)

val EmptySubscription = Subscription(
    id = "",
    name = "Нет подписок",
    urlHint = "Нажмите + Импорт",
    updatedLabel = "—",
    nodeCount = 0,
    usedGb = 0f,
    totalGb = 0f,
    expireLabel = "—",
)

val MockSubscriptions = listOf(
    Subscription(
        id = "astat-cloud",
        name = "ASTAT Cloud",
        urlHint = "panel.astat.network/sub/…9f2a",
        updatedLabel = "2 мин назад",
        nodeCount = 4,
        usedGb = 42.8f,
        totalGb = 250f,
        expireLabel = "до 14.03.2027",
    ),
    Subscription(
        id = "mikan-core",
        name = "Mikan Core",
        urlHint = "mikan.relay.internal/api/…c81e",
        updatedLabel = "18 мин назад",
        nodeCount = 3,
        usedGb = 19.4f,
        totalGb = 120f,
        expireLabel = "до 28.01.2027",
    ),
)

val MockNodes = listOf(
    ServerNode("ams", "AMS", "NL", "Амстердам", "Нидерланды", "Hysteria 2 + Gecko", "QUIC · UDP", "Obfs: gecko", "cdn.nl-edge.net", "nl-01.astat.edge:8443", 18, 24, "astat-cloud"),
    ServerNode("fra", "FRA", "DE", "Франкфурт", "Германия", "VLESS REALITY", "XHTTP · TLS", "REALITY · Chrome", "www.apple.com", "de-02.astat.edge:443", 24, 31, "astat-cloud"),
    ServerNode("hel", "HEL", "FI", "Хельсинки", "Финляндия", "Hysteria 2 + Gecko", "QUIC · UDP", "Obfs: gecko", "fi-gw.astat.net", "fi-01.astat.edge:9443", 29, 18, "astat-cloud"),
    ServerNode("lon", "LON", "GB", "Лондон", "Великобритания", "TUIC v5", "QUIC · BBR", "TLS 1.3", "lon.mikan.cloud", "uk-01.mikan.edge:443", 38, 42, "mikan-core"),
    ServerNode("waw", "WAW", "PL", "Варшава", "Польша", "VLESS REALITY", "TCP · Vision", "REALITY · Safari", "www.microsoft.com", "pl-01.astat.edge:443", 44, 29, "astat-cloud"),
    ServerNode("sto", "STO", "SE", "Стокгольм", "Швеция", "Trojan TLS", "WebSocket", "TLS 1.3", "se.mikan.cloud", "se-01.mikan.edge:443", 49, 22, "mikan-core"),
    ServerNode("tyo", "TYO", "JP", "Токио", "Япония", "WireGuard", "UDP · Noise", "Noise IKpsk2", "—", "jp-01.mikan.edge:51820", 142, 27, "mikan-core"),
)

val MockZapretPresets = listOf(
    ZapretPreset("zapret-auto (circular)", "zapret-auto (circular)", "Автоподбор стратегии"),
    ZapretPreset("general (ALT)", "general (ALT)", "Fake + Split2 универсальный"),
    ZapretPreset("general (FAKE TLS)", "general (FAKE TLS)", "TLS ClientHello десинхр."),
    ZapretPreset("general (MULTISPLIT)", "general (MULTISPLIT)", "Мультифрагментация"),
    ZapretPreset("general (SIMPLE)", "general (SIMPLE)", "Минимальная задержка"),
)

val MockRules = listOf(
    CustomRule("r1", RuleKind.DomainSuffix, "gosuslugi.ru", RuleAction.Direct),
    CustomRule("r2", RuleKind.DomainSuffix, "youtube.com", RuleAction.Proxy),
    CustomRule("r3", RuleKind.ProcessName, "Discord.exe", RuleAction.Proxy),
    CustomRule("r4", RuleKind.IpCidr, "192.168.0.0/16", RuleAction.Direct),
    CustomRule("r5", RuleKind.DomainSuffix, "doubleclick.net", RuleAction.Reject),
)

val MockConnections = listOf(
    ActiveConnection("c1", "rr4---sn-4g5ednsl.googlevideo.com", "chrome.exe", "UDP", RuleAction.Proxy, 84.2f),
    ActiveConnection("c2", "gateway.discord.gg", "Discord.exe", "TCP", RuleAction.Proxy, 12.6f),
    ActiveConnection("c3", "gosuslugi.ru", "msedge.exe", "TCP", RuleAction.Direct, 3.4f),
    ActiveConnection("c4", "api.telegram.org", "Telegram.exe", "TCP", RuleAction.Proxy, 6.1f),
    ActiveConnection("c5", "stats.g.doubleclick.net", "chrome.exe", "TCP", RuleAction.Reject, 0.0f),
)

val MockLogs = listOf(
    EngineLogLine("20:42:11", "core", LogLevel.INFO, "Инициализирован SmartRouter (EWMA + UDP fallback)"),
    EngineLogLine("20:42:12", "rules", LogLevel.INFO, "Загружено 5 компактных .mrs rule-sets (329 КБ)"),
    EngineLogLine("20:42:14", "dpi", LogLevel.INFO, "Zapret 2.0 готов: zapret-auto (circular) + Telegram"),
    EngineLogLine("20:42:18", "sub", LogLevel.INFO, "ASTAT Cloud: синхронизированы 4 узла (mock)"),
    EngineLogLine("20:42:21", "net", LogLevel.WARN, "Повышенный пинг на TYO (142 мс) — оставлен резервом"),
)
