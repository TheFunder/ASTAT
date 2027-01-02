//! Domain models and v7.0.0 ("Prism") state/persistence schemas.
//!
//! Mirrors `model/VpnMockState.kt` and `PersistedAppData` in `SubscriptionParser.kt`
//! from `astat-liquid-poc` so JSON persistence and backups stay 100% compatible.

use serde::{Deserialize, Serialize};

pub const APP_VERSION: &str = "7.0.1";
pub const APP_CODENAME: &str = "Prism";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AstatTab {
    #[default]
    Home,
    Servers,
    Bypass,
    Settings,
}

impl AstatTab {
    pub const ALL: [Self; 4] = [Self::Home, Self::Servers, Self::Bypass, Self::Settings];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Home => "Главная",
            Self::Servers => "Серверы",
            Self::Bypass => "Обход",
            Self::Settings => "Настройки",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum VpnStatus {
    #[default]
    Disconnected,
    Connecting,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ConnectionMode {
    Local,
    SystemProxy,
    #[default]
    VpnTun,
}

impl ConnectionMode {
    pub const ALL: [Self; 3] = [Self::Local, Self::SystemProxy, Self::VpnTun];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::SystemProxy => "Proxy",
            Self::VpnTun => "TUN",
        }
    }

    pub const fn tag(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::SystemProxy => "Proxy",
            Self::VpnTun => "Wintun",
        }
    }

    pub const fn subtitle(self) -> &'static str {
        match self {
            Self::Local => "Локальный SOCKS/HTTP",
            Self::SystemProxy => "Системный прокси",
            Self::VpnTun => "Системный перехват трафика",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "Local" => Some(Self::Local),
            "SystemProxy" => Some(Self::SystemProxy),
            "VpnTun" => Some(Self::VpnTun),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::SystemProxy => "SystemProxy",
            Self::VpnTun => "VpnTun",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RoutingMode {
    #[default]
    AllExceptRu,
    RuBlocked,
    Global,
    OnlyRu,
}

impl RoutingMode {
    pub const ALL: [Self; 4] = [Self::AllExceptRu, Self::RuBlocked, Self::Global, Self::OnlyRu];

    pub const fn label(self) -> &'static str {
        match self {
            Self::AllExceptRu => "Без РФ",
            Self::RuBlocked => "Список",
            Self::Global => "Global",
            Self::OnlyRu => "Только РФ",
        }
    }

    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::AllExceptRu => "Без РФ",
            Self::RuBlocked => "Список",
            Self::Global => "Global",
            Self::OnlyRu => "РФ",
        }
    }

    pub const fn caption(self) -> &'static str {
        match self {
            Self::AllExceptRu => "Прямой доступ к РФ сервисам",
            Self::RuBlocked => "Только заблокированные ресурсы",
            Self::Global => "Весь трафик через туннель",
            Self::OnlyRu => "Обратная маршрутизация",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "AllExceptRu" => Some(Self::AllExceptRu),
            "RuBlocked" => Some(Self::RuBlocked),
            "Global" => Some(Self::Global),
            "OnlyRu" => Some(Self::OnlyRu),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::AllExceptRu => "AllExceptRu",
            Self::RuBlocked => "RuBlocked",
            Self::Global => "Global",
            Self::OnlyRu => "OnlyRu",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DnsPreset {
    YandexDoh,
    #[default]
    Cloudflare,
    Quad9,
    AdGuard,
}

impl DnsPreset {
    pub const ALL: [Self; 4] = [Self::YandexDoh, Self::Cloudflare, Self::Quad9, Self::AdGuard];

    pub const fn label(self) -> &'static str {
        match self {
            Self::YandexDoh => "Yandex",
            Self::Cloudflare => "Cloudflare",
            Self::Quad9 => "Quad9",
            Self::AdGuard => "AdGuard",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "YandexDoh" => Some(Self::YandexDoh),
            "Cloudflare" => Some(Self::Cloudflare),
            "Quad9" => Some(Self::Quad9),
            "AdGuard" => Some(Self::AdGuard),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::YandexDoh => "YandexDoh",
            Self::Cloudflare => "Cloudflare",
            Self::Quad9 => "Quad9",
            Self::AdGuard => "AdGuard",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TunStack {
    #[default]
    Mixed,
    System,
    Gvisor,
}

impl TunStack {
    pub const ALL: [Self; 3] = [Self::Mixed, Self::System, Self::Gvisor];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::System => "system",
            Self::Gvisor => "gvisor",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "Mixed" => Some(Self::Mixed),
            "System" => Some(Self::System),
            "Gvisor" => Some(Self::Gvisor),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Mixed => "Mixed",
            Self::System => "System",
            Self::Gvisor => "Gvisor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ClientFingerprint {
    #[default]
    Chrome,
    Firefox,
    Safari,
    Random,
}

impl ClientFingerprint {
    pub const ALL: [Self; 4] = [Self::Chrome, Self::Firefox, Self::Safari, Self::Random];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
            Self::Random => "random",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "Chrome" => Some(Self::Chrome),
            "Firefox" => Some(Self::Firefox),
            "Safari" => Some(Self::Safari),
            "Random" => Some(Self::Random),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Chrome => "Chrome",
            Self::Firefox => "Firefox",
            Self::Safari => "Safari",
            Self::Random => "Random",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum NodeSort {
    #[default]
    Default,
    Ping,
    Name,
    Protocol,
}

impl NodeSort {
    pub const ALL: [Self; 4] = [Self::Default, Self::Ping, Self::Name, Self::Protocol];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Default => "Обычный",
            Self::Ping => "Пинг",
            Self::Name => "Имя",
            Self::Protocol => "Протокол",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AutoGoal {
    #[default]
    Fastest,
    Stable,
    Gaming,
    Streaming,
    Balance,
}

impl AutoGoal {
    pub const ALL: [Self; 5] = [
        Self::Fastest,
        Self::Stable,
        Self::Gaming,
        Self::Streaming,
        Self::Balance,
    ];

    pub const fn wire_value(self) -> &'static str {
        match self {
            Self::Fastest => "fastest",
            Self::Stable => "stable",
            Self::Gaming => "gaming",
            Self::Streaming => "streaming",
            Self::Balance => "balance",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Fastest => "Быстрый",
            Self::Stable => "Стабильный",
            Self::Gaming => "Игры",
            Self::Streaming => "Стриминг",
            Self::Balance => "Баланс",
        }
    }

    pub const fn hint(self) -> &'static str {
        match self {
            Self::Fastest => "Мин. задержка",
            Self::Stable => "Без скачков",
            Self::Gaming => "Низкий джиттер",
            Self::Streaming => "Скорость",
            Self::Balance => "Распределение",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "Fastest" => Some(Self::Fastest),
            "Stable" => Some(Self::Stable),
            "Gaming" => Some(Self::Gaming),
            "Streaming" => Some(Self::Streaming),
            "Balance" => Some(Self::Balance),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Fastest => "Fastest",
            Self::Stable => "Stable",
            Self::Gaming => "Gaming",
            Self::Streaming => "Streaming",
            Self::Balance => "Balance",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum NodeHealthFilter {
    #[default]
    All,
    Alive,
    HideDead,
}

impl NodeHealthFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::Alive, Self::HideDead];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Alive => "Живые",
            Self::HideDead => "Скрыть мёртвые",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LogFilter {
    #[default]
    All,
    Info,
    Warn,
    Error,
}

impl LogFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::Info, Self::Warn, Self::Error];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NodeHealth {
    #[default]
    Untested,
    Testing,
    Alive { ms: i32, jitter_ms: i32 },
    Cached { ms: i32, jitter_ms: i32 },
    Dead { reason: String },
}

impl NodeHealth {
    pub fn ping_ms_or_null(&self) -> Option<i32> {
        match self {
            Self::Alive { ms, .. } | Self::Cached { ms, .. } => Some(*ms),
            _ => None,
        }
    }

    pub fn is_alive(&self) -> bool {
        matches!(self, Self::Alive { .. } | Self::Cached { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RuleKind {
    #[default]
    DomainSuffix,
    Domain,
    IpCidr,
    ProcessName,
}

impl RuleKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::DomainSuffix => "SUFFIX",
            Self::Domain => "DOMAIN",
            Self::IpCidr => "IP-CIDR",
            Self::ProcessName => "PROCESS",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::DomainSuffix => "DomainSuffix",
            Self::Domain => "Domain",
            Self::IpCidr => "IpCidr",
            Self::ProcessName => "ProcessName",
        }
    }

    pub fn from_name(raw: &str) -> Self {
        match raw.trim() {
            "Domain" => Self::Domain,
            "IpCidr" => Self::IpCidr,
            "ProcessName" => Self::ProcessName,
            _ => Self::DomainSuffix,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RuleAction {
    Direct,
    #[default]
    Proxy,
    Reject,
}

impl RuleAction {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Direct => "DIRECT",
            Self::Proxy => "PROXY",
            Self::Reject => "REJECT",
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Proxy => "Proxy",
            Self::Reject => "Reject",
        }
    }

    pub fn from_name(raw: &str) -> Self {
        match raw.trim() {
            "Direct" => Self::Direct,
            "Reject" => Self::Reject,
            _ => Self::Proxy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BypassRightTab {
    #[default]
    Rules,
    Connections,
}

impl BypassRightTab {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Rules => "Правила",
            Self::Connections => "Соединения",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum LogLevel {
    #[default]
    #[serde(rename = "INFO")]
    Info,
    #[serde(rename = "WARN")]
    Warn,
    #[serde(rename = "ERROR")]
    Error,
}

impl LogLevel {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum GraphicsMode {
    #[default]
    Auto,
    Optical,
    Lite,
}

impl GraphicsMode {
    pub const ALL: [Self; 3] = [Self::Auto, Self::Optical, Self::Lite];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Авто",
            Self::Optical => "Оптика",
            Self::Lite => "Лёгкий",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "Auto" => Some(Self::Auto),
            "Optical" => Some(Self::Optical),
            "Lite" => Some(Self::Lite),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Optical => "Optical",
            Self::Lite => "Lite",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BackdropShape {
    #[default]
    Rings,
    Torus,
    Mobius,
    Sphere,
    Cube,
    Capsule,
    Wave,
    Crystal,
}

impl BackdropShape {
    pub const ALL: [Self; 8] = [
        Self::Rings,
        Self::Torus,
        Self::Mobius,
        Self::Sphere,
        Self::Cube,
        Self::Capsule,
        Self::Wave,
        Self::Crystal,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Rings => "rings",
            Self::Torus => "torus",
            Self::Mobius => "mobius",
            Self::Sphere => "sphere",
            Self::Cube => "cube",
            Self::Capsule => "capsule",
            Self::Wave => "wave",
            Self::Crystal => "crystal",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Rings => "Кольца",
            Self::Torus => "Тор",
            Self::Mobius => "Мёбиус",
            Self::Sphere => "Сфера",
            Self::Cube => "Куб",
            Self::Capsule => "Капсулы",
            Self::Wave => "Волна",
            Self::Crystal => "Кристалл",
        }
    }

    pub const fn shader_index(self) -> f32 {
        match self {
            Self::Rings => 0.0,
            Self::Torus => 1.0,
            Self::Mobius => 2.0,
            Self::Sphere => 3.0,
            Self::Cube => 4.0,
            Self::Capsule => 5.0,
            Self::Wave => 6.0,
            Self::Crystal => 7.0,
        }
    }

    pub fn from_id(id: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|s| s.id() == id.trim())
            .unwrap_or(Self::Rings)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BackdropPreset {
    #[default]
    AstatFrost,
    NothingMist,
    AuroraTeal,
    SolarAmber,
    Amethyst,
    TokyoSakura,
    NeonMint,
    VelvetSunset,
    AbyssBlue,
    MagmaCore,
    MatchaDew,
    ChampagneGold,
}

impl BackdropPreset {
    pub const ALL: [Self; 12] = [
        Self::AstatFrost,
        Self::NothingMist,
        Self::AuroraTeal,
        Self::SolarAmber,
        Self::Amethyst,
        Self::TokyoSakura,
        Self::NeonMint,
        Self::VelvetSunset,
        Self::AbyssBlue,
        Self::MagmaCore,
        Self::MatchaDew,
        Self::ChampagneGold,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::AstatFrost => "astat",
            Self::NothingMist => "mist",
            Self::AuroraTeal => "aurora",
            Self::SolarAmber => "amber",
            Self::Amethyst => "amethyst",
            Self::TokyoSakura => "tokyo",
            Self::NeonMint => "mint",
            Self::VelvetSunset => "sunset",
            Self::AbyssBlue => "abyss",
            Self::MagmaCore => "magma",
            Self::MatchaDew => "matcha",
            Self::ChampagneGold => "gold",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::AstatFrost => "Астат",
            Self::NothingMist => "Лунный дым",
            Self::AuroraTeal => "Северный лёд",
            Self::SolarAmber => "Янтарь",
            Self::Amethyst => "Аметист",
            Self::TokyoSakura => "Токио",
            Self::NeonMint => "Мята",
            Self::VelvetSunset => "Закат",
            Self::AbyssBlue => "Глубина",
            Self::MagmaCore => "Магма",
            Self::MatchaDew => "Матча",
            Self::ChampagneGold => "Золото",
        }
    }

    pub const fn base_hex(self) -> u32 {
        match self {
            Self::AstatFrost => 0x05060A,
            Self::NothingMist => 0x06070A,
            Self::AuroraTeal => 0x040709,
            Self::SolarAmber => 0x070506,
            Self::Amethyst => 0x06050B,
            Self::TokyoSakura => 0x08050A,
            Self::NeonMint => 0x040807,
            Self::VelvetSunset => 0x090507,
            Self::AbyssBlue => 0x03060C,
            Self::MagmaCore => 0x090404,
            Self::MatchaDew => 0x050805,
            Self::ChampagneGold => 0x080604,
        }
    }

    pub const fn primary_hex(self) -> u32 {
        match self {
            Self::AstatFrost => 0x1048D6,
            Self::NothingMist => 0x5B6878,
            Self::AuroraTeal => 0x0B7A72,
            Self::SolarAmber => 0xB83C18,
            Self::Amethyst => 0x5232C8,
            Self::TokyoSakura => 0x9E2668,
            Self::NeonMint => 0x108E62,
            Self::VelvetSunset => 0xC43B4E,
            Self::AbyssBlue => 0x0B2B8C,
            Self::MagmaCore => 0xB81E1E,
            Self::MatchaDew => 0x2F7E44,
            Self::ChampagneGold => 0xA86A22,
        }
    }

    pub const fn secondary_hex(self) -> u32 {
        match self {
            Self::AstatFrost => 0x2694FF,
            Self::NothingMist => 0x99ABB8,
            Self::AuroraTeal => 0x26D0B0,
            Self::SolarAmber => 0xF08832,
            Self::Amethyst => 0x9868F2,
            Self::TokyoSakura => 0xF068A8,
            Self::NeonMint => 0x4CE8B0,
            Self::VelvetSunset => 0xFF8864,
            Self::AbyssBlue => 0x1C7AE8,
            Self::MagmaCore => 0xF25C28,
            Self::MatchaDew => 0x86D87E,
            Self::ChampagneGold => 0xF0BE68,
        }
    }

    pub const fn highlight_hex(self) -> u32 {
        match self {
            Self::AstatFrost => 0xDCEEFF,
            Self::NothingMist => 0xF0DFC8,
            Self::AuroraTeal => 0xD2FFF4,
            Self::SolarAmber => 0xFFE2B8,
            Self::Amethyst => 0xEADDFB,
            Self::TokyoSakura => 0xFFE0F0,
            Self::NeonMint => 0xDAFFF2,
            Self::VelvetSunset => 0xFFE2D4,
            Self::AbyssBlue => 0xC4E4FF,
            Self::MagmaCore => 0xFFD6BE,
            Self::MatchaDew => 0xE2FCE0,
            Self::ChampagneGold => 0xFFF0CC,
        }
    }

    pub const fn accent_hex(self) -> u32 {
        match self {
            Self::AstatFrost => 0x5CC8FF,
            Self::NothingMist => 0xE0CCB4,
            Self::AuroraTeal => 0x4BE8C0,
            Self::SolarAmber => 0xF4A261,
            Self::Amethyst => 0xB392F0,
            Self::TokyoSakura => 0xFF88C2,
            Self::NeonMint => 0x6AF2C2,
            Self::VelvetSunset => 0xFF9C7A,
            Self::AbyssBlue => 0x4FA8FF,
            Self::MagmaCore => 0xFF7043,
            Self::MatchaDew => 0x9AE38E,
            Self::ChampagneGold => 0xF4C878,
        }
    }

    pub const fn seed(self) -> f32 {
        match self {
            Self::AstatFrost => 0.0,
            Self::NothingMist => 1.6,
            Self::AuroraTeal => 2.9,
            Self::SolarAmber => 4.1,
            Self::Amethyst => 5.3,
            Self::TokyoSakura => 6.7,
            Self::NeonMint => 8.1,
            Self::VelvetSunset => 9.4,
            Self::AbyssBlue => 10.8,
            Self::MagmaCore => 12.2,
            Self::MatchaDew => 13.5,
            Self::ChampagneGold => 14.9,
        }
    }

    pub fn from_id(id: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|p| p.id() == id.trim())
            .unwrap_or(Self::AstatFrost)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RunningAppEntry {
    pub exe_name: String,
    pub is_protected_core: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PulseStage {
    #[default]
    Idle,
    RunningSample,
    Completed,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCheck {
    pub id: String,
    pub label: String,
    pub category: String,
    pub reachable: bool,
    pub latency_ms: Option<i32>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitIpInfo {
    pub ip: String,
    pub country_code: Option<String>,
    pub isp: Option<String>,
    pub checked_at_epoch_sec: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakAuditResult {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub stun_ips: Vec<String>,
    pub has_leak: bool,
    pub dns_leak_warning: bool,
    pub services: Vec<ServiceCheck>,
    pub checked_at_epoch_sec: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PulseSample {
    pub timestamp_epoch: i64,
    pub mode_label: String,
    pub country_code: Option<String>,
    pub isp: Option<String>,
    pub is_ru: bool,
    pub ping_ms: Option<i32>,
    pub jitter_ms: Option<i32>,
    pub packet_loss_pct: i32,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub services: Vec<ServiceCheck>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PulseVerdict {
    pub score: f64,
    pub grade: String,
    pub headline: String,
    pub summary: String,
    pub findings: Vec<String>,
    pub leak_audit: Option<LeakAuditResult>,
    pub anonymized_report: String,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct PulseUiState {
    pub stage: PulseStage,
    pub progress_pct: i32,
    pub current_step: String,
    pub error_message: Option<String>,
    pub sample: Option<PulseSample>,
    pub verdict: Option<PulseVerdict>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url_hint: String,
    pub updated_label: String,
    pub node_count: i32,
    pub used_gb: f32,
    pub total_gb: f32,
    pub expire_label: String,
    pub is_updating: bool,
    pub url: String,
    pub last_error: Option<String>,
    pub last_updated_epoch_ms: i64,
    pub update_interval_hours: i32,
}

impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "Нет подписок".into(),
            url_hint: "Нажмите + Импорт".into(),
            updated_label: "—".into(),
            node_count: 0,
            used_gb: 0.0,
            total_gb: 0.0,
            expire_label: "—".into(),
            is_updating: false,
            url: String::new(),
            last_error: None,
            last_updated_epoch_ms: 0,
            update_interval_hours: 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerNode {
    pub id: String,
    pub code: String,
    pub country_code: String,
    pub city: String,
    pub country: String,
    pub protocol_label: String,
    pub transport: String,
    pub security: String,
    pub sni: String,
    pub endpoint: String,
    pub base_ping_ms: i32,
    pub load_percent: i32,
    pub subscription_id: String,
    pub server: String,
    pub port: u16,
    pub protocol_kind: String,
    pub credential: String,
    pub flow: Option<String>,
    pub tls: bool,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub skip_cert_verify: bool,
    pub insecure: bool,
    pub pin_sha256: Option<String>,
    pub mport: Option<String>,
    pub up_mbps: Option<i32>,
    pub down_mbps: Option<i32>,
    pub obfs_kind: Option<String>,
    pub obfs_password: String,
    pub obfs_strict: Option<bool>,
    pub backup_ports: Option<String>,
    pub congestion_controller: Option<String>,
    pub obfs_min_packet_size: Option<i32>,
    pub obfs_max_packet_size: Option<i32>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: String,
    pub network: String,
    pub transport_path: Option<String>,
    pub transport_host: Option<String>,
    pub transport_mode: Option<String>,
    pub service_name: Option<String>,
    pub cipher: Option<String>,
    pub turn_source: Option<String>,
    pub turn_link: Option<String>,
    pub turn_streams: Option<i32>,
    pub turn_transport: Option<String>,
    pub turn_mtu: Option<i32>,
    pub turn_watchdog_sec: Option<i32>,
    pub turn_inner: Option<String>,
    pub turn_ip: Option<String>,
    pub turn_broker_url: Option<String>,
    pub turn_broker_key: Option<String>,
    pub raw_uri: Option<String>,
    pub raw_proxy_json: Option<String>,
    pub extra_params_json: Option<String>,
}

impl Default for ServerNode {
    fn default() -> Self {
        Self {
            id: String::new(),
            code: "—".into(),
            country_code: "—".into(),
            city: "Нет серверов".into(),
            country: "Импортируйте подписку".into(),
            protocol_label: "—".into(),
            transport: "—".into(),
            security: "—".into(),
            sni: "—".into(),
            endpoint: "—".into(),
            base_ping_ms: 0,
            load_percent: 0,
            subscription_id: String::new(),
            server: String::new(),
            port: 443,
            protocol_kind: "vless".into(),
            credential: String::new(),
            flow: None,
            tls: true,
            alpn: Vec::new(),
            fingerprint: None,
            skip_cert_verify: false,
            insecure: false,
            pin_sha256: None,
            mport: None,
            up_mbps: None,
            down_mbps: None,
            obfs_kind: None,
            obfs_password: String::new(),
            obfs_strict: None,
            backup_ports: None,
            congestion_controller: None,
            obfs_min_packet_size: None,
            obfs_max_packet_size: None,
            reality_public_key: None,
            reality_short_id: String::new(),
            network: "tcp".into(),
            transport_path: None,
            transport_host: None,
            transport_mode: None,
            service_name: None,
            cipher: None,
            turn_source: None,
            turn_link: None,
            turn_streams: None,
            turn_transport: None,
            turn_mtu: None,
            turn_watchdog_sec: None,
            turn_inner: None,
            turn_ip: None,
            turn_broker_url: None,
            turn_broker_key: None,
            raw_uri: None,
            raw_proxy_json: None,
            extra_params_json: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ZapretPreset {
    pub id: String,
    pub name: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub kind: RuleKind,
    pub value: String,
    pub action: RuleAction,
    pub enabled: bool,
}

impl CustomRule {
    pub fn new(id: impl Into<String>, kind: RuleKind, value: impl Into<String>, action: RuleAction) -> Self {
        Self {
            id: id.into(),
            kind,
            value: value.into(),
            action,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveConnection {
    pub id: String,
    pub host: String,
    pub process: String,
    pub proto: String,
    pub action: RuleAction,
    pub traffic_mb: f32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineLogLine {
    pub time: String,
    pub source: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct TrafficSample {
    pub down_mbps: f32,
    pub up_mbps: f32,
}

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq)]
pub struct VpnUiState {
    pub active_tab: AstatTab,
    pub status: VpnStatus,
    pub status_notice: Option<String>,
    pub connected_since_sec: i64,
    pub connection_mode: ConnectionMode,
    pub routing_mode: RoutingMode,
    pub selected_node_id: String,
    pub inspected_node_id: String,
    pub favorite_ids: BTreeSet<String>,
    pub nodes: Vec<ServerNode>,
    pub subscriptions: Vec<Subscription>,
    pub current_ping_ms: i32,
    pub download_mbps: f32,
    pub upload_mbps: f32,
    pub session_down_mb: f32,
    pub session_up_mb: f32,
    pub history: Vec<TrafficSample>,
    pub is_node_picker_open: bool,
    pub home_drawer_search: String,
    // Prism v7 Balancer-first AUTO state
    pub auto_goal: AutoGoal,
    pub manual_node_pinned: bool,
    pub auto_active_node_id: Option<String>,
    pub in_use_node_ids: BTreeSet<String>,
    pub node_health_map: BTreeMap<String, NodeHealth>,
    pub pinned_node_order: Vec<String>,
    pub node_health_filter: NodeHealthFilter,
    pub ping_tested_count: i32,
    pub ping_total_count: i32,
    pub ping_notice: Option<String>,
    // Servers tab controls
    pub node_search: String,
    pub node_filter_sub_id: Option<String>,
    pub only_favorites: bool,
    pub node_sort: NodeSort,
    pub pinging_all: bool,
    pub show_import_form: bool,
    pub import_name: String,
    pub import_value: String,
    pub uri_copied_id: Option<String>,
    // Bypass / Zapret 2.0 / Rules / Live connections
    pub zapret_enabled: bool,
    pub selected_zapret_preset: String,
    pub zapret_presets: Vec<ZapretPreset>,
    pub bypass_right_tab: BypassRightTab,
    pub rules: Vec<CustomRule>,
    pub new_rule_value: String,
    pub new_rule_action: RuleAction,
    pub show_app_picker: bool,
    pub running_apps: Vec<RunningAppEntry>,
    pub running_apps_loading: bool,
    pub app_picker_search: String,
    pub connections: Vec<ActiveConnection>,
    // Settings & Live Backdrop Palette Customization
    pub advanced_settings: bool,
    pub backdrop_preset: BackdropPreset,
    pub backdrop_shape: BackdropShape,
    pub backdrop_hue_shift_deg: f32,
    pub backdrop_intensity: f32,
    pub flute_strength: f32,
    pub graphics_mode: GraphicsMode,
    pub boot_stage: String,
    pub dns_preset: DnsPreset,
    pub custom_doh_url: String,
    pub fake_ip_enabled: bool,
    pub tun_stack: TunStack,
    pub kill_switch_enabled: bool,
    pub allow_lan_in_kill_switch: bool,
    pub kill_switch_engaged: bool,
    pub kill_switch_available: bool,
    pub fixed_mixed_port: u16,
    pub allow_lan_enabled: bool,
    pub lan_port: u16,
    pub lan_password: String,
    pub show_lan_password: bool,
    pub fragment_enabled: bool,
    pub sing_mux_enabled: bool,
    pub transfer_check_enabled: bool,
    pub exit_ip_info: Option<ExitIpInfo>,
    pub exit_ip_loading: bool,
    pub exit_ip_revealed: bool,
    pub pulse_ui_state: PulseUiState,
    pub show_pulse_drawer: bool,
    pub adblock_enabled: bool,
    pub allow_insecure_http_subscriptions: bool,
    pub auto_update_subscriptions: bool,
    pub reject_insecure_tls: bool,
    pub fingerprint: ClientFingerprint,
    pub auto_connect_on_start: bool,
    pub auto_start_windows: bool,
    pub auto_fastest_enabled: bool,
    pub diag_copied: bool,
    pub logs_copied: bool,
    pub log_filter: LogFilter,
    pub log_search: String,
    pub show_logs_drawer: bool,
    pub logs: Vec<EngineLogLine>,
    pub is_elevated: bool,
    pub core_available: bool,
    pub update_checking: bool,
    pub update_status: String,
    pub latest_release_url: Option<String>,
    pub update_available_tag: Option<String>,
    pub last_release_counter: u64,
}

impl Default for VpnUiState {
    fn default() -> Self {
        Self {
            active_tab: AstatTab::Home,
            status: VpnStatus::Disconnected,
            status_notice: None,
            connected_since_sec: 0,
            connection_mode: ConnectionMode::VpnTun,
            routing_mode: RoutingMode::AllExceptRu,
            selected_node_id: String::new(),
            inspected_node_id: String::new(),
            favorite_ids: BTreeSet::new(),
            nodes: Vec::new(),
            subscriptions: Vec::new(),
            current_ping_ms: 0,
            download_mbps: 0.0,
            upload_mbps: 0.0,
            session_down_mb: 0.0,
            session_up_mb: 0.0,
            history: vec![TrafficSample::default(); 36],
            is_node_picker_open: false,
            home_drawer_search: String::new(),
            auto_goal: AutoGoal::Fastest,
            manual_node_pinned: false,
            auto_active_node_id: None,
            in_use_node_ids: BTreeSet::new(),
            node_health_map: BTreeMap::new(),
            pinned_node_order: Vec::new(),
            node_health_filter: NodeHealthFilter::All,
            ping_tested_count: 0,
            ping_total_count: 0,
            ping_notice: None,
            node_search: String::new(),
            node_filter_sub_id: None,
            only_favorites: false,
            node_sort: NodeSort::Default,
            pinging_all: false,
            show_import_form: false,
            import_name: String::new(),
            import_value: String::new(),
            uri_copied_id: None,
            zapret_enabled: false,
            selected_zapret_preset: String::new(),
            zapret_presets: Vec::new(),
            bypass_right_tab: BypassRightTab::Rules,
            rules: Vec::new(),
            new_rule_value: String::new(),
            new_rule_action: RuleAction::Proxy,
            show_app_picker: false,
            running_apps: Vec::new(),
            running_apps_loading: false,
            app_picker_search: String::new(),
            connections: Vec::new(),
            advanced_settings: false,
            backdrop_preset: BackdropPreset::AstatFrost,
            backdrop_shape: BackdropShape::Rings,
            backdrop_hue_shift_deg: 0.0,
            backdrop_intensity: 0.96,
            flute_strength: 0.88,
            graphics_mode: GraphicsMode::Auto,
            boot_stage: "Проверка окружения…".into(),
            dns_preset: DnsPreset::Cloudflare,
            custom_doh_url: String::new(),
            fake_ip_enabled: true,
            tun_stack: TunStack::Mixed,
            kill_switch_enabled: false,
            allow_lan_in_kill_switch: true,
            kill_switch_engaged: false,
            kill_switch_available: false,
            fixed_mixed_port: 0,
            allow_lan_enabled: false,
            lan_port: 0,
            lan_password: String::new(),
            show_lan_password: false,
            fragment_enabled: false,
            sing_mux_enabled: false,
            transfer_check_enabled: false,
            exit_ip_info: None,
            exit_ip_loading: false,
            exit_ip_revealed: false,
            pulse_ui_state: PulseUiState::default(),
            show_pulse_drawer: false,
            adblock_enabled: true,
            allow_insecure_http_subscriptions: false,
            auto_update_subscriptions: true,
            reject_insecure_tls: true,
            fingerprint: ClientFingerprint::Chrome,
            auto_connect_on_start: false,
            auto_start_windows: false,
            auto_fastest_enabled: true,
            diag_copied: false,
            logs_copied: false,
            log_filter: LogFilter::All,
            log_search: String::new(),
            show_logs_drawer: false,
            logs: Vec::new(),
            is_elevated: false,
            core_available: false,
            update_checking: false,
            update_status: format!("v{APP_VERSION} · {APP_CODENAME}"),
            latest_release_url: None,
            update_available_tag: None,
            last_release_counter: 0,
        }
    }
}

impl VpnUiState {
    pub fn selected_node(&self) -> Option<&ServerNode> {
        self.nodes
            .iter()
            .find(|n| n.id == self.selected_node_id)
            .or_else(|| self.nodes.first())
    }

    pub fn inspected_node(&self) -> Option<&ServerNode> {
        self.nodes
            .iter()
            .find(|n| n.id == self.inspected_node_id)
            .or_else(|| self.selected_node())
    }

    pub fn effective_auto_node(&self) -> Option<&ServerNode> {
        if let Some(id) = self.auto_active_node_id.as_deref()
            && let Some(node) = self.nodes.iter().find(|n| n.id == id)
        {
            return Some(node);
        }
        self.nodes
            .iter()
            .filter(|n| n.protocol_kind != "vkturn" && n.base_ping_ms > 0)
            .min_by_key(|n| n.base_ping_ms)
            .or_else(|| self.nodes.iter().find(|n| n.protocol_kind != "vkturn"))
    }

    pub fn health_of(&self, node: &ServerNode) -> NodeHealth {
        if let Some(h) = self.node_health_map.get(&node.id) {
            return h.clone();
        }
        if node.base_ping_ms > 0 {
            NodeHealth::Alive {
                ms: node.base_ping_ms,
                jitter_ms: 0,
            }
        } else if node.base_ping_ms < 0 {
            NodeHealth::Dead {
                reason: "тайм-аут".into(),
            }
        } else {
            NodeHealth::Untested
        }
    }

    pub fn should_show_auto_rescue_pill(&self) -> bool {
        if !self.manual_node_pinned || !self.auto_fastest_enabled {
            return false;
        }
        let Some(selected) = self.selected_node() else {
            return false;
        };
        let manual_dead = matches!(self.health_of(selected), NodeHealth::Dead { .. })
            || selected.base_ping_ms < 0;
        if !manual_dead {
            return false;
        }
        self.nodes.iter().any(|n| {
            n.id != selected.id && n.protocol_kind != "vkturn" && self.health_of(n).is_alive()
        })
    }

    pub fn to_persisted(&self, imported_from_remontyash: bool) -> PersistedAppData {
        PersistedAppData {
            subscriptions: self.subscriptions.iter().map(Subscription::to_persisted).collect(),
            nodes: self.nodes.iter().map(ServerNode::to_persisted).collect(),
            selected_node_id: self.selected_node_id.clone(),
            favorite_ids: self.favorite_ids.iter().cloned().collect(),
            rules: self.rules.iter().map(CustomRule::to_persisted).collect(),
            connection_mode: self.connection_mode.name().into(),
            routing_mode: self.routing_mode.name().into(),
            dns_preset: self.dns_preset.name().into(),
            fake_ip_enabled: self.fake_ip_enabled,
            tun_stack: self.tun_stack.name().into(),
            kill_switch_enabled: self.kill_switch_enabled,
            adblock_enabled: self.adblock_enabled,
            reject_insecure_tls: self.reject_insecure_tls,
            allow_insecure_http_subscriptions: self.allow_insecure_http_subscriptions,
            auto_update_subscriptions: self.auto_update_subscriptions,
            fingerprint: self.fingerprint.name().into(),
            auto_connect_on_start: self.auto_connect_on_start,
            auto_fastest_enabled: self.auto_fastest_enabled,
            auto_goal: self.auto_goal.name().into(),
            manual_node_pinned: self.manual_node_pinned,
            allow_lan_in_kill_switch: self.allow_lan_in_kill_switch,
            fixed_mixed_port: self.fixed_mixed_port as i32,
            allow_lan_enabled: self.allow_lan_enabled,
            lan_port: self.lan_port as i32,
            lan_password: self.lan_password.clone(),
            custom_doh_url: self.custom_doh_url.clone(),
            fragment_enabled: self.fragment_enabled,
            sing_mux_enabled: self.sing_mux_enabled,
            transfer_check_enabled: self.transfer_check_enabled,
            zapret_enabled: self.zapret_enabled,
            selected_zapret_preset: self.selected_zapret_preset.clone(),
            backdrop_preset: self.backdrop_preset.id().into(),
            backdrop_shape: self.backdrop_shape.id().into(),
            backdrop_hue_shift_deg: self.backdrop_hue_shift_deg,
            backdrop_intensity: self.backdrop_intensity,
            flute_strength: self.flute_strength,
            graphics_mode: self.graphics_mode.name().into(),
            imported_from_remontyash,
            last_release_counter: self.last_release_counter,
        }
    }
}

// =========================================================================
// Byte-compatible v7.0.0 PersistedAppData JSON schema (camelCase keys!)
// =========================================================================

fn default_true() -> bool {
    true
}
fn default_connection_mode() -> String {
    "SystemProxy".into()
}
fn default_routing_mode() -> String {
    "AllExceptRu".into()
}
fn default_dns_preset() -> String {
    "Cloudflare".into()
}
fn default_tun_stack() -> String {
    "Mixed".into()
}
fn default_fingerprint() -> String {
    "Chrome".into()
}
fn default_auto_goal() -> String {
    "Fastest".into()
}
fn default_backdrop_preset() -> String {
    "astat".into()
}
fn default_backdrop_shape() -> String {
    "rings".into()
}
fn default_backdrop_intensity() -> f32 {
    0.96
}
fn default_flute_strength() -> f32 {
    0.88
}
fn default_graphics_mode() -> String {
    "Auto".into()
}
fn default_dash() -> String {
    "—".into()
}
fn default_update_interval() -> i32 {
    6
}
fn default_network() -> String {
    "tcp".into()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedAppData {
    pub subscriptions: Vec<PersistedSubscription>,
    pub nodes: Vec<PersistedNode>,
    pub selected_node_id: String,
    pub favorite_ids: Vec<String>,
    pub rules: Vec<PersistedRule>,
    #[serde(default = "default_connection_mode")]
    pub connection_mode: String,
    #[serde(default = "default_routing_mode")]
    pub routing_mode: String,
    #[serde(default = "default_dns_preset")]
    pub dns_preset: String,
    #[serde(default = "default_true")]
    pub fake_ip_enabled: bool,
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    pub kill_switch_enabled: bool,
    #[serde(default = "default_true")]
    pub adblock_enabled: bool,
    #[serde(default = "default_true")]
    pub reject_insecure_tls: bool,
    pub allow_insecure_http_subscriptions: bool,
    #[serde(default = "default_true")]
    pub auto_update_subscriptions: bool,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    pub auto_connect_on_start: bool,
    #[serde(default = "default_true")]
    pub auto_fastest_enabled: bool,
    #[serde(default = "default_auto_goal")]
    pub auto_goal: String,
    pub manual_node_pinned: bool,
    #[serde(default = "default_true")]
    pub allow_lan_in_kill_switch: bool,
    pub fixed_mixed_port: i32,
    pub allow_lan_enabled: bool,
    pub lan_port: i32,
    pub lan_password: String,
    pub custom_doh_url: String,
    pub fragment_enabled: bool,
    pub sing_mux_enabled: bool,
    pub transfer_check_enabled: bool,
    pub zapret_enabled: bool,
    pub selected_zapret_preset: String,
    #[serde(default = "default_backdrop_preset")]
    pub backdrop_preset: String,
    #[serde(default = "default_backdrop_shape")]
    pub backdrop_shape: String,
    pub backdrop_hue_shift_deg: f32,
    #[serde(default = "default_backdrop_intensity")]
    pub backdrop_intensity: f32,
    #[serde(default = "default_flute_strength")]
    pub flute_strength: f32,
    #[serde(default = "default_graphics_mode")]
    pub graphics_mode: String,
    pub imported_from_remontyash: bool,
    pub last_release_counter: u64,
}

impl Default for PersistedAppData {
    fn default() -> Self {
        Self {
            subscriptions: Vec::new(),
            nodes: Vec::new(),
            selected_node_id: String::new(),
            favorite_ids: Vec::new(),
            rules: Vec::new(),
            connection_mode: default_connection_mode(),
            routing_mode: default_routing_mode(),
            dns_preset: default_dns_preset(),
            fake_ip_enabled: true,
            tun_stack: default_tun_stack(),
            kill_switch_enabled: false,
            adblock_enabled: true,
            reject_insecure_tls: true,
            allow_insecure_http_subscriptions: false,
            auto_update_subscriptions: true,
            fingerprint: default_fingerprint(),
            auto_connect_on_start: false,
            auto_fastest_enabled: true,
            auto_goal: default_auto_goal(),
            manual_node_pinned: false,
            allow_lan_in_kill_switch: true,
            fixed_mixed_port: 0,
            allow_lan_enabled: false,
            lan_port: 0,
            lan_password: String::new(),
            custom_doh_url: String::new(),
            fragment_enabled: false,
            sing_mux_enabled: false,
            transfer_check_enabled: false,
            zapret_enabled: false,
            selected_zapret_preset: String::new(),
            backdrop_preset: default_backdrop_preset(),
            backdrop_shape: default_backdrop_shape(),
            backdrop_hue_shift_deg: 0.0,
            backdrop_intensity: default_backdrop_intensity(),
            flute_strength: default_flute_strength(),
            graphics_mode: default_graphics_mode(),
            imported_from_remontyash: false,
            last_release_counter: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedSubscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_dash")]
    pub updated_label: String,
    pub node_count: i32,
    pub used_gb: f32,
    pub total_gb: f32,
    #[serde(default = "default_dash")]
    pub expire_label: String,
    pub last_updated_epoch_ms: i64,
    #[serde(default = "default_update_interval")]
    pub update_interval_hours: i32,
}

impl Default for PersistedSubscription {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            updated_label: default_dash(),
            node_count: 0,
            used_gb: 0.0,
            total_gb: 0.0,
            expire_label: default_dash(),
            last_updated_epoch_ms: 0,
            update_interval_hours: 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedNode {
    pub id: String,
    pub code: String,
    pub country_code: String,
    pub city: String,
    pub country: String,
    pub protocol_kind: String,
    pub protocol_label: String,
    pub transport: String,
    pub security: String,
    pub sni: String,
    pub endpoint: String,
    pub server: String,
    pub port: i32,
    pub base_ping_ms: i32,
    pub subscription_id: String,
    pub credential: String,
    pub flow: Option<String>,
    #[serde(default = "default_true")]
    pub tls: bool,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub skip_cert_verify: bool,
    pub insecure: bool,
    pub pin_sha256: Option<String>,
    pub mport: Option<String>,
    pub up_mbps: Option<i32>,
    pub down_mbps: Option<i32>,
    pub obfs_kind: Option<String>,
    pub obfs_password: String,
    pub obfs_strict: Option<bool>,
    pub backup_ports: Option<String>,
    pub congestion_controller: Option<String>,
    pub obfs_min_packet_size: Option<i32>,
    pub obfs_max_packet_size: Option<i32>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: String,
    #[serde(default = "default_network")]
    pub network: String,
    pub transport_path: Option<String>,
    pub transport_host: Option<String>,
    pub transport_mode: Option<String>,
    pub service_name: Option<String>,
    pub cipher: Option<String>,
    pub turn_source: Option<String>,
    pub turn_link: Option<String>,
    pub turn_streams: Option<i32>,
    pub turn_transport: Option<String>,
    pub turn_mtu: Option<i32>,
    pub turn_watchdog_sec: Option<i32>,
    pub turn_inner: Option<String>,
    pub turn_ip: Option<String>,
    pub turn_broker_url: Option<String>,
    pub turn_broker_key: Option<String>,
    pub raw_uri: Option<String>,
    pub raw_proxy_json: Option<String>,
    pub extra_params_json: Option<String>,
}

impl Default for PersistedNode {
    fn default() -> Self {
        Self {
            id: String::new(),
            code: String::new(),
            country_code: String::new(),
            city: String::new(),
            country: String::new(),
            protocol_kind: String::new(),
            protocol_label: String::new(),
            transport: String::new(),
            security: String::new(),
            sni: String::new(),
            endpoint: String::new(),
            server: String::new(),
            port: 443,
            base_ping_ms: 0,
            subscription_id: String::new(),
            credential: String::new(),
            flow: None,
            tls: true,
            alpn: Vec::new(),
            fingerprint: None,
            skip_cert_verify: false,
            insecure: false,
            pin_sha256: None,
            mport: None,
            up_mbps: None,
            down_mbps: None,
            obfs_kind: None,
            obfs_password: String::new(),
            obfs_strict: None,
            backup_ports: None,
            congestion_controller: None,
            obfs_min_packet_size: None,
            obfs_max_packet_size: None,
            reality_public_key: None,
            reality_short_id: String::new(),
            network: default_network(),
            transport_path: None,
            transport_host: None,
            transport_mode: None,
            service_name: None,
            cipher: None,
            turn_source: None,
            turn_link: None,
            turn_streams: None,
            turn_transport: None,
            turn_mtu: None,
            turn_watchdog_sec: None,
            turn_inner: None,
            turn_ip: None,
            turn_broker_url: None,
            turn_broker_key: None,
            raw_uri: None,
            raw_proxy_json: None,
            extra_params_json: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedRule {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub action: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for PersistedRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            kind: "DomainSuffix".into(),
            value: String::new(),
            action: "Proxy".into(),
            enabled: true,
        }
    }
}

impl ServerNode {
    pub fn to_persisted(&self) -> PersistedNode {
        PersistedNode {
            id: self.id.clone(),
            code: self.code.clone(),
            country_code: self.country_code.clone(),
            city: self.city.clone(),
            country: self.country.clone(),
            protocol_kind: self.protocol_kind.clone(),
            protocol_label: self.protocol_label.clone(),
            transport: self.transport.clone(),
            security: self.security.clone(),
            sni: self.sni.clone(),
            endpoint: self.endpoint.clone(),
            server: self.server.clone(),
            port: self.port as i32,
            base_ping_ms: self.base_ping_ms,
            subscription_id: self.subscription_id.clone(),
            credential: self.credential.clone(),
            flow: self.flow.clone(),
            tls: self.tls,
            alpn: self.alpn.clone(),
            fingerprint: self.fingerprint.clone(),
            skip_cert_verify: self.skip_cert_verify,
            insecure: self.insecure,
            pin_sha256: self.pin_sha256.clone(),
            mport: self.mport.clone(),
            up_mbps: self.up_mbps,
            down_mbps: self.down_mbps,
            obfs_kind: self.obfs_kind.clone(),
            obfs_password: self.obfs_password.clone(),
            obfs_strict: self.obfs_strict,
            backup_ports: self.backup_ports.clone(),
            congestion_controller: self.congestion_controller.clone(),
            obfs_min_packet_size: self.obfs_min_packet_size,
            obfs_max_packet_size: self.obfs_max_packet_size,
            reality_public_key: self.reality_public_key.clone(),
            reality_short_id: self.reality_short_id.clone(),
            network: self.network.clone(),
            transport_path: self.transport_path.clone(),
            transport_host: self.transport_host.clone(),
            transport_mode: self.transport_mode.clone(),
            service_name: self.service_name.clone(),
            cipher: self.cipher.clone(),
            turn_source: self.turn_source.clone(),
            turn_link: self.turn_link.clone(),
            turn_streams: self.turn_streams,
            turn_transport: self.turn_transport.clone(),
            turn_mtu: self.turn_mtu,
            turn_watchdog_sec: self.turn_watchdog_sec,
            turn_inner: self.turn_inner.clone(),
            turn_ip: self.turn_ip.clone(),
            turn_broker_url: self.turn_broker_url.clone(),
            turn_broker_key: self.turn_broker_key.clone(),
            raw_uri: self.raw_uri.clone(),
            raw_proxy_json: self.raw_proxy_json.clone(),
            extra_params_json: self.extra_params_json.clone(),
        }
    }
}

impl PersistedNode {
    pub fn to_runtime(&self) -> ServerNode {
        ServerNode {
            id: self.id.clone(),
            code: self.code.clone(),
            country_code: self.country_code.clone(),
            city: self.city.clone(),
            country: self.country.clone(),
            protocol_kind: self.protocol_kind.clone(),
            protocol_label: self.protocol_label.clone(),
            transport: self.transport.clone(),
            security: self.security.clone(),
            sni: self.sni.clone(),
            endpoint: self.endpoint.clone(),
            server: self.server.clone(),
            port: self.port.clamp(1, 65535) as u16,
            base_ping_ms: self.base_ping_ms,
            load_percent: 0,
            subscription_id: self.subscription_id.clone(),
            credential: self.credential.clone(),
            flow: self.flow.clone(),
            tls: self.tls,
            alpn: self.alpn.clone(),
            fingerprint: self.fingerprint.clone(),
            skip_cert_verify: self.skip_cert_verify,
            insecure: self.insecure,
            pin_sha256: self.pin_sha256.clone(),
            mport: self.mport.clone(),
            up_mbps: self.up_mbps,
            down_mbps: self.down_mbps,
            obfs_kind: self.obfs_kind.clone(),
            obfs_password: self.obfs_password.clone(),
            obfs_strict: self.obfs_strict,
            backup_ports: self.backup_ports.clone(),
            congestion_controller: self.congestion_controller.clone(),
            obfs_min_packet_size: self.obfs_min_packet_size,
            obfs_max_packet_size: self.obfs_max_packet_size,
            reality_public_key: self.reality_public_key.clone(),
            reality_short_id: self.reality_short_id.clone(),
            network: self.network.clone(),
            transport_path: self.transport_path.clone(),
            transport_host: self.transport_host.clone(),
            transport_mode: self.transport_mode.clone(),
            service_name: self.service_name.clone(),
            cipher: self.cipher.clone(),
            turn_source: self.turn_source.clone(),
            turn_link: self.turn_link.clone(),
            turn_streams: self.turn_streams,
            turn_transport: self.turn_transport.clone(),
            turn_mtu: self.turn_mtu,
            turn_watchdog_sec: self.turn_watchdog_sec,
            turn_inner: self.turn_inner.clone(),
            turn_ip: self.turn_ip.clone(),
            turn_broker_url: self.turn_broker_url.clone(),
            turn_broker_key: self.turn_broker_key.clone(),
            raw_uri: self.raw_uri.clone(),
            raw_proxy_json: self.raw_proxy_json.clone(),
            extra_params_json: self.extra_params_json.clone(),
        }
    }
}

impl Subscription {
    pub fn to_persisted(&self) -> PersistedSubscription {
        PersistedSubscription {
            id: self.id.clone(),
            name: self.name.clone(),
            url: self.url.clone(),
            updated_label: self.updated_label.clone(),
            node_count: self.node_count,
            used_gb: self.used_gb,
            total_gb: self.total_gb,
            expire_label: self.expire_label.clone(),
            last_updated_epoch_ms: self.last_updated_epoch_ms,
            update_interval_hours: self.update_interval_hours.clamp(1, 24),
        }
    }
}

impl PersistedSubscription {
    pub fn to_runtime(&self) -> Subscription {
        let hint: String = self
            .url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .chars()
            .take(34)
            .collect();
        Subscription {
            id: self.id.clone(),
            name: self.name.clone(),
            url: self.url.clone(),
            url_hint: hint,
            updated_label: self.updated_label.clone(),
            node_count: self.node_count,
            used_gb: self.used_gb,
            total_gb: self.total_gb,
            expire_label: self.expire_label.clone(),
            is_updating: false,
            last_error: None,
            last_updated_epoch_ms: self.last_updated_epoch_ms,
            update_interval_hours: self.update_interval_hours.clamp(1, 24),
        }
    }
}

impl CustomRule {
    pub fn to_persisted(&self) -> PersistedRule {
        PersistedRule {
            id: self.id.clone(),
            kind: self.kind.name().into(),
            value: self.value.clone(),
            action: self.action.name().into(),
            enabled: self.enabled,
        }
    }
}

impl PersistedRule {
    pub fn to_runtime(&self) -> CustomRule {
        CustomRule {
            id: self.id.clone(),
            kind: RuleKind::from_name(&self.kind),
            value: self.value.clone(),
            action: RuleAction::from_name(&self.action),
            enabled: self.enabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backdrop_shapes_and_presets_match_v7_contract() {
        assert_eq!(BackdropShape::ALL.len(), 8);
        for (i, shape) in BackdropShape::ALL.iter().enumerate() {
            assert_eq!(shape.shader_index(), i as f32);
            assert_eq!(BackdropShape::from_id(shape.id()), *shape);
        }
        assert_eq!(BackdropPreset::ALL.len(), 12);
        assert_eq!(BackdropPreset::AstatFrost.base_hex(), 0x05060A);
        assert_eq!(BackdropPreset::AstatFrost.primary_hex(), 0x1048D6);
        assert_eq!(BackdropPreset::AstatFrost.secondary_hex(), 0x2694FF);
        assert_eq!(BackdropPreset::AstatFrost.highlight_hex(), 0xDCEEFF);
        assert_eq!(BackdropPreset::AstatFrost.accent_hex(), 0x5CC8FF);
        assert_eq!(BackdropPreset::ChampagneGold.seed(), 14.9);
        for preset in BackdropPreset::ALL {
            assert_eq!(BackdropPreset::from_id(preset.id()), preset);
        }
    }

    #[test]
    fn persisted_app_data_matches_kotlin_camelcase_and_defaults() {
        let kotlin_json = r#"{
            "selectedNodeId": "ams",
            "favoriteIds": ["ams", "hel"],
            "connectionMode": "VpnTun",
            "routingMode": "RuBlocked",
            "backdropPreset": "aurora",
            "backdropShape": "crystal",
            "importedFromRemontyash": true
        }"#;
        let parsed: PersistedAppData = serde_json::from_str(kotlin_json).unwrap();
        assert_eq!(parsed.selected_node_id, "ams");
        assert_eq!(parsed.favorite_ids, vec!["ams", "hel"]);
        assert_eq!(parsed.connection_mode, "VpnTun");
        assert_eq!(parsed.routing_mode, "RuBlocked");
        assert_eq!(parsed.backdrop_preset, "aurora");
        assert_eq!(parsed.backdrop_shape, "crystal");
        assert!(parsed.imported_from_remontyash);
        // Verify Kotlin default values for omitted fields.
        assert!(parsed.fake_ip_enabled);
        assert!(parsed.adblock_enabled);
        assert!(parsed.reject_insecure_tls);
        assert!(parsed.auto_update_subscriptions);
        assert!(parsed.auto_fastest_enabled);
        assert!(parsed.allow_lan_in_kill_switch);
        assert_eq!(parsed.dns_preset, "Cloudflare");
        assert_eq!(parsed.tun_stack, "Mixed");
        assert_eq!(parsed.fingerprint, "Chrome");
        assert_eq!(parsed.auto_goal, "Fastest");
        assert!((parsed.backdrop_intensity - 0.96).abs() < 1e-6);
        assert!((parsed.flute_strength - 0.88).abs() < 1e-6);

        let reencoded = serde_json::to_string(&parsed).unwrap();
        assert!(reencoded.contains("\"selectedNodeId\":\"ams\""));
        assert!(reencoded.contains("\"importedFromRemontyash\":true"));
        assert!(reencoded.contains("\"allowLanInKillSwitch\":true"));
    }
}
