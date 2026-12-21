//! Clean-room core backend for Remontyash Relay (`RemontyashConnect`).
//! Author: TheFunder (MIT).

pub mod backup;
pub mod config_builder;
pub mod controller;
pub mod helper_client;
pub mod manifest;
pub mod paths;
pub mod pulse;
pub mod runner;
pub mod smart_router;
pub mod subs;
pub mod telemetry;
pub mod ua;
pub mod win_sys;

use serde::{Deserialize, Serialize};

pub const APP_DISPLAY_NAME: &str = "ASTAT";
pub const APP_PACKAGE_NAME: &str = "RemontyashConnect";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_REPO: &str = "TheFunder/ASTAT";
pub const LEGACY_GITHUB_REPO: &str = "TheFunder/Remontyash-Relay";
pub const MIXED_PROXY_PORT: u16 = 17890;
pub const CLASH_API_ADDR: &str = "127.0.0.1:19090";
/// Per-process random secret for the local Clash/Citrus controller API (never a constant).
/// Fails closed if the OS CSPRNG is unavailable.
pub fn clash_api_secret() -> &'static str {
    static SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SECRET.get_or_init(|| {
        let mut buf = [0u8; 24];
        getrandom::fill(&mut buf)
            .expect("OS CSPRNG unavailable: refusing to start with a predictable local API secret");
        buf.iter().map(|b| format!("{b:02x}")).collect()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ConnectionMode {
    Local,
    #[default]
    SystemProxy,
    VpnTun,
}

impl ConnectionMode {
    pub const ALL: [ConnectionMode; 3] = [
        ConnectionMode::Local,
        ConnectionMode::SystemProxy,
        ConnectionMode::VpnTun,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ConnectionMode::Local => "Local",
            ConnectionMode::SystemProxy => "System proxy",
            ConnectionMode::VpnTun => "TUN Mode",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RoutingMode {
    #[default]
    AllExceptRu,
    RuBlocked,
    Global,
    OnlyRu,
}

impl RoutingMode {
    pub const ALL: [RoutingMode; 4] = [
        RoutingMode::AllExceptRu,
        RoutingMode::RuBlocked,
        RoutingMode::Global,
        RoutingMode::OnlyRu,
    ];

    pub fn label(self) -> &'static str {
        match self {
            RoutingMode::AllExceptRu => "Всё кроме РФ",
            RoutingMode::RuBlocked => "Только заблокированное",
            RoutingMode::Global => "Глобальный",
            RoutingMode::OnlyRu => "Только РФ",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum BackdropPreset {
    #[default]
    SpotifyWrapped,
    GraphiteCore,
    KernelMatrix,
    BiosMidnight,
    ThermalThrottling,
    CyberdeckCrt,
    SiliconFrost,
    AuroraTeal,
    VelvetSunset,
    OceanAbyss,
    MatchaMist,
    ChampagneGold,
}

impl BackdropPreset {
    pub const ALL: [BackdropPreset; 12] = [
        BackdropPreset::SpotifyWrapped,
        BackdropPreset::GraphiteCore,
        BackdropPreset::KernelMatrix,
        BackdropPreset::BiosMidnight,
        BackdropPreset::ThermalThrottling,
        BackdropPreset::CyberdeckCrt,
        BackdropPreset::SiliconFrost,
        BackdropPreset::AuroraTeal,
        BackdropPreset::VelvetSunset,
        BackdropPreset::OceanAbyss,
        BackdropPreset::MatchaMist,
        BackdropPreset::ChampagneGold,
    ];

    pub fn id(self) -> &'static str {
        match self {
            BackdropPreset::SpotifyWrapped => "wrapped",
            BackdropPreset::GraphiteCore => "graphite",
            BackdropPreset::KernelMatrix => "matrix",
            BackdropPreset::BiosMidnight => "bios",
            BackdropPreset::ThermalThrottling => "thermal",
            BackdropPreset::CyberdeckCrt => "cyberdeck",
            BackdropPreset::SiliconFrost => "silicon",
            BackdropPreset::AuroraTeal => "aurora",
            BackdropPreset::VelvetSunset => "sunset",
            BackdropPreset::OceanAbyss => "ocean",
            BackdropPreset::MatchaMist => "matcha",
            BackdropPreset::ChampagneGold => "champagne",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            BackdropPreset::SpotifyWrapped => "Солнечный янтарь",
            BackdropPreset::GraphiteCore => "Титан и жемчуг",
            BackdropPreset::KernelMatrix => "Изумрудный нефрит",
            BackdropPreset::BiosMidnight => "Полночный сапфир",
            BackdropPreset::ThermalThrottling => "Гранат и медь",
            BackdropPreset::CyberdeckCrt => "Аметист и роза",
            BackdropPreset::SiliconFrost => "Ледяной астат",
            BackdropPreset::AuroraTeal => "Северное сияние",
            BackdropPreset::VelvetSunset => "Бархатный закат",
            BackdropPreset::OceanAbyss => "Глубокий океан",
            BackdropPreset::MatchaMist => "Нефритовый туман",
            BackdropPreset::ChampagneGold => "Тёплый шёлк",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Vless,
    Hysteria2,
    Trojan,
    Shadowsocks,
    Tuic,
    WireGuard,
    Anytls,
    Socks5,
    Http,
}

impl Protocol {
    pub fn badge(self) -> &'static str {
        match self {
            Protocol::Vless => "VLESS",
            Protocol::Hysteria2 => "HY2",
            Protocol::Trojan => "TROJAN",
            Protocol::Shadowsocks => "SS",
            Protocol::Tuic => "TUIC",
            Protocol::WireGuard => "WG",
            Protocol::Anytls => "ANYTLS",
            Protocol::Socks5 => "SOCKS5",
            Protocol::Http => "HTTP",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityParams {
    pub public_key: String,
    pub short_id: String,
    pub spider_x: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObfsParams {
    pub kind: String,
    pub password: String,
    pub min_packet_size: Option<u16>,
    pub max_packet_size: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TransportParams {
    pub network: String,
    pub path: Option<String>,
    pub host: Option<String>,
    pub mode: Option<String>,
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerNode {
    pub id: String,
    pub name: String,
    pub group: String,
    #[serde(default)]
    pub sub_id: Option<String>,
    pub country_code: Option<String>,
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,
    pub mport: Option<String>,
    pub credential: String,
    pub flow: Option<String>,
    pub tls: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub insecure: bool,
    pub pin_sha256: Option<String>,
    pub reality: Option<RealityParams>,
    pub obfs: Option<ObfsParams>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub transport: TransportParams,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub raw_proxy_config: Option<serde_json::Value>,
    #[serde(default)]
    pub extra_params: Option<serde_json::Map<String, serde_json::Value>>,
    pub delay_ms: Option<u32>,
    pub raw_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub updated_at: Option<String>,
    pub node_count: usize,
    pub last_error: Option<String>,
    #[serde(default)]
    pub is_mikan_panel: bool,
    #[serde(default)]
    pub mikan_conn: Option<String>,
    #[serde(default)]
    pub update_interval_hours: Option<u32>,
    #[serde(default)]
    pub used_bytes: Option<u64>,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub expire_ts: Option<i64>,
    #[serde(default)]
    pub web_page_url: Option<String>,
    /// Per-subscription User-Agent mask (`None` = follow global setting).
    #[serde(default)]
    pub ua_preset: Option<String>,
    #[serde(default)]
    pub ua_custom: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub dark_mode: bool,
    pub backdrop_preset: BackdropPreset,
    pub backdrop_intensity: u8,
    #[serde(default)]
    pub backdrop_hue_shift: i16,
    #[serde(default = "default_saturation")]
    pub backdrop_saturation: u8,
    #[serde(default = "default_speed")]
    pub backdrop_speed: u8,
    #[serde(default = "default_true")]
    pub backdrop_animated: bool,
    pub connection_mode: ConnectionMode,
    pub routing_mode: RoutingMode,
    pub selected_server_id: Option<String>,
    pub zapret_enabled: bool,
    pub selected_zapret_preset: String,
    pub auto_connect_on_start: bool,
    pub start_minimized: bool,
    #[serde(default)]
    pub auto_start_with_windows: bool,
    pub game_filter: bool,
    #[serde(default)]
    pub favorite_server_ids: Vec<String>,
    #[serde(default)]
    pub seen_announcement_id: Option<String>,
    #[serde(default = "default_true")]
    pub telegram_dpi_enabled: bool,
    #[serde(default)]
    pub last_seen_version: Option<String>,
    /// Global subscription User-Agent mask preset id (`native`, `flclash`, `happ`, `koala`, `kabosu`, `mihomo`, `custom`).
    #[serde(default = "default_ua_preset")]
    pub ua_preset: String,
    #[serde(default)]
    pub ua_custom: String,
    #[serde(default = "default_dns_preset")]
    pub dns_preset: String,
    #[serde(default)]
    pub custom_dns_url: String,
    #[serde(default = "default_true")]
    pub fake_ip_enabled: bool,
    #[serde(default = "default_tun_stack")]
    pub tun_stack: String,
    #[serde(default)]
    pub reject_insecure_tls: bool,
    #[serde(default = "default_true")]
    pub send_device_identity: bool,
    #[serde(default)]
    pub client_fingerprint: String,
    #[serde(default)]
    pub auto_fastest_enabled: bool,
    #[serde(default)]
    pub custom_rules: Vec<String>,
    #[serde(default)]
    pub adblock_enabled: bool,
    #[serde(default = "default_graphics_quality")]
    pub graphics_quality: String,
    #[serde(default = "default_perf_profile")]
    pub perf_profile: String,
    #[serde(default = "default_true")]
    pub use_mrs_rules: bool,
    #[serde(default)]
    pub kill_switch_enabled: bool,
    #[serde(default)]
    pub proxy_chains: Vec<ProxyChain>,
    #[serde(default = "default_ui_mode")]
    pub ui_mode: String,
    #[serde(default)]
    pub quic_disable_gso: bool,
    #[serde(default = "default_true")]
    pub smart_auto_fallback: bool,
}

fn default_ui_mode() -> String {
    "simple".to_string()
}

fn default_ua_preset() -> String {
    ua::UA_NATIVE_ID.to_string()
}

fn default_dns_preset() -> String {
    "yandex_doh".to_string()
}

fn default_tun_stack() -> String {
    "gvisor".to_string()
}

fn default_graphics_quality() -> String {
    "auto".to_string()
}

fn default_perf_profile() -> String {
    "balanced".to_string()
}

fn default_true() -> bool {
    true
}

fn default_saturation() -> u8 {
    105
}

fn default_speed() -> u8 {
    100
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            dark_mode: true,
            backdrop_preset: BackdropPreset::SpotifyWrapped,
            backdrop_intensity: 90,
            backdrop_hue_shift: 0,
            backdrop_saturation: 105,
            backdrop_speed: 100,
            backdrop_animated: true,
            connection_mode: ConnectionMode::SystemProxy,
            routing_mode: RoutingMode::AllExceptRu,
            selected_server_id: None,
            zapret_enabled: false,
            selected_zapret_preset: "auto-circular".to_string(),
            auto_connect_on_start: false,
            start_minimized: false,
            auto_start_with_windows: false,
            game_filter: true,
            favorite_server_ids: Vec::new(),
            seen_announcement_id: None,
            telegram_dpi_enabled: true,
            last_seen_version: None,
            ua_preset: default_ua_preset(),
            ua_custom: String::new(),
            dns_preset: default_dns_preset(),
            custom_dns_url: String::new(),
            fake_ip_enabled: true,
            tun_stack: default_tun_stack(),
            reject_insecure_tls: false,
            send_device_identity: true,
            client_fingerprint: String::new(),
            auto_fastest_enabled: false,
            custom_rules: Vec::new(),
            adblock_enabled: false,
            graphics_quality: default_graphics_quality(),
            perf_profile: default_perf_profile(),
            use_mrs_rules: true,
            kill_switch_enabled: false,
            proxy_chains: Vec::new(),
            ui_mode: default_ui_mode(),
            quic_disable_gso: false,
            smart_auto_fallback: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredConfig {
    pub schema_version: u32,
    pub settings: AppSettings,
    pub subscriptions: Vec<Subscription>,
    pub nodes: Vec<ServerNode>,
    pub migrated_legacy: bool,
}

impl Default for StoredConfig {
    fn default() -> Self {
        Self {
            schema_version: 2,
            settings: AppSettings::default(),
            subscriptions: Vec::new(),
            nodes: Vec::new(),
            migrated_legacy: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZapretPreset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub file_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyChain {
    pub id: String,
    pub name: String,
    pub entry_node_id: String,
    pub exit_node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionItem {
    pub id: String,
    pub host: String,
    pub destination_ip: String,
    pub port: String,
    pub network: String,
    pub process: String,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    pub start: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakAuditResult {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub stun_ips: Vec<String>,
    pub dns_leak_warning: bool,
    pub webrtc_risk: bool,
    pub has_leak: bool,
    pub summary: String,
    pub services: Vec<pulse::ServiceCheck>,
    pub checked_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTrafficRow {
    pub process_name: String,
    pub active_connections: usize,
    pub down_bytes: u64,
    pub up_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub source: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub tag: String,
    pub current_version: String,
    pub has_update: bool,
    pub release_url: String,
    pub asset_url: Option<String>,
    #[serde(default)]
    pub asset_sha256: Option<String>,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpdateState {
    #[default]
    Idle,
    Checking,
    UpToDate {
        version: String,
    },
    Downloading {
        tag: String,
        progress_pct: u8,
        downloaded: u64,
        total: u64,
    },
    Downloaded {
        tag: String,
        installer_path: String,
        notes: String,
        #[serde(default)]
        sha256: Option<String>,
    },
    Installing {
        tag: String,
    },
    Failed(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UiSnapshot {
    pub connection: ConnectionState,
    pub connected_since: Option<i64>,
    pub connected_server: Option<ServerNode>,
    pub is_admin: bool,
    pub zapret_running: bool,
    pub active_zapret_preset: Option<String>,
    pub settings: AppSettings,
    pub subscriptions: Vec<Subscription>,
    pub nodes: Vec<ServerNode>,
    pub zapret_presets: Vec<ZapretPreset>,
    pub testing_delays: bool,
    pub updating_subs: bool,
    pub download_bps: u64,
    pub upload_bps: u64,
    pub session_down: u64,
    pub session_up: u64,
    pub app_traffic: Vec<AppTrafficRow>,
    pub logs: Vec<LogEntry>,
    pub update_state: UpdateState,
    pub migration_notice: Option<String>,
    #[serde(default)]
    pub pulse: pulse::PulseState,
    #[serde(default)]
    pub connections: Vec<ConnectionItem>,
    #[serde(default)]
    pub leak_audit: Option<LeakAuditResult>,
    #[serde(default)]
    pub leak_audit_running: bool,
    #[serde(default)]
    pub helper_available: bool,
    #[serde(default)]
    pub last_backup_notice: Option<String>,
    #[serde(default)]
    pub smart_status: Option<String>,
    #[serde(default)]
    pub diagnostic_report: Option<String>,
    #[serde(default)]
    pub rules_updated_label: Option<String>,
}

impl ServerNode {
    /// Returns a slim clone stripped of credentials/raw configs for UI IPC.
    pub fn stripped_for_ui(&self) -> Self {
        let mut s = self.clone();
        s.credential.clear();
        s.raw_proxy_config = None;
        s.raw_uri = None;
        s.extra_params = None;
        s
    }
}

impl UiSnapshot {
    /// Produces a slim IPC payload stripping heavy/sensitive fields from server nodes.
    pub fn stripped_for_ui(&self) -> Self {
        let mut s = self.clone();
        s.connected_server = s.connected_server.as_ref().map(ServerNode::stripped_for_ui);
        s.nodes = s.nodes.iter().map(ServerNode::stripped_for_ui).collect();
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum UiAction {
    ConnectSelected,
    QuickConnect,
    Disconnect,
    RestartCore,
    SelectServer(String),
    ToggleFavoriteServer(String),
    DeleteServer(String),
    ImportTextOrUri(String),
    AddSubscription { name: String, url: String },
    RefreshSubscription(String),
    RefreshAllSubscriptions,
    DeleteSubscription(String),
    TestAllDelays,
    SetConnectionMode(ConnectionMode),
    SetRoutingMode(RoutingMode),
    SetDarkMode(bool),
    SetBackdropPreset(BackdropPreset),
    SetBackdropIntensity(u8),
    SetBackdropHueShift(i16),
    SetBackdropSaturation(u8),
    SetBackdropSpeed(u8),
    SetBackdropAnimated(bool),
    ResetBackdropTuning,
    SetUaMask { preset: String, custom: String },
    SetSubscriptionUa { id: String, preset: Option<String>, custom: String },
    SetDnsPreset(String),
    SetCustomDnsUrl(String),
    SetFakeIpEnabled(bool),
    SetTunStack(String),
    SetRejectInsecureTls(bool),
    SetSendDeviceIdentity(bool),
    SetClientFingerprint(String),
    SetAutoFastestEnabled(bool),
    SetCustomRules(Vec<String>),
    SetAdblockEnabled(bool),
    SetGraphicsQuality(String),
    SetPerfProfile(String),
    SetUseMrsRules(bool),
    SetKillSwitchEnabled(bool),
    SetUiMode(String),
    SetQuicDisableGso(bool),
    SetSmartAutoFallback(bool),
    RunAutoFix,
    BuildDiagnosticReport,
    ClearDiagnosticReport,
    AddProxyChain { name: String, entry_node_id: String, exit_node_id: String },
    DeleteProxyChain(String),
    CloseConnection(String),
    CloseAllConnections,
    RunLeakAudit,
    ExportBackup { path: String, passphrase: String },
    ImportBackup { path: String, passphrase: String },
    SetAutoConnect(bool),
    SetStartMinimized(bool),
    SetAutoStart(bool),
    SetGameFilter(bool),
    ToggleZapret(bool),
    SelectZapretPreset(String),
    SetTelegramDpiEnabled(bool),
    MarkAnnouncementRead(String),
    MarkVersionSeen(String),
    RunPulseBaseline { force_refresh: bool },
    RunPulseActive,
    CancelPulse,
    ResetPulse,
    ClearLogs,
    ResetSystemProxy,
    OpenDataDir,
    CheckUpdates,
    InstallDownloadedUpdate,
    RelaunchElevated,
    SetUiSleeping(bool),
    SystemPowerSuspend,
    SystemPowerResume,
    Shutdown,
}

/// Sanitizes legacy node name prefixes (`lumen-node-...` -> `relay-node-...`, case-insensitive).
pub fn normalize_node_name(raw: &str) -> String {
    let trimmed = raw.trim();
    const LEGACY_PREFIX: &str = "lumen-node-";
    if let Some(prefix) = trimmed.get(..LEGACY_PREFIX.len()) {
        if prefix.eq_ignore_ascii_case(LEGACY_PREFIX) {
            return format!("relay-node-{}", trimmed.get(LEGACY_PREFIX.len()..).unwrap_or(""));
        }
    }
    trimmed.to_string()
}

/// Cleans a node name for display and storage:
/// 1. Strips Unicode Regional Indicator Symbols (`\u{1F1E6}..=\u{1F1FF}`), Variation Selectors (`\u{FE0E}`, `\u{FE0F}`), and ZWJ.
/// 2. Normalizes legacy `lumen-node-` prefixes.
/// 3. Strips redundant leading ISO-2 country prefix (e.g. `SE-`, `FI-`, `[SE] `, `SE | `) when meaningful text follows.
pub fn clean_node_display_name(raw: &str, country_code: Option<&str>) -> String {
    let stripped_emoji: String = raw
        .chars()
        .filter(|&c| !('\u{1F1E6}'..='\u{1F1FF}').contains(&c) && c != '\u{FE0F}' && c != '\u{FE0E}' && c != '\u{200D}')
        .collect();

    let mut cur = normalize_node_name(stripped_emoji.trim());
    cur = cur
        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '|' | '•' | '/' | ':' | '-'))
        .trim()
        .to_string();

    const KNOWN_CODES: &[&str] = &[
        "SE", "FI", "DE", "NL", "US", "GB", "UK", "FR", "RU", "TR", "PL", "EE", "LV", "LT",
        "CH", "AT", "CZ", "JP", "SG", "CA", "KZ", "UA", "TH", "HK", "TW", "KR", "AU", "BR", "IT",
        "ES", "PT", "NO", "DK", "IE", "BG", "RO", "MD", "AM", "GE",
    ];

    let check_code = |candidate: &str, code: &str| -> Option<String> {
        let up = candidate.to_ascii_uppercase();
        if let Some(inner) = up.strip_prefix('[') {
            if inner
                .strip_prefix(code)
                .is_some_and(|after_code| after_code.starts_with(']'))
            {
                if let Some(rest_raw) = candidate.get(1 + code.len() + 1..) {
                    let rest = rest_raw
                        .trim_start_matches(|c: char| {
                            c.is_whitespace() || matches!(c, '-' | '_' | '|' | ':' | '•')
                        })
                        .trim();
                    if !rest.is_empty() {
                        return Some(rest.to_string());
                    }
                }
            }
        }
        if let Some(inner) = up.strip_prefix('(') {
            if inner
                .strip_prefix(code)
                .is_some_and(|after_code| after_code.starts_with(')'))
            {
                if let Some(rest_raw) = candidate.get(1 + code.len() + 1..) {
                    let rest = rest_raw
                        .trim_start_matches(|c: char| {
                            c.is_whitespace() || matches!(c, '-' | '_' | '|' | ':' | '•')
                        })
                        .trim();
                    if !rest.is_empty() {
                        return Some(rest.to_string());
                    }
                }
            }
        }
        if up.starts_with(code) {
            if let Some(after) = candidate.get(code.len()..) {
                if let Some(first_ch) = after.chars().next() {
                    if matches!(first_ch, '-' | '_' | ' ' | '|' | ':' | '•') {
                        let rest = after
                            .trim_start_matches(|c: char| {
                                c.is_whitespace() || matches!(c, '-' | '_' | '|' | ':' | '•')
                            })
                            .trim();
                        if !rest.is_empty() {
                            return Some(rest.to_string());
                        }
                    }
                }
            }
        }
        None
    };

    // Pass 1: explicit detected country code (e.g. `SE-` or `SE `), repeat up to twice for `SE SE-...`
    if let Some(cc) = country_code {
        let up_cc = cc.trim().to_ascii_uppercase();
        if up_cc.len() == 2 {
            for _ in 0..2 {
                if let Some(next) = check_code(&cur, &up_cc) {
                    cur = next;
                } else {
                    break;
                }
            }
        }
    }

    // Pass 2: any known ISO-2 country prefix (repeat once in case `S E SE-...` became `SE-...`)
    for _ in 0..2 {
        let mut changed = false;
        for &code in KNOWN_CODES {
            if let Some(next) = check_code(&cur, code) {
                cur = next;
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }

    let collapsed: String = cur.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        raw.trim().to_string()
    } else {
        collapsed
    }
}
