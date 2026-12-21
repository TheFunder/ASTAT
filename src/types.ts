export type ConnectionState =
  | "Disconnected"
  | "Connecting"
  | "Connected"
  | { Error: string };

export type ConnectionMode = "Local" | "SystemProxy" | "VpnTun";
export type RoutingMode = "AllExceptRu" | "RuBlocked" | "Global" | "OnlyRu";
export type DnsPreset = "yandex_doh" | "cloudflare" | "quad9" | "adguard" | "custom";
export type TunStack = "gvisor" | "system" | "mixed" | "mips";
export type ClientFingerprint = "" | "chrome" | "firefox" | "safari" | "random";
export type UaPreset = "native" | "flclash" | "happ" | "koala" | "kabosu" | "mihomo" | "custom";
export type GraphicsQuality = "auto" | "high" | "balanced" | "lite";
export type PerfProfile = "balanced" | "low_latency" | "throughput";

export interface ProxyChain {
  id: string;
  name: string;
  entry_node_id: string;
  exit_node_id: string;
}

export interface ConnectionItem {
  id: string;
  host: string;
  destination_ip: string;
  port: string;
  network: string;
  process: string;
  rule: string;
  rule_payload: string;
  chains: string[];
  download_bytes: number;
  upload_bytes: number;
  start: string;
}

export interface LeakAuditResult {
  ipv4: string | null;
  ipv6: string | null;
  stun_ips: string[];
  dns_leak_warning: boolean;
  webrtc_risk: boolean;
  has_leak: boolean;
  summary: string;
  services: ServiceCheck[];
  checked_at: number;
}
export type BackdropPreset =
  | "SpotifyWrapped"
  | "GraphiteCore"
  | "KernelMatrix"
  | "BiosMidnight"
  | "ThermalThrottling"
  | "CyberdeckCrt"
  | "SiliconFrost"
  | "AuroraTeal"
  | "VelvetSunset"
  | "OceanAbyss"
  | "MatchaMist"
  | "ChampagneGold";

export type Protocol =
  | "Vless"
  | "Hysteria2"
  | "Trojan"
  | "Shadowsocks"
  | "Tuic"
  | "WireGuard"
  | "Anytls"
  | "Socks5"
  | "Http";

export interface RealityParams {
  public_key: string;
  short_id: string;
  spider_x: string | null;
}

export interface ObfsParams {
  kind: string;
  password: string;
  min_packet_size: number | null;
  max_packet_size: number | null;
}

export interface TransportParams {
  network: string;
  path: string | null;
  host: string | null;
  mode: string | null;
  service_name: string | null;
}

export interface ServerNode {
  id: string;
  name: string;
  group: string;
  sub_id: string | null;
  country_code: string | null;
  protocol: Protocol;
  server: string;
  port: number;
  mport: string | null;
  credential: string;
  flow: string | null;
  tls: boolean;
  sni: string | null;
  alpn: string[];
  fingerprint: string | null;
  skip_cert_verify: boolean;
  pin_sha256: string | null;
  reality: RealityParams | null;
  obfs: ObfsParams | null;
  up_mbps: number | null;
  down_mbps: number | null;
  transport: TransportParams;
  cipher: string | null;
  raw_proxy_config?: unknown;
  extra_params?: Record<string, unknown> | null;
  delay_ms: number | null;
  raw_uri: string | null;
  insecure?: boolean;
}

export interface Subscription {
  id: string;
  name: string;
  url: string;
  updated_at: string | null;
  node_count: number;
  last_error: string | null;
  is_mikan_panel: boolean;
  mikan_conn: string | null;
  update_interval_hours: number | null;
  used_bytes: number | null;
  total_bytes: number | null;
  expire_ts: number | null;
  web_page_url: string | null;
  ua_preset?: string | null;
  ua_custom?: string | null;
}

export interface AppSettings {
  dark_mode: boolean;
  backdrop_preset: BackdropPreset;
  backdrop_intensity: number;
  backdrop_hue_shift: number;
  backdrop_saturation: number;
  backdrop_speed: number;
  backdrop_animated: boolean;
  connection_mode: ConnectionMode;
  routing_mode: RoutingMode;
  selected_server_id: string | null;
  zapret_enabled: boolean;
  selected_zapret_preset: string;
  auto_connect_on_start: boolean;
  start_minimized: boolean;
  auto_start_with_windows: boolean;
  game_filter: boolean;
  favorite_server_ids: string[];
  seen_announcement_id: string | null;
  telegram_dpi_enabled: boolean;
  last_seen_version: string | null;
  ua_preset: string;
  ua_custom: string;
  dns_preset: string;
  custom_dns_url: string;
  fake_ip_enabled: boolean;
  tun_stack: string;
  reject_insecure_tls: boolean;
  send_device_identity: boolean;
  client_fingerprint: string;
  auto_fastest_enabled: boolean;
  custom_rules: string[];
  adblock_enabled: boolean;
  graphics_quality: GraphicsQuality;
  perf_profile: PerfProfile;
  use_mrs_rules: boolean;
  kill_switch_enabled: boolean;
  proxy_chains: ProxyChain[];
  ui_mode?: "simple" | "advanced";
  quic_disable_gso?: boolean;
  smart_auto_fallback?: boolean;
}

export type PulseStage =
  | "Idle"
  | "RunningBaseline"
  | "RunningActive"
  | "Completed"
  | { Error: string };

export interface ServiceCheck {
  id: string;
  label: string;
  category: string;
  reachable: boolean;
  latency_ms: number | null;
  detail: string;
}

export interface PulseSample {
  timestamp_epoch: number;
  mode_label: string;
  country_code: string | null;
  isp: string | null;
  is_ru: boolean;
  ping_ms: number | null;
  jitter_ms: number | null;
  packet_loss_pct: number;
  download_mbps: number | null;
  upload_mbps: number | null;
  services: ServiceCheck[];
}

export interface PulseActionHint {
  id: string;
  label: string;
  action_kind: string;
}

export interface PulseVerdict {
  score: number;
  grade: string;
  headline: string;
  summary: string;
  speed_delta_pct: number | null;
  ping_delta_ms: number | null;
  unlocked_services: string[];
  ru_direct_ok: boolean;
  findings: string[];
  hints: PulseActionHint[];
  anonymized_report: string;
}

export interface PulseState {
  stage: PulseStage;
  progress_pct: number;
  current_step: string;
  baseline: PulseSample | null;
  active: PulseSample | null;
  verdict: PulseVerdict | null;
}

export interface ZapretPreset {
  id: string;
  name: string;
  description: string;
  file_path: string;
}

export interface AppTrafficRow {
  process_name: string;
  active_connections: number;
  down_bytes: number;
  up_bytes: number;
}

export type LogLevel = "Info" | "Warn" | "Error";

export interface LogEntry {
  timestamp: string;
  source: string;
  level: LogLevel;
  message: string;
}

export type UpdateState =
  | "Idle"
  | "Checking"
  | { UpToDate: { version: string } }
  | {
      Downloading: {
        tag: string;
        progress_pct: number;
        downloaded: number;
        total: number;
      };
    }
  | { Downloaded: { tag: string; installer_path: string; notes: string; sha256?: string | null } }
  | { Installing: { tag: string } }
  | { Failed: string };

export interface UiSnapshot {
  connection: ConnectionState;
  connected_since: number | null;
  connected_server: ServerNode | null;
  is_admin: boolean;
  zapret_running: boolean;
  active_zapret_preset: string | null;
  settings: AppSettings;
  subscriptions: Subscription[];
  nodes: ServerNode[];
  zapret_presets: ZapretPreset[];
  testing_delays: boolean;
  updating_subs: boolean;
  download_bps: number;
  upload_bps: number;
  session_down: number;
  session_up: number;
  app_traffic: AppTrafficRow[];
  logs: LogEntry[];
  update_state: UpdateState;
  migration_notice: string | null;
  pulse: PulseState;
  connections: ConnectionItem[];
  leak_audit: LeakAuditResult | null;
  leak_audit_running: boolean;
  helper_available: boolean;
  last_backup_notice: string | null;
  smart_status?: string | null;
  diagnostic_report?: string | null;
  rules_updated_label?: string | null;
}

export type Action =
  | "ConnectSelected"
  | "QuickConnect"
  | "Disconnect"
  | "RestartCore"
  | "RefreshAllSubscriptions"
  | "TestAllDelays"
  | "ClearLogs"
  | "ResetSystemProxy"
  | "OpenDataDir"
  | "CheckUpdates"
  | "InstallDownloadedUpdate"
  | "RelaunchElevated"
  | "Shutdown"
  | { SelectServer: string }
  | { ToggleFavoriteServer: string }
  | { DeleteServer: string }
  | { ImportTextOrUri: string }
  | { AddSubscription: { name: string; url: string } }
  | { RefreshSubscription: string }
  | { DeleteSubscription: string }
  | { SetConnectionMode: ConnectionMode }
  | { SetRoutingMode: RoutingMode }
  | { SetDarkMode: boolean }
  | { SetBackdropPreset: BackdropPreset }
  | { SetBackdropIntensity: number }
  | { SetBackdropHueShift: number }
  | { SetBackdropSaturation: number }
  | { SetBackdropSpeed: number }
  | { SetBackdropAnimated: boolean }
  | "ResetBackdropTuning"
  | { SetAutoConnect: boolean }
  | { SetStartMinimized: boolean }
  | { SetAutoStart: boolean }
  | { SetGameFilter: boolean }
  | { ToggleZapret: boolean }
  | { SelectZapretPreset: string }
  | { SetTelegramDpiEnabled: boolean }
  | { SetUaMask: { preset: string; custom: string } }
  | { SetSubscriptionUa: { id: string; preset: string | null; custom: string } }
  | { SetDnsPreset: string }
  | { SetCustomDnsUrl: string }
  | { SetFakeIpEnabled: boolean }
  | { SetTunStack: string }
  | { SetRejectInsecureTls: boolean }
  | { SetSendDeviceIdentity: boolean }
  | { SetClientFingerprint: string }
  | { SetAutoFastestEnabled: boolean }
  | { SetCustomRules: string[] }
  | { SetAdblockEnabled: boolean }
  | { SetGraphicsQuality: string }
  | { SetPerfProfile: string }
  | { SetUseMrsRules: boolean }
  | { SetKillSwitchEnabled: boolean }
  | { SetUiMode: "simple" | "advanced" }
  | { SetQuicDisableGso: boolean }
  | { SetSmartAutoFallback: boolean }
  | "RunAutoFix"
  | "BuildDiagnosticReport"
  | "ClearDiagnosticReport"
  | { AddProxyChain: { name: string; entry_node_id: string; exit_node_id: string } }
  | { DeleteProxyChain: string }
  | { CloseConnection: string }
  | "CloseAllConnections"
  | "RunLeakAudit"
  | { ExportBackup: { path: string; passphrase: string } }
  | { ImportBackup: { path: string; passphrase: string } }
  | { MarkAnnouncementRead: string }
  | { MarkVersionSeen: string }
  | { RunPulseBaseline: { force_refresh: boolean } }
  | "RunPulseActive"
  | "CancelPulse"
  | "ResetPulse";

export interface AppMeta {
  displayName: string;
  version: string;
  dataDir: string;
  mixedProxyPort: number;
  clashApiAddr: string;
  githubRepo: string;
}

export type Tab =
  | "home"
  | "servers"
  | "connections"
  | "zapret"
  | "traffic"
  | "logs"
  | "updates"
  | "settings";

export const BACKDROP_PRESETS: Array<{ id: BackdropPreset; label: string }> = [
  { id: "SpotifyWrapped", label: "Солнечный янтарь" },
  { id: "SiliconFrost", label: "Ледяной астат" },
  { id: "BiosMidnight", label: "Полночный сапфир" },
  { id: "KernelMatrix", label: "Изумрудный нефрит" },
  { id: "ThermalThrottling", label: "Гранат и медь" },
  { id: "CyberdeckCrt", label: "Аметист и роза" },
  { id: "GraphiteCore", label: "Титан и жемчуг" },
  { id: "AuroraTeal", label: "Северное сияние" },
  { id: "VelvetSunset", label: "Бархатный закат" },
  { id: "OceanAbyss", label: "Глубокий океан" },
  { id: "MatchaMist", label: "Нефритовый туман" },
  { id: "ChampagneGold", label: "Тёплый шёлк" },
];

export const CONNECTION_MODES: Array<{ id: ConnectionMode; label: string }> = [
  { id: "Local", label: "Local" },
  { id: "SystemProxy", label: "System proxy" },
  { id: "VpnTun", label: "TUN Mode" },
];

export const ROUTING_MODES: Array<{ id: RoutingMode; label: string }> = [
  { id: "AllExceptRu", label: "Всё кроме РФ" },
  { id: "RuBlocked", label: "Только заблокированное" },
  { id: "Global", label: "Глобальный" },
  { id: "OnlyRu", label: "Только РФ" },
];

export const DNS_PRESETS: Array<{ id: DnsPreset; label: string; desc: string }> = [
  { id: "yandex_doh", label: "Яндекс DoH", desc: "common.dot.dns.yandex.net" },
  { id: "cloudflare", label: "Cloudflare DoH", desc: "1.1.1.1" },
  { id: "quad9", label: "Quad9 DoH", desc: "dns.quad9.net" },
  { id: "adguard", label: "AdGuard DoH", desc: "dns.adguard-dns.com" },
  { id: "custom", label: "Свой DoH URL", desc: "https://..." },
];

export const TUN_STACKS: Array<{ id: TunStack; label: string }> = [
  { id: "gvisor", label: "gVisor" },
  { id: "system", label: "System" },
  { id: "mixed", label: "Mixed" },
  { id: "mips", label: "MIPS" },
];

export const CLIENT_FINGERPRINTS: Array<{ id: ClientFingerprint; label: string }> = [
  { id: "", label: "По умолчанию" },
  { id: "chrome", label: "Chrome" },
  { id: "firefox", label: "Firefox" },
  { id: "safari", label: "Safari" },
  { id: "random", label: "Случайный" },
];

export const UA_PRESETS: Array<{ id: UaPreset; label: string }> = [
  { id: "native", label: "ASTAT (родной)" },
  { id: "flclash", label: "FlClash" },
  { id: "happ", label: "Happ" },
  { id: "koala", label: "Koala Clash" },
  { id: "kabosu", label: "Kabosu" },
  { id: "mihomo", label: "Mihomo" },
  { id: "custom", label: "Свой" },
];

export const GRAPHICS_QUALITIES: Array<{ id: GraphicsQuality; label: string }> = [
  { id: "auto", label: "Авто" },
  { id: "high", label: "Высокое" },
  { id: "balanced", label: "Баланс" },
  { id: "lite", label: "Лайт" },
];

export const PERF_PROFILES: Array<{ id: PerfProfile; label: string; desc: string }> = [
  { id: "balanced", label: "Баланс", desc: "MTU 1420 · оптимальная стабильность" },
  { id: "low_latency", label: "Низкая задержка", desc: "System stack · быстрый отклик для игр" },
  { id: "throughput", label: "Макс. скорость", desc: "MTU 9000 + GSO · высокий поток" },
];
