import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  Action,
  AppMeta,
  AppSettings,
  ConnectionMode,
  MinigameRecords,
  RoutingMode,
  ServerNode,
  UiSnapshot,
} from "../types";

export const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export const DEFAULT_META: AppMeta = {
  displayName: "ASTAT",
  elementSymbol: "85 At",
  version: "3.0.0",
  dataDir: "%APPDATA%\\RemontyashConnect",
  mixedProxyPort: 17890,
  clashApiAddr: "127.0.0.1:19090",
  githubRepo: "TheFunder/Remontyash-Relay",
};

const DEMO_NODES: ServerNode[] = [
  demoNode("se-stockholm", "Stockholm Prime", "SE", "Lumen", "Vless", "se1.relay.example", 443, 34, true, true),
  demoNode("fi-helsinki", "Helsinki Edge", "FI", "Lumen", "Hysteria2", "fi2.relay.example", 8443, 41, false, false),
  demoNode("de-frankfurt", "Frankfurt Core", "DE", "Lumen", "Vless", "de3.relay.example", 443, 58, true, true),
  demoNode("nl-amsterdam", "Amsterdam Mesh", "NL", "Lumen", "Trojan", "nl1.relay.example", 443, 63, true, false),
  demoNode("jp-tokyo", "Tokyo Drift", "JP", "Mikan", "Hysteria2", "jp4.relay.example", 2096, 148, false, false),
  demoNode("kz-almaty", "Almaty Relay", "KZ", "Mikan", "Shadowsocks", "kz2.relay.example", 8388, 96, false, false),
];

function demoNode(
  id: string,
  name: string,
  country: string,
  group: string,
  protocol: ServerNode["protocol"],
  server: string,
  port: number,
  delay: number,
  reality: boolean,
  tls: boolean,
): ServerNode {
  return {
    id,
    name,
    group,
    sub_id: group === "Mikan" ? "sub-mikan" : "sub-lumen",
    country_code: country,
    protocol,
    server,
    port,
    mport: null,
    credential: "demo",
    flow: null,
    tls,
    sni: reality ? "cdn.relay.example" : null,
    alpn: [],
    fingerprint: null,
    skip_cert_verify: false,
    pin_sha256: null,
    reality: reality
      ? { public_key: "demo-public-key", short_id: "abcd1234", spider_x: null }
      : null,
    obfs:
      protocol === "Hysteria2"
        ? { kind: "gecko", password: "demo", min_packet_size: null, max_packet_size: null }
        : null,
    up_mbps: null,
    down_mbps: null,
    transport: { network: "tcp", path: null, host: null, mode: null, service_name: null },
    cipher: protocol === "Shadowsocks" ? "chacha20-ietf-poly1305" : null,
    raw_proxy_config: undefined,
    extra_params: null,
    delay_ms: delay,
    raw_uri: null,
  };
}

const DEFAULT_SETTINGS: AppSettings = {
  dark_mode: true,
  backdrop_preset: "SpotifyWrapped",
  backdrop_intensity: 85,
  backdrop_animated: true,
  connection_mode: "SystemProxy",
  routing_mode: "AllExceptRu",
  selected_server_id: "se-stockholm",
  zapret_enabled: false,
  selected_zapret_preset: "general",
  auto_connect_on_start: false,
  start_minimized: false,
  auto_start_with_windows: false,
  game_filter: true,
  favorite_server_ids: ["de-frankfurt"],
  seen_announcement_id: null,
  show_mascot: true,
  snow_enabled: true,
  rgb_accent_enabled: true,
  telegram_dpi_enabled: true,
  last_seen_version: null,
};

let demoSnapshot: UiSnapshot = {
  connection: "Disconnected",
  connected_since: null,
  connected_server: null,
  is_admin: true,
  zapret_running: false,
  active_zapret_preset: null,
  settings: { ...DEFAULT_SETTINGS },
  subscriptions: [
    {
      id: "sub-lumen",
      name: "Lumen — TheFunder",
      url: "https://sub.example/lumen",
      updated_at: "сегодня, 14:02",
      node_count: 4,
      last_error: null,
      is_mikan_panel: false,
      mikan_conn: null,
      update_interval_hours: 12,
      used_bytes: 12_400_000_000,
      total_bytes: 200_000_000_000,
      expire_ts: null,
      web_page_url: null,
    },
    {
      id: "sub-mikan",
      name: "Mikan — Air",
      url: "https://sub.example/mikan",
      updated_at: "вчера, 21:39",
      node_count: 2,
      last_error: null,
      is_mikan_panel: true,
      mikan_conn: "8",
      update_interval_hours: 24,
      used_bytes: 2_100_000_000,
      total_bytes: 100_000_000_000,
      expire_ts: null,
      web_page_url: null,
    },
  ],
  nodes: DEMO_NODES,
  zapret_presets: [
    { id: "general", name: "General ALT", description: "Универсальная стратегия для Discord и YouTube", file_path: "zapret/general.bat" },
    { id: "general-safe", name: "General Safe", description: "Бережный режим для нестабильных провайдеров", file_path: "zapret/general-safe.bat" },
    { id: "general-fake", name: "General Fake", description: "Fake TLS + split для агрессивного DPI", file_path: "zapret/general-fake.bat" },
    { id: "general-simple", name: "General Simple", description: "Минимальный набор без фрагментации", file_path: "zapret/general-simple.bat" },
  ],
  testing_delays: false,
  updating_subs: false,
  download_bps: 0,
  upload_bps: 0,
  session_down: 0,
  session_up: 0,
  app_traffic: [],
  logs: [
    { timestamp: "14:02:11", source: "core", level: "Info", message: "Citrus core v1.0.0-beta.4 готов к запуску" },
    { timestamp: "14:02:12", source: "subs", level: "Info", message: "Подписки синхронизированы: 2 шт., 6 узлов" },
    { timestamp: "14:02:13", source: "ui", level: "Info", message: "Интерфейс ASTAT (85 At) инициализирован" },
  ],
  update_state: "Idle",
  migration_notice: null,
  pulse: {
    stage: "Idle",
    progress_pct: 0,
    current_step: "",
    baseline: null,
    active: null,
    verdict: null,
  },
};

let demoTimer: ReturnType<typeof setInterval> | null = null;
let demoTick = 0;
let demoToggle: ReturnType<typeof setTimeout> | null = null;

function emitDemo(cb: (s: UiSnapshot) => void) {
  cb({ ...demoSnapshot, settings: { ...demoSnapshot.settings } });
}

export function sanitizeError(err: unknown): string {
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message;
  return String(err);
}

export async function getSnapshot(): Promise<UiSnapshot> {
  if (!isTauri) return demoSnapshot;
  return invoke<UiSnapshot>("get_snapshot");
}

export async function getAppMeta(): Promise<AppMeta> {
  if (!isTauri) return DEFAULT_META;
  return invoke<AppMeta>("get_app_meta");
}

export async function sendAction(action: Action): Promise<void> {
  if (!isTauri) {
    applyDemoAction(action);
    return;
  }
  await invoke("core_send_action", { action });
}

export async function listenSnapshots(cb: (snap: UiSnapshot) => void): Promise<UnlistenFn> {
  if (!isTauri) {
    const timer = window.setInterval(() => {
      demoTick += 1;
      if (demoSnapshot.connection === "Connected") {
        const wave = 0.6 + 0.4 * Math.sin(demoTick / 3);
        demoSnapshot.download_bps = Math.round((2_400_000 + 1_600_000 * wave) * (0.85 + 0.15 * Math.sin(demoTick / 1.7)));
        demoSnapshot.upload_bps = Math.round(340_000 + 160_000 * (0.5 + 0.5 * Math.cos(demoTick / 4)));
        demoSnapshot.session_down += Math.round(demoSnapshot.download_bps / 4);
        demoSnapshot.session_up += Math.round(demoSnapshot.upload_bps / 4);
        if (demoTick % 4 === 0) {
          demoSnapshot.app_traffic = [
            { process_name: "chrome.exe", active_connections: 18 + (demoTick % 5), down_bytes: 182_000_000 + demoTick * 240_000, up_bytes: 24_000_000 + demoTick * 31_000 },
            { process_name: "Discord.exe", active_connections: 6, down_bytes: 84_000_000 + demoTick * 90_000, up_bytes: 31_000_000 + demoTick * 22_000 },
            { process_name: "Telegram.exe", active_connections: 9, down_bytes: 63_000_000 + demoTick * 75_000, up_bytes: 17_000_000 + demoTick * 14_000 },
            { process_name: "cs2.exe", active_connections: 4, down_bytes: 41_000_000 + demoTick * 120_000, up_bytes: 9_000_000 + demoTick * 8_000 },
          ];
        }
      }
      emitDemo(cb);
    }, 1000);
    demoTimer = timer;
    emitDemo(cb);
    return () => {
      window.clearInterval(timer);
      if (demoTimer === timer) demoTimer = null;
    };
  }
  return listen<UiSnapshot>("core://snapshot", (event) => cb(event.payload));
}

function setDemoSetting<K extends keyof AppSettings>(key: K, value: AppSettings[K]) {
  demoSnapshot = { ...demoSnapshot, settings: { ...demoSnapshot.settings, [key]: value } };
}

function applyDemoAction(action: Action) {
  if (typeof action === "string") {
    switch (action) {
      case "ConnectSelected":
      case "QuickConnect": {
        if (demoSnapshot.connection === "Connected" || demoSnapshot.connection === "Connecting") {
          demoSnapshot = {
            ...demoSnapshot,
            connection: "Disconnected",
            connected_since: null,
            connected_server: null,
            download_bps: 0,
            upload_bps: 0,
          };
        } else {
          demoSnapshot = { ...demoSnapshot, connection: "Connecting" };
          if (demoToggle) window.clearTimeout(demoToggle);
          demoToggle = window.setTimeout(() => {
            const node =
              demoSnapshot.nodes.find((n) => n.id === demoSnapshot.settings.selected_server_id) ??
              demoSnapshot.nodes[0];
            demoSnapshot = {
              ...demoSnapshot,
              connection: "Connected",
              connected_since: Math.floor(Date.now() / 1000),
              connected_server: node,
            };
          }, 1300);
        }
        break;
      }
      case "Disconnect":
        demoSnapshot = {
          ...demoSnapshot,
          connection: "Disconnected",
          connected_since: null,
          connected_server: null,
          download_bps: 0,
          upload_bps: 0,
        };
        break;
      case "TestAllDelays":
        demoSnapshot = { ...demoSnapshot, testing_delays: true };
        window.setTimeout(() => {
          demoSnapshot = {
            ...demoSnapshot,
            testing_delays: false,
            nodes: demoSnapshot.nodes.map((n) => ({
              ...n,
              delay_ms: Math.max(18, Math.round((n.delay_ms ?? 60) + (Math.random() * 18 - 9))),
            })),
          };
        }, 900);
        break;
      case "RefreshAllSubscriptions":
        demoSnapshot = { ...demoSnapshot, updating_subs: true };
        window.setTimeout(() => {
          demoSnapshot = {
            ...demoSnapshot,
            updating_subs: false,
            subscriptions: demoSnapshot.subscriptions.map((s) => ({ ...s, updated_at: "только что" })),
          };
        }, 1100);
        break;
      case "ClearLogs":
        demoSnapshot = { ...demoSnapshot, logs: [] };
        break;
      case "CheckUpdates":
        demoSnapshot = { ...demoSnapshot, update_state: "Checking" };
        window.setTimeout(() => {
          demoSnapshot = { ...demoSnapshot, update_state: { UpToDate: { version: "2.1.0" } } };
        }, 900);
        break;
      default:
        break;
    }
    emitDemoSnapshot();
    return;
  }

  if ("SelectServer" in action) {
    setDemoSetting("selected_server_id", action.SelectServer);
  } else if ("ToggleFavoriteServer" in action) {
    const id = action.ToggleFavoriteServer;
    const favs = demoSnapshot.settings.favorite_server_ids;
    setDemoSetting(
      "favorite_server_ids",
      favs.includes(id) ? favs.filter((x) => x !== id) : [...favs, id],
    );
  } else if ("DeleteServer" in action) {
    demoSnapshot = { ...demoSnapshot, nodes: demoSnapshot.nodes.filter((n) => n.id !== action.DeleteServer) };
  } else if ("SetConnectionMode" in action) {
    setDemoSetting("connection_mode", action.SetConnectionMode as ConnectionMode);
  } else if ("SetRoutingMode" in action) {
    setDemoSetting("routing_mode", action.SetRoutingMode as RoutingMode);
  } else if ("SetDarkMode" in action) {
    setDemoSetting("dark_mode", action.SetDarkMode);
  } else if ("SetBackdropPreset" in action) {
    setDemoSetting("backdrop_preset", action.SetBackdropPreset);
  } else if ("SetBackdropIntensity" in action) {
    setDemoSetting("backdrop_intensity", action.SetBackdropIntensity);
  } else if ("SetBackdropAnimated" in action) {
    setDemoSetting("backdrop_animated", action.SetBackdropAnimated);
  } else if ("SetShowMascot" in action) {
    setDemoSetting("show_mascot", action.SetShowMascot);
  } else if ("SetSnowEnabled" in action) {
    setDemoSetting("snow_enabled", action.SetSnowEnabled);
  } else if ("SetAutoConnect" in action) {
    setDemoSetting("auto_connect_on_start", action.SetAutoConnect);
  } else if ("SetStartMinimized" in action) {
    setDemoSetting("start_minimized", action.SetStartMinimized);
  } else if ("SetAutoStart" in action) {
    setDemoSetting("auto_start_with_windows", action.SetAutoStart);
  } else if ("SetGameFilter" in action) {
    setDemoSetting("game_filter", action.SetGameFilter);
  } else if ("ToggleZapret" in action) {
    setDemoSetting("zapret_enabled", action.ToggleZapret);
    demoSnapshot = {
      ...demoSnapshot,
      zapret_running: action.ToggleZapret,
      active_zapret_preset: action.ToggleZapret ? demoSnapshot.settings.selected_zapret_preset : null,
    };
  } else if ("SelectZapretPreset" in action) {
    setDemoSetting("selected_zapret_preset", action.SelectZapretPreset);
  } else if ("MarkAnnouncementRead" in action) {
    setDemoSetting("seen_announcement_id", action.MarkAnnouncementRead);
  } else if ("MarkVersionSeen" in action) {
    setDemoSetting("last_seen_version", action.MarkVersionSeen);
    setDemoSetting("seen_announcement_id", `v${action.MarkVersionSeen}`);
  } else if ("SetRgbAccentEnabled" in action) {
    setDemoSetting("rgb_accent_enabled", action.SetRgbAccentEnabled);
  } else if ("SetTelegramDpiEnabled" in action) {
    setDemoSetting("telegram_dpi_enabled", action.SetTelegramDpiEnabled);
  } else if ("AddSubscription" in action) {
    const sub = action.AddSubscription;
    if (sub.url.trim()) {
      demoSnapshot = {
        ...demoSnapshot,
        subscriptions: [
          ...demoSnapshot.subscriptions,
          {
            id: `sub-${Date.now()}`,
            name: sub.name.trim() || "Новая подписка",
            url: sub.url,
            updated_at: "только что",
            node_count: 0,
            last_error: null,
            is_mikan_panel: false,
            mikan_conn: null,
            update_interval_hours: 24,
            used_bytes: null,
            total_bytes: null,
            expire_ts: null,
            web_page_url: null,
          },
        ],
      };
    }
  } else if ("DeleteSubscription" in action) {
    demoSnapshot = {
      ...demoSnapshot,
      subscriptions: demoSnapshot.subscriptions.filter((s) => s.id !== action.DeleteSubscription),
    };
  } else if ("RefreshSubscription" in action) {
    demoSnapshot = {
      ...demoSnapshot,
      subscriptions: demoSnapshot.subscriptions.map((s) =>
        s.id === action.RefreshSubscription ? { ...s, updated_at: "только что" } : s,
      ),
    };
  } else if ("ImportTextOrUri" in action) {
    demoSnapshot = {
      ...demoSnapshot,
      logs: [
        ...demoSnapshot.logs,
        { timestamp: "сейчас", source: "import", level: "Info", message: `Импортирован узел: ${action.ImportTextOrUri.slice(0, 28)}…` },
      ],
    };
  }
  emitDemoSnapshot();
}

function emitDemoSnapshot() {
  // The interval subscription will pick up the mutated snapshot on its next tick.
  // Immediate UI feedback is handled by the React action handlers' optimistic state.
}

export async function loadMinigameRecords(): Promise<MinigameRecords> {
  if (!isTauri) {
    try {
      const raw = localStorage.getItem("rc-minigames");
      if (raw) return JSON.parse(raw) as MinigameRecords;
    } catch {
      /* ignore */
    }
    return { block_blast_best: 0, snake_best: 0 };
  }
  return invoke<MinigameRecords>("load_minigame_records_cmd");
}

export async function saveMinigameRecords(records: MinigameRecords): Promise<void> {
  if (!isTauri) {
    try {
      localStorage.setItem("rc-minigames", JSON.stringify(records));
    } catch {
      /* ignore */
    }
    return;
  }
  await invoke("save_minigame_records_cmd", { records });
}

export async function windowMinimize(): Promise<void> {
  if (isTauri) await invoke("win_minimize");
}

export async function windowToggleMaximize(): Promise<void> {
  if (isTauri) await invoke("win_toggle_maximize");
}

export async function windowHide(): Promise<void> {
  if (isTauri) await invoke("win_hide");
}

export async function windowStartDrag(): Promise<void> {
  if (isTauri) await invoke("win_start_drag");
}

export async function windowStartResize(direction: string): Promise<void> {
  if (isTauri) await invoke("win_start_resize", { direction });
}

export async function windowIsMaximized(): Promise<boolean> {
  if (!isTauri) return false;
  return invoke<boolean>("win_is_maximized");
}

export async function windowIsMinimized(): Promise<boolean> {
  if (!isTauri) return document.hidden;
  return invoke<boolean>("win_is_minimized");
}

export async function windowIsVisible(): Promise<boolean> {
  if (!isTauri) return !document.hidden;
  return invoke<boolean>("win_is_visible");
}

export async function refreshWindowEffect(dark: boolean): Promise<void> {
  if (isTauri) await invoke("refresh_window_effect", { dark });
}
