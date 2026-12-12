import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Action, AppMeta, MinigameRecords, Tab, UiSnapshot, UpdateState } from "./types";
import {
  DEFAULT_META,
  getAppMeta,
  getSnapshot,
  listenSnapshots,
  loadMinigameRecords,
  refreshWindowEffect,
  sanitizeError,
  saveMinigameRecords,
  sendAction,
  windowIsMinimized,
  windowIsVisible,
  windowStartResize,
} from "./lib/api";
import { Backdrop } from "./components/Backdrop";
import { Snow } from "./components/Snow";
import { Sidebar } from "./components/Sidebar";
import { Titlebar } from "./components/Titlebar";
import { MinigamesModal } from "./components/Minigames";
import { OnboardingModal } from "./components/OnboardingModal";
import { PulseModal } from "./components/PulseModal";
import {
  ANNOUNCEMENT,
  AnnouncementModal,
  UpdateInstallingModal,
  UpdateReadyModal,
} from "./components/Modals";
import { HomePage } from "./pages/Home";
import { ServersPage } from "./pages/Servers";
import { ZapretPage } from "./pages/Zapret";
import { TrafficPage } from "./pages/Traffic";
import { LogsPage } from "./pages/Logs";
import { UpdatesPage } from "./pages/Updates";
import { SettingsPage } from "./pages/Settings";

const RESIZE_EDGES: Array<[string, string]> = [
  ["n", "resize-n"],
  ["s", "resize-s"],
  ["e", "resize-e"],
  ["w", "resize-w"],
  ["ne", "resize-ne"],
  ["nw", "resize-nw"],
  ["se", "resize-se"],
  ["sw", "resize-sw"],
];

const RESIZE_DIRECTIONS: Record<string, string> = {
  n: "North",
  s: "South",
  e: "East",
  w: "West",
  ne: "NorthEast",
  nw: "NorthWest",
  se: "SouthEast",
  sw: "SouthWest",
};

const PLAYABLE_GAMES = ["blast", "snake", "calc"] as const;

function isVersionBefore(version: string, target: string): boolean {
  const parse = (raw: string) =>
    raw
      .trim()
      .replace(/^v/i, "")
      .split("-")[0]
      .split(".")
      .map((s) => Number.parseInt(s, 10) || 0);
  const a = parse(version);
  const b = parse(target);
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    if (x < y) return true;
    if (x > y) return false;
  }
  return false;
}

function useRenderPause(): boolean {
  const [paused, setPaused] = useState(() => document.hidden);
  useEffect(() => {
    let alive = true;
    let traySleeping = false;
    let unlistenTray: (() => void) | null = null;

    const applySleep = (sleeping: boolean) => {
      document.documentElement.classList.toggle("tray-sleeping", sleeping);
      if (alive) setPaused(sleeping);
    };

    const update = async () => {
      if (traySleeping || document.hidden) {
        applySleep(true);
        return;
      }
      const [visible, minimized] = await Promise.all([
        windowIsVisible().catch(() => true),
        windowIsMinimized().catch(() => false),
      ]);
      applySleep(!visible || minimized);
    };

    const onVisibility = () => {
      if (document.hidden) {
        applySleep(true);
      } else {
        void update();
      }
    };

    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("focus", onVisibility);
    void update();

    if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
      import("@tauri-apps/api/event")
        .then(({ listen }) =>
          listen<boolean>("app://tray-sleep", (event) => {
            traySleeping = Boolean(event.payload);
            applySleep(traySleeping || document.hidden);
          }),
        )
        .then((unlisten) => {
          if (alive) {
            unlistenTray = unlisten;
          } else {
            unlisten();
          }
        })
        .catch(() => {});
    }

    return () => {
      alive = false;
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("focus", onVisibility);
      if (unlistenTray) unlistenTray();
    };
  }, []);
  return paused;
}

export default function App() {
  const [snapshot, setSnapshot] = useState<UiSnapshot | null>(null);
  const [meta, setMeta] = useState<AppMeta>(DEFAULT_META);
  const [tab, setTab] = useState<Tab>("home");
  const [error, setError] = useState<string | null>(null);
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const [announcementOpen, setAnnouncementOpen] = useState(false);
  const [pulseOpen, setPulseOpen] = useState(false);
  const [records, setRecords] = useState<MinigameRecords>({ block_blast_best: 0, snake_best: 0 });
  const [launcherOpen, setLauncherOpen] = useState(false);
  const [game, setGame] = useState<(typeof PLAYABLE_GAMES)[number] | null>(null);
  const [snowReset, setSnowReset] = useState(0);
  const [dismissedUpdate, setDismissedUpdate] = useState<string | null>(null);
  const [tabKey, setTabKey] = useState(0);
  const paused = useRenderPause();
  const recordsLoaded = useRef(false);
  const lastDark = useRef<boolean | null>(null);
  const versionModalChecked = useRef(false);

  const act = useCallback((action: Action) => {
    void sendAction(action).catch((err) => {
      console.error("core action failed", action, err);
      setError(sanitizeError(err));
    });
  }, []);

  useEffect(() => {
    let alive = true;
    let unlisten: (() => void) | null = null;
    (async () => {
      try {
        const [initial, appMeta] = await Promise.all([getSnapshot(), getAppMeta()]);
        if (!alive) return;
        setSnapshot(initial);
        setMeta(appMeta);
        if (!versionModalChecked.current) {
          versionModalChecked.current = true;
          const seenVer = initial.settings.last_seen_version;
          if (seenVer === null) {
            setOnboardingOpen(true);
          } else if (isVersionBefore(seenVer, "3.0.0")) {
            setAnnouncementOpen(true);
          }
        }
        const stop = await listenSnapshots((next) => {
          if (alive) setSnapshot(next);
        });
        if (!alive) {
          stop();
        } else {
          unlisten = stop;
        }
      } catch (err) {
        if (alive) setError(sanitizeError(err));
      }
    })();
    return () => {
      alive = false;
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    if (recordsLoaded.current) return;
    recordsLoaded.current = true;
    void loadMinigameRecords()
      .then((loaded) => setRecords(loaded))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!snapshot) return;
    const dark = snapshot.settings.dark_mode;
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    document.documentElement.dataset.rgb = snapshot.settings.rgb_accent_enabled ? "on" : "off";
    document.documentElement.style.colorScheme = dark ? "dark" : "light";
    if (lastDark.current !== dark) {
      lastDark.current = dark;
      void refreshWindowEffect(dark).catch(() => undefined);
    }
  }, [snapshot]);

  useEffect(() => {
    if (!snapshot) return;
    const seen = snapshot.settings.last_seen_version;
    if (seen && !isVersionBefore(seen, "3.0.0")) {
      setOnboardingOpen(false);
      setAnnouncementOpen(false);
    }
  }, [snapshot]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const typing =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable);
      if (typing || event.key !== "Escape") return;
      if (game) setGame(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [game]);

  const navigate = useCallback((next: Tab) => {
    setTab((prev) => {
      if (prev !== next) setTabKey((k) => k + 1);
      return next;
    });
  }, []);

  const updateRecords = useCallback((next: MinigameRecords) => {
    setRecords(next);
    void saveMinigameRecords(next).catch(() => undefined);
  }, []);

  const closeAnnouncement = useCallback(() => {
    setAnnouncementOpen(false);
    act({ MarkVersionSeen: "3.0.0" });
  }, [act]);

  const closeOnboarding = useCallback(() => {
    setOnboardingOpen(false);
    act({ MarkVersionSeen: "3.0.0" });
  }, [act]);

  const startLocalModeFromOnboarding = useCallback(() => {
    act({ SetTelegramDpiEnabled: true });
    act({ ToggleZapret: true });
  }, [act]);

  const launchPulseFromOnboarding = useCallback(() => {
    setOnboardingOpen(false);
    act({ MarkVersionSeen: "3.0.0" });
    setPulseOpen(true);
    act({ RunPulseFull: { force_refresh: true } });
  }, [act]);

  const clearSnow = useCallback(() => {
    setSnowReset((v) => v + 1);
  }, []);

  const unreadAnnouncement = snapshot
    ? snapshot.settings.last_seen_version === null ||
      isVersionBefore(snapshot.settings.last_seen_version, "3.0.0") ||
      snapshot.settings.seen_announcement_id !== ANNOUNCEMENT.id
    : false;

  const downloaded = useMemo(() => {
    if (!snapshot) return null;
    const state = snapshot.update_state;
    if (typeof state === "object" && "Downloaded" in state) return state;
    return null;
  }, [snapshot]);

  const installing = useMemo(() => {
    if (!snapshot) return null;
    const state = snapshot.update_state;
    if (typeof state === "object" && "Installing" in state) return state;
    return null;
  }, [snapshot]);

  useEffect(() => {
    if (!downloaded) return;
    if (dismissedUpdate !== downloaded.Downloaded.tag) {
      setDismissedUpdate(null);
    }
  }, [downloaded, dismissedUpdate]);

  if (!snapshot) {
    return (
      <div className="app-root grid place-items-center">
        {!paused ? (
          <Backdrop
            dark
            preset="SpotifyWrapped"
            intensity={85}
            animated
            connection="Disconnected"
            paused={paused}
          />
        ) : null}
        <div className="relative z-20 flex flex-col items-center gap-3">
          <div className="w-12 h-12 rounded-[14px] grid place-items-center" style={{ background: "var(--logo-tile)" }}>
            <span className="font-display text-[17px]">At</span>
          </div>
          <div className="font-mono text-[11.5px]" style={{ color: "var(--text-muted)" }}>
            Запуск ядра ASTAT…
          </div>
        </div>
      </div>
    );
  }

  const settings = snapshot.settings;

  const page = (() => {
    switch (tab) {
      case "home":
        return (
          <HomePage
            snapshot={snapshot}
            meta={meta}
            act={act}
            navigate={navigate}
            records={records}
            onRecords={updateRecords}
            launcherOpen={launcherOpen}
            onLauncherToggle={setLauncherOpen}
            onOpenGame={(g) => setGame(g)}
            onOpenPulse={() => setPulseOpen(true)}
            paused={paused}
          />
        );
      case "servers":
        return <ServersPage snapshot={snapshot} meta={meta} act={act} navigate={navigate} />;
      case "zapret":
        return <ZapretPage snapshot={snapshot} meta={meta} act={act} navigate={navigate} />;
      case "traffic":
        return <TrafficPage snapshot={snapshot} meta={meta} act={act} navigate={navigate} paused={paused} />;
      case "logs":
        return <LogsPage snapshot={snapshot} meta={meta} act={act} navigate={navigate} />;
      case "updates":
        return <UpdatesPage snapshot={snapshot} meta={meta} act={act} navigate={navigate} />;
      case "settings":
        return (
          <SettingsPage
            snapshot={snapshot}
            meta={meta}
            act={act}
            navigate={navigate}
            onClearSnow={clearSnow}
            onOpenPulse={() => setPulseOpen(true)}
          />
        );
      default:
        return null;
    }
  })();

  return (
    <div className="app-root">
      {!paused ? (
        <Backdrop
          dark={settings.dark_mode}
          preset={settings.backdrop_preset}
          intensity={settings.backdrop_intensity}
          animated={settings.backdrop_animated}
          connection={snapshot.connection}
          paused={paused}
        />
      ) : null}
      {!paused && settings.snow_enabled ? (
        <Snow
          enabled={settings.snow_enabled}
          dark={settings.dark_mode}
          paused={paused}
          resetToken={snowReset}
        />
      ) : null}

      <div className="shell">
        <Sidebar tab={tab} onNavigate={navigate} updateState={snapshot.update_state} />
        <div className="main-area">
          <Titlebar
            settings={settings}
            subscriptions={snapshot.subscriptions}
            unread={unreadAnnouncement}
            onToggleTheme={() => act({ SetDarkMode: !settings.dark_mode })}
            onOpenAnnouncement={() => setAnnouncementOpen(true)}
            onNavigate={navigate}
          />
          <main className="page-shell" key={tabKey}>
            {page}
          </main>
        </div>
      </div>

      {RESIZE_EDGES.map(([edge, cls]) => (
        <div
          key={edge}
          className={`resize-handle ${cls}`}
          onPointerDown={(event) => {
            if (event.button !== 0) return;
            event.preventDefault();
            void windowStartResize(RESIZE_DIRECTIONS[edge]);
          }}
        />
      ))}

      <MinigamesModal
        open={game !== null}
        onClose={() => setGame(null)}
        records={records}
        onRecords={updateRecords}
      />

      {onboardingOpen ? (
        <OnboardingModal
          settings={settings}
          isAdmin={snapshot.is_admin}
          act={act}
          onStartLocalMode={startLocalModeFromOnboarding}
          onFinish={closeOnboarding}
          onLaunchPulse={launchPulseFromOnboarding}
        />
      ) : null}

      {!onboardingOpen && announcementOpen ? (
        <AnnouncementModal
          onClose={closeAnnouncement}
          onLaunchPulse={() => setPulseOpen(true)}
        />
      ) : null}

      <PulseModal
        open={pulseOpen}
        pulse={snapshot.pulse}
        isConnected={snapshot.connection === "Connected"}
        zapretRunning={snapshot.zapret_running}
        routingMode={settings.routing_mode}
        act={act}
        onOpenServers={() => navigate("servers")}
        onClose={() => setPulseOpen(false)}
      />

      {downloaded && dismissedUpdate !== downloaded.Downloaded.tag ? (
        <UpdateReadyModal
          state={downloaded}
          version={meta.version}
          onInstall={() => {
            act("InstallDownloadedUpdate");
            setDismissedUpdate(downloaded.Downloaded.tag);
          }}
          onLater={() => setDismissedUpdate(downloaded.Downloaded.tag)}
        />
      ) : null}

      {installing ? <UpdateInstallingModal state={installing} /> : null}

      {error ? (
        <div className="fixed bottom-3 left-1/2 -translate-x-1/2 z-[140]">
          <button
            type="button"
            className="btn btn-glass h-[30px] text-[11px]"
            style={{ color: "var(--warn)" }}
            onClick={() => setError(null)}
            title={error}
          >
            Ошибка: {error.slice(0, 90)}
          </button>
        </div>
      ) : null}
    </div>
  );
}

export type { UpdateState };
