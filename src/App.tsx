import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Action, AppMeta, Tab, UiSnapshot, UpdateState } from "./types";
import {
  DEFAULT_META,
  getAppMeta,
  getSnapshot,
  listenSnapshots,
  sanitizeError,
  sendAction,
  windowIsMinimized,
  windowIsVisible,
  windowStartResize,
} from "./lib/api";
import { Sidebar } from "./components/Sidebar";
import { Titlebar } from "./components/Titlebar";
import { OnboardingModal } from "./components/OnboardingModal";
import { PulseModal } from "./components/PulseModal";
import { GlassBackdrop, type RippleOrigin } from "./components/GlassBackdrop";
import { getGlassPalette } from "./lib/themes";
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
    let reqSeq = 0;
    let unlistenTray: (() => void) | null = null;

    const applySleep = (sleeping: boolean) => {
      document.documentElement.classList.toggle("tray-sleeping", sleeping);
      if (alive) setPaused(sleeping);
    };

    const update = async () => {
      const seq = ++reqSeq;
      if (traySleeping || document.hidden) {
        applySleep(true);
        return;
      }
      const [visible, minimized] = await Promise.all([
        windowIsVisible().catch(() => true),
        windowIsMinimized().catch(() => false),
      ]);
      if (!alive || seq !== reqSeq || traySleeping || document.hidden) {
        return;
      }
      applySleep(!visible || minimized);
    };

    const onVisibility = () => {
      reqSeq += 1;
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
            reqSeq += 1;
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
  const [dismissedUpdate, setDismissedUpdate] = useState<string | null>(null);
  const [tabKey, setTabKey] = useState(0);
  const [rippleOrigin, setRippleOrigin] = useState<RippleOrigin>({ x: 0.48, y: 0.29 });
  const [rippleSeq, setRippleSeq] = useState(0);
  const paused = useRenderPause();
  const versionModalChecked = useRef(false);
  const prevConnectionRef = useRef<UiSnapshot["connection"] | null>(null);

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
          } else if (isVersionBefore(seenVer, "3.2.1")) {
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
    if (!snapshot) return;
    const dark = snapshot.settings.dark_mode;
    const pal = getGlassPalette(snapshot.settings.backdrop_preset);
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    document.documentElement.dataset.palette = pal.id;
    document.documentElement.style.colorScheme = dark ? "dark" : "light";
  }, [snapshot]);

  useEffect(() => {
    if (!snapshot) return;
    const seen = snapshot.settings.last_seen_version;
    if (seen && !isVersionBefore(seen, "3.2.1")) {
      setOnboardingOpen(false);
      setAnnouncementOpen(false);
    }
  }, [snapshot]);

  useEffect(() => {
    const conn = snapshot?.connection ?? null;
    if (
      conn === "Connected" &&
      prevConnectionRef.current !== null &&
      prevConnectionRef.current !== "Connected"
    ) {
      setRippleSeq((s) => s + 1);
    }
    prevConnectionRef.current = conn;
  }, [snapshot?.connection]);

  const navigate = useCallback((next: Tab) => {
    setTab((prev) => {
      if (prev !== next) setTabKey((k) => k + 1);
      return next;
    });
  }, []);

  const closeAnnouncement = useCallback(() => {
    setAnnouncementOpen(false);
    act({ MarkVersionSeen: "3.2.1" });
  }, [act]);

  const closeOnboarding = useCallback(() => {
    setOnboardingOpen(false);
    act({ MarkVersionSeen: "3.2.1" });
  }, [act]);

  const startLocalModeFromOnboarding = useCallback(() => {
    act({ SetTelegramDpiEnabled: true });
    act({ ToggleZapret: true });
  }, [act]);

  const launchPulseFromOnboarding = useCallback(() => {
    setOnboardingOpen(false);
    act({ MarkVersionSeen: "3.2.1" });
    setPulseOpen(true);
  }, [act]);

  const unreadAnnouncement = snapshot
    ? snapshot.settings.last_seen_version === null ||
      isVersionBefore(snapshot.settings.last_seen_version, "3.2.1") ||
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
        <div className="glass-backdrop-fallback" aria-hidden="true" />
        <div className="relative z-20 flex flex-col items-center gap-3">
          <div className="w-12 h-12 rounded-[14px] grid place-items-center glass">
            <img src="/astat-logo.png" alt="ASTAT" className="w-6 h-6 object-contain select-none" draggable={false} />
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
            onOpenPulse={() => setPulseOpen(true)}
            paused={paused}
            onPowerOriginChange={setRippleOrigin}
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
        <GlassBackdrop
          dark={settings.dark_mode}
          preset={settings.backdrop_preset}
          animated={settings.backdrop_animated}
          connected={snapshot.connection === "Connected"}
          rippleOrigin={rippleOrigin}
          rippleSeq={rippleSeq}
        />
      ) : (
        <div className="glass-sleep-bg" aria-hidden="true" />
      )}

      <div className="shell">
        <Sidebar tab={tab} onNavigate={navigate} updateState={snapshot.update_state} />
        <div className="main-area">
          <Titlebar
            subscriptions={snapshot.subscriptions}
            unread={unreadAnnouncement}
            dark={settings.dark_mode}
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
