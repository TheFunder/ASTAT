import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Action, AppMeta, Tab, UiSnapshot, UpdateState } from "./types";
import {
  DEFAULT_META,
  getAppMeta,
  getSnapshot,
  isTauri,
  listenSnapshots,
  listenTraySleep,
  sanitizeError,
  sendAction,
  windowIsMinimized,
  windowIsVisible,
  windowStartDrag,
  windowStartResize,
} from "./lib/api";
import { APP_VERSION } from "./lib/format";
import {
  detectDeviceQuality,
  getInitialQualityEstimate,
  resolveEffectiveQuality,
  runViewTransition,
  type EffectiveQuality,
} from "./lib/perf";
import { useGlassPointer } from "./lib/useGlassPointer";
import { Sidebar } from "./components/Sidebar";
import { Titlebar } from "./components/Titlebar";
import { CommandPalette } from "./components/CommandPalette";
import { OnboardingModal } from "./components/OnboardingModal";
import { PulseModal } from "./components/PulseModal";
import { GlassBackdrop, type RippleOrigin } from "./components/GlassBackdrop";
import { computeThemeCssVars, getGlassPalette } from "./lib/themes";
import {
  ANNOUNCEMENT,
  AnnouncementModal,
  UpdateInstallingModal,
  UpdateReadyModal,
} from "./components/Modals";
import { HomePage } from "./pages/Home";
import { ServersPage } from "./pages/Servers";
import { ConnectionsPage } from "./pages/Connections";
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

    if (isTauri) {
      void listenTraySleep((sleeping) => {
        reqSeq += 1;
        traySleeping = sleeping;
        applySleep(traySleeping || document.hidden);
      })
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
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [dismissedUpdate, setDismissedUpdate] = useState<string | null>(null);
  const [tabKey, setTabKey] = useState(0);
  const [rippleOrigin, setRippleOrigin] = useState<RippleOrigin>({ x: 0.48, y: 0.29 });
  const [rippleSeq, setRippleSeq] = useState(0);
  const [detectedQuality, setDetectedQuality] = useState<EffectiveQuality>(() =>
    getInitialQualityEstimate(),
  );
  const paused = useRenderPause();
  const effectiveQuality = resolveEffectiveQuality(
    snapshot?.settings.graphics_quality,
    detectedQuality,
  );
  useGlassPointer(effectiveQuality !== "lite" && !paused);

  useEffect(() => {
    let alive = true;
    void detectDeviceQuality().then((tier) => {
      if (alive) setDetectedQuality(tier);
    });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    document.documentElement.dataset.quality = effectiveQuality;
  }, [effectiveQuality]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
  const versionModalChecked = useRef(false);
  const prevConnectionRef = useRef<UiSnapshot["connection"] | null>(null);
  const prevThemeKeyRef = useRef<string | null>(null);
  const morphTimerRef = useRef<number | null>(null);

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
          } else if (isVersionBefore(seenVer, APP_VERSION)) {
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
    const { dark_mode: dark, backdrop_preset: preset } = snapshot.settings;
    const hueShift = snapshot.settings.backdrop_hue_shift ?? 0;
    const saturation = snapshot.settings.backdrop_saturation ?? 105;
    const pal = getGlassPalette(preset);
    const themeKey = `${dark ? "dark" : "light"}-${pal.id}`;

    if (prevThemeKeyRef.current !== null && prevThemeKeyRef.current !== themeKey) {
      document.documentElement.classList.add("theme-morphing");
      if (morphTimerRef.current !== null) {
        window.clearTimeout(morphTimerRef.current);
      }
      morphTimerRef.current = window.setTimeout(() => {
        document.documentElement.classList.remove("theme-morphing");
        morphTimerRef.current = null;
      }, 460);
    }
    prevThemeKeyRef.current = themeKey;

    document.documentElement.dataset.theme = dark ? "dark" : "light";
    document.documentElement.dataset.palette = pal.id;
    document.documentElement.style.colorScheme = dark ? "dark" : "light";
    const vars = computeThemeCssVars(preset, dark, hueShift, saturation);
    for (const [key, val] of Object.entries(vars)) {
      document.documentElement.style.setProperty(key, val);
    }
  }, [snapshot]);

  useEffect(() => {
    return () => {
      if (morphTimerRef.current !== null) {
        window.clearTimeout(morphTimerRef.current);
      }
    };
  }, []);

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

  const navigate = useCallback(
    (next: Tab) => {
      runViewTransition(
        () => {
          setTab((prev) => {
            if (prev !== next) setTabKey((k) => k + 1);
            return next;
          });
        },
        effectiveQuality !== "lite" && !paused,
      );
    },
    [effectiveQuality, paused],
  );

  const closeAnnouncement = useCallback(() => {
    setAnnouncementOpen(false);
    act({ MarkVersionSeen: APP_VERSION });
  }, [act]);

  const closeOnboarding = useCallback(() => {
    setOnboardingOpen(false);
    act({ MarkVersionSeen: APP_VERSION });
  }, [act]);

  const startLocalModeFromOnboarding = useCallback(() => {
    act({ SetTelegramDpiEnabled: true });
    act({ ToggleZapret: true });
  }, [act]);

  const launchPulseFromOnboarding = useCallback(() => {
    setOnboardingOpen(false);
    act({ MarkVersionSeen: APP_VERSION });
    setPulseOpen(true);
  }, [act]);

  const unreadAnnouncement = snapshot
    ? snapshot.settings.last_seen_version === null ||
      isVersionBefore(snapshot.settings.last_seen_version, APP_VERSION) ||
      snapshot.settings.seen_announcement_id !== ANNOUNCEMENT.id
    : false;

  const handleRootPointerDown = useCallback((event: React.PointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 || event.detail > 1) return;
    const target = event.target as HTMLElement | null;
    if (!target) return;
    if (
      target.closest(
        'button, a, input, textarea, select, label, [role="button"], [role="switch"], [role="slider"], [role="tab"], [contenteditable="true"], .resize-handle, .modal-overlay, .modal-card, .select-text, .log-line, .server-row, .card-interactive, .segments, .segment, [data-no-drag="true"]',
      )
    ) {
      return;
    }
    if (window.getComputedStyle(target).cursor === "pointer") {
      return;
    }
    let node: HTMLElement | null = target;
    while (node && node !== event.currentTarget) {
      const rect = node.getBoundingClientRect();
      if (node.scrollHeight > node.clientHeight && event.clientX >= rect.left + node.clientLeft + node.clientWidth) {
        return;
      }
      if (node.scrollWidth > node.clientWidth && event.clientY >= rect.top + node.clientTop + node.clientHeight) {
        return;
      }
      node = node.parentElement;
    }
    const sel = window.getSelection();
    if (sel && sel.type === "Range" && sel.toString().length > 0) return;
    void windowStartDrag();
  }, []);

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
      case "connections":
        return <ConnectionsPage snapshot={snapshot} meta={meta} act={act} navigate={navigate} />;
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
            detectedQuality={detectedQuality}
            effectiveQuality={effectiveQuality}
          />
        );
      default:
        return null;
    }
  })();

  return (
    <div className="app-root" onPointerDown={handleRootPointerDown}>
      {/* Localized Liquid Glass 2.0 SVG lens refraction filter (used strictly on dock, hero & palette) */}
      <svg width="0" height="0" style={{ position: "absolute", pointerEvents: "none" }} aria-hidden="true">
        <defs>
          <filter id="astat-liquid-lens" x="-2%" y="-2%" width="104%" height="104%">
            <feTurbulence type="fractalNoise" baseFrequency="0.015 0.025" numOctaves="2" seed="7" result="noise" />
            <feDisplacementMap in="SourceGraphic" in2="noise" scale="2.2" xChannelSelector="R" yChannelSelector="G" />
          </filter>
        </defs>
      </svg>

      {!paused ? (
        <GlassBackdrop
          dark={settings.dark_mode}
          preset={settings.backdrop_preset}
          intensity={effectiveQuality === "lite" ? Math.min(settings.backdrop_intensity, 65) : settings.backdrop_intensity}
          hueShift={settings.backdrop_hue_shift ?? 0}
          saturation={settings.backdrop_saturation ?? 105}
          speed={effectiveQuality === "lite" ? 0 : (settings.backdrop_speed ?? 100)}
          animated={effectiveQuality !== "lite" && settings.backdrop_animated}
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
            announcementOpen={announcementOpen}
            dark={settings.dark_mode}
            onToggleTheme={() =>
              runViewTransition(
                () => act({ SetDarkMode: !settings.dark_mode }),
                effectiveQuality !== "lite",
              )
            }
            onOpenAnnouncement={() => setAnnouncementOpen((prev) => !prev)}
            onOpenPalette={() => setPaletteOpen(true)}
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
        leakAudit={snapshot.leak_audit}
        leakAuditRunning={snapshot.leak_audit_running}
        isConnected={snapshot.connection === "Connected"}
        zapretRunning={snapshot.zapret_running}
        routingMode={settings.routing_mode}
        act={act}
        onOpenServers={() => navigate("servers")}
        onClose={() => setPulseOpen(false)}
      />

      <CommandPalette
        open={paletteOpen}
        snapshot={snapshot}
        act={act}
        navigate={navigate}
        onOpenPulse={() => setPulseOpen(true)}
        onClose={() => setPaletteOpen(false)}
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
