import { useEffect, useMemo, useRef, useState } from "react";
import {
  CONNECTION_MODES,
  ROUTING_MODES,
  type Action,
  type Tab,
  type UiSnapshot,
} from "../types";
import { cleanNodeName, protoBadge } from "../lib/format";
import { PALETTE_LIST } from "../lib/themes";
import { Icon, type IconName } from "./Icons";

interface PaletteItem {
  id: string;
  group: string;
  title: string;
  subtitle?: string;
  keywords: string;
  icon: IconName;
  active?: boolean;
  onSelect: () => void;
}

export function CommandPalette({
  open,
  snapshot,
  act,
  navigate,
  onOpenPulse,
  onClose,
}: {
  open: boolean;
  snapshot: UiSnapshot;
  act: (action: Action) => void;
  navigate: (tab: Tab) => void;
  onOpenPulse: () => void;
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    const t = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(t);
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    const out: PaletteItem[] = [];
    const s = snapshot.settings;

    // Quick actions
    out.push(
      {
        id: "act-power",
        group: "Действия",
        title:
          snapshot.connection === "Connected" || snapshot.connection === "Connecting"
            ? "Отключить соединение"
            : "Подключить выбранный сервер",
        subtitle: snapshot.connected_server
          ? cleanNodeName(snapshot.connected_server.name, snapshot.connected_server.country_code)
          : undefined,
        keywords: "подключить отключить connect disconnect power старт стоп",
        icon: "power",
        onSelect: () => {
          if (snapshot.connection === "Connected" || snapshot.connection === "Connecting") {
            act("Disconnect");
          } else {
            act("ConnectSelected");
          }
        },
      },
      {
        id: "act-leak",
        group: "Действия",
        title: "Запустить проверку утечек (Leak Audit)",
        subtitle: "IPv4 / IPv6 / DNS / WebRTC STUN",
        keywords: "утечка leak audit stun webrtc dns ipv6 ipv4 проверка",
        icon: "shield",
        onSelect: () => {
          onOpenPulse();
          act("RunLeakAudit");
        },
      },
      {
        id: "act-pulse",
        group: "Действия",
        title: "Открыть диагностику ASTAT Pulse",
        subtitle: "Замер «До / После» и доступность сервисов",
        keywords: "pulse диагностика тест скорости замер",
        icon: "gauge",
        onSelect: onOpenPulse,
      },
      {
        id: "act-ping",
        group: "Действия",
        title: "Замерить пинг всех серверов",
        keywords: "пинг ping задержка тест latency",
        icon: "bolt",
        onSelect: () => act("TestAllDelays"),
      },
      {
        id: "act-restart",
        group: "Действия",
        title: "Перезапустить ядро Citrus",
        keywords: "перезапуск restart core citrus",
        icon: "restart",
        onSelect: () => act("RestartCore"),
      },
      {
        id: "act-close-conns",
        group: "Действия",
        title: "Закрыть все активные соединения",
        subtitle: `${snapshot.connections.length} активных`,
        keywords: "закрыть соединения close sockets reset",
        icon: "x",
        onSelect: () => act("CloseAllConnections"),
      },
    );

    if (snapshot.leak_audit?.ipv4) {
      const ip = snapshot.leak_audit.ipv4;
      out.push({
        id: "act-copy-ip",
        group: "Действия",
        title: "Копировать внешний IPv4",
        subtitle: ip,
        keywords: "копировать ip ipv4 адрес copy",
        icon: "copy",
        onSelect: () => {
          void navigator.clipboard?.writeText(ip).catch(() => undefined);
        },
      });
    }

    // Navigation
    const navItems: Array<{ tab: Tab; title: string; icon: IconName; kw: string }> = [
      { tab: "home", title: "Главная", icon: "home", kw: "home главная дашборд" },
      { tab: "servers", title: "Серверы и цепочки", icon: "servers", kw: "servers подписки цепочки multi-hop" },
      { tab: "connections", title: "Активные соединения", icon: "activity", kw: "connections сокеты правила live" },
      { tab: "zapret", title: "Zapret 2.0", icon: "zapret", kw: "zapret dpi winws2" },
      { tab: "traffic", title: "Трафик приложений", icon: "traffic", kw: "traffic скорость процессы" },
      { tab: "logs", title: "Системные логи", icon: "logs", kw: "logs журнал" },
      { tab: "updates", title: "Обновления", icon: "updates", kw: "updates версия релиз" },
      { tab: "settings", title: "Настройки", icon: "settings", kw: "settings dns tls backup резервная копия" },
    ];
    for (const nav of navItems) {
      out.push({
        id: `nav-${nav.tab}`,
        group: "Разделы",
        title: nav.title,
        keywords: nav.kw,
        icon: nav.icon,
        onSelect: () => navigate(nav.tab),
      });
    }

    // Modes & routing
    for (const m of CONNECTION_MODES) {
      out.push({
        id: `mode-${m.id}`,
        group: "Режимы",
        title: `Режим: ${m.label}`,
        keywords: `режим mode ${m.label} ${m.id}`,
        icon: "sliders",
        active: s.connection_mode === m.id,
        onSelect: () => act({ SetConnectionMode: m.id }),
      });
    }
    for (const r of ROUTING_MODES) {
      out.push({
        id: `route-${r.id}`,
        group: "Маршрутизация",
        title: `Маршрут: ${r.label}`,
        keywords: `маршрут routing ${r.label} ${r.id}`,
        icon: "globe",
        active: s.routing_mode === r.id,
        onSelect: () => act({ SetRoutingMode: r.id }),
      });
    }

    // Themes & palettes
    out.push({
      id: "theme-toggle",
      group: "Оформление",
      title: s.dark_mode ? "Включить светлую тему" : "Включить тёмную тему",
      keywords: "тема theme светлая тёмная dark light",
      icon: s.dark_mode ? "sun" : "moon",
      onSelect: () => act({ SetDarkMode: !s.dark_mode }),
    });
    for (const pal of PALETTE_LIST) {
      out.push({
        id: `pal-${pal.preset}`,
        group: "Палитры",
        title: pal.label,
        keywords: `палитра theme palette ${pal.label} ${pal.id}`,
        icon: "sparkles",
        active: s.backdrop_preset === pal.preset,
        onSelect: () => act({ SetBackdropPreset: pal.preset }),
      });
    }

    // Zapret presets
    for (const preset of snapshot.zapret_presets) {
      out.push({
        id: `zap-${preset.id}`,
        group: "Zapret 2.0",
        title: preset.name,
        subtitle: preset.description,
        keywords: `zapret preset стратегия ${preset.name} ${preset.description}`,
        icon: "zapret",
        active: s.selected_zapret_preset === preset.id,
        onSelect: () => act({ SelectZapretPreset: preset.id }),
      });
    }

    // Servers
    for (const node of snapshot.nodes) {
      const clean = cleanNodeName(node.name, node.country_code);
      out.push({
        id: `srv-${node.id}`,
        group: "Серверы",
        title: clean,
        subtitle: `${protoBadge(node.protocol)} · ${node.server}:${node.port}${node.delay_ms ? ` · ${node.delay_ms} ms` : ""}`,
        keywords: `${clean} ${node.name} ${node.server} ${node.country_code ?? ""} ${protoBadge(node.protocol)} ${node.group}`,
        icon: "servers",
        active: s.selected_server_id === node.id,
        onSelect: () => {
          act({ SelectServer: node.id });
          if (snapshot.connection !== "Connected" && snapshot.connection !== "Connecting") {
            act("ConnectSelected");
          }
        },
      });
    }

    return out;
  }, [snapshot, act, navigate, onOpenPulse]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 40);
    return items
      .filter(
        (item) =>
          item.title.toLowerCase().includes(q) ||
          (item.subtitle ?? "").toLowerCase().includes(q) ||
          item.group.toLowerCase().includes(q) ||
          item.keywords.toLowerCase().includes(q),
      )
      .slice(0, 40);
  }, [items, query]);

  const safeIdx = Math.min(activeIndex, Math.max(0, filtered.length - 1));

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      } else if (event.key === "ArrowDown") {
        event.preventDefault();
        setActiveIndex((i) => Math.min(filtered.length - 1, i + 1));
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        setActiveIndex((i) => Math.max(0, i - 1));
      } else if (event.key === "Enter" && filtered[safeIdx]) {
        event.preventDefault();
        filtered[safeIdx].onSelect();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, filtered, safeIdx, onClose]);

  useEffect(() => {
    const el = listRef.current?.querySelector(`[data-idx="${safeIdx}"]`) as HTMLElement | null;
    el?.scrollIntoView({ block: "nearest" });
  }, [safeIdx]);

  if (!open) return null;

  return (
    <div
      className="command-palette-overlay"
      role="dialog"
      aria-modal="true"
      aria-label="Палитра команд"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="command-palette glass-reactive liquid-lens"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center gap-2.5 px-4 py-3 border-b"
          style={{ borderColor: "var(--glass-border)" }}
        >
          <Icon name="search" size={16} style={{ color: "var(--accent)" }} />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            className="flex-1 bg-transparent border-0 outline-none text-[13.5px]"
            style={{ color: "var(--text-1)" }}
            placeholder="Поиск серверов, режимов, тем, команд…"
            spellCheck={false}
          />
          <span className="kbd-hint">ESC</span>
        </div>

        <div ref={listRef} className="scroll-thin overflow-y-auto p-2 flex flex-col gap-0.5 flex-1">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-[12.5px]" style={{ color: "var(--text-muted)" }}>
              Ничего не найдено по запросу «{query}».
            </div>
          ) : (
            filtered.map((item, idx) => {
              const selected = idx === safeIdx;
              const prevGroup = idx > 0 ? filtered[idx - 1].group : null;
              const showHeader = item.group !== prevGroup;
              return (
                <div key={item.id}>
                  {showHeader ? (
                    <div className="section-label px-2.5 pt-2 pb-1">{item.group}</div>
                  ) : null}
                  <button
                    type="button"
                    data-idx={idx}
                    className="w-full flex items-center gap-2.5 rounded-[11px] px-2.5 py-2 text-left transition-colors"
                    style={{
                      background: selected ? "var(--row-selected)" : "transparent",
                      border: selected
                        ? "1px solid color-mix(in srgb, var(--accent) 34%, transparent)"
                        : "1px solid transparent",
                    }}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      item.onSelect();
                      onClose();
                    }}
                  >
                    <span
                      className="grid place-items-center w-7 h-7 rounded-[8px] shrink-0"
                      style={{
                        background: item.active ? "var(--accent-soft)" : "var(--item)",
                        color: item.active || selected ? "var(--accent)" : "var(--text-2)",
                      }}
                    >
                      <Icon name={item.icon} size={14} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="text-[13px] font-medium truncate" style={{ color: "var(--text-1)" }}>
                        {item.title}
                      </div>
                      {item.subtitle ? (
                        <div className="text-[10.5px] font-mono truncate" style={{ color: "var(--text-muted)" }}>
                          {item.subtitle}
                        </div>
                      ) : null}
                    </div>
                    {item.active ? (
                      <span className="chip shrink-0" style={{ color: "var(--accent)" }}>
                        Активно
                      </span>
                    ) : null}
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div
          className="flex items-center justify-between gap-2 px-4 py-2 border-t text-[10.5px] font-mono"
          style={{ borderColor: "var(--glass-border)", color: "var(--text-muted)" }}
        >
          <span>↑↓ навигация · Enter выбрать</span>
          <span>Ctrl+K</span>
        </div>
      </div>
    </div>
  );
}
