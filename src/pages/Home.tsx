import { useEffect, useRef, useState } from "react";
import type { Action, AppSettings, AppTrafficRow, MinigameRecords, ServerNode, UiSnapshot } from "../types";
import type { PageProps } from "./types";
import { formatDuration, formatRate, cleanNodeName, protocolChip } from "../lib/format";
import { CountryFlag, Icon } from "../components/Icons";
import { Nested, Toggle, useTicker } from "../components/ui";

export interface HomeProps extends PageProps {
  records: MinigameRecords;
  onRecords: (next: MinigameRecords) => void;
  launcherOpen: boolean;
  onLauncherToggle: (open: boolean) => void;
  onOpenGame: (game: "blast" | "snake" | "calc") => void;
  paused: boolean;
}

function connectionLabel(connection: UiSnapshot["connection"], mode: AppSettings["connection_mode"]): string {
  if (connection === "Disconnected") return "Отключено";
  if (connection === "Connecting") return "Подключение к узлу...";
  if (connection === "Connected") {
    const label = mode === "VpnTun" ? "TUN Mode" : mode === "SystemProxy" ? "System proxy" : "Local";
    return `Подключено (${label})`;
  }
  return connection.Error;
}

function useSmoothNumber(target: number, rate = 8.5): number {
  const [value, setValue] = useState(target);
  const valueRef = useRef(target);

  useEffect(() => {
    let raf = 0;
    let last = performance.now();
    const loop = (now: number) => {
      if (document.documentElement.classList.contains("tray-sleeping")) return;
      const dt = Math.min((now - last) / 1000, 0.05);
      last = now;
      const goal = target;
      if (Math.abs(goal - valueRef.current) > 0.5) {
        valueRef.current += (goal - valueRef.current) * (1 - Math.exp(-dt * rate));
        setValue(valueRef.current);
        raf = requestAnimationFrame(loop);
      } else if (valueRef.current !== goal) {
        valueRef.current = goal;
        setValue(goal);
      }
    };
    if (!document.documentElement.classList.contains("tray-sleeping")) {
      raf = requestAnimationFrame(loop);
    }
    return () => cancelAnimationFrame(raf);
  }, [target, rate]);

  return value;
}

export function HomePage({
  snapshot,
  meta,
  act,
  navigate,
  records,
  onRecords: _onRecords,
  launcherOpen,
  onLauncherToggle,
  onOpenGame,
  onOpenPulse,
  paused,
}: HomeProps) {
  const now = useTicker(1000, !paused && snapshot.connection === "Connected");
  const settings = snapshot.settings;
  const activeNode =
    snapshot.connected_server ??
    snapshot.nodes.find((n) => n.id === settings.selected_server_id) ??
    snapshot.nodes[0] ??
    null;

  const elapsed =
    snapshot.connection === "Connected" && snapshot.connected_since
      ? Math.max(0, Math.floor(now / 1000) - snapshot.connected_since)
      : 0;

  const dotColor =
    snapshot.connection === "Connected"
      ? "var(--accent-dot)"
      : snapshot.connection === "Connecting"
        ? "var(--warn)"
        : typeof snapshot.connection === "object"
          ? "var(--danger)"
          : "var(--text-muted)";

  const isActive = snapshot.connection === "Connected" || snapshot.connection === "Connecting";
  const selected = activeNode;
  const delay = selected?.delay_ms ?? null;

  const down = useSmoothNumber(snapshot.download_bps);
  const up = useSmoothNumber(snapshot.upload_bps);
  const ping = useSmoothNumber(delay ?? 0, 14);

  const tunOn = settings.connection_mode === "VpnTun";
  const smartOn = settings.routing_mode === "AllExceptRu";
  const zapOn = settings.zapret_enabled;

  return (
    <div className="page">
      <div className="page-scroll pr-0.5">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <h1 className="page-title">ASTAT</h1>
            <span className="chip font-mono shrink-0 rgb-focus">{meta.elementSymbol || "85 At"}</span>
          </div>
          <button
            type="button"
            onClick={() => onLauncherToggle(!launcherOpen)}
            title="Мини-игры и калькулятор"
            aria-label="Мини-игры и калькулятор"
            className="grid place-items-center rounded-full transition-all"
            style={{
              width: 26,
              height: 26,
              color: launcherOpen ? "var(--accent)" : "var(--text-muted)",
              background: launcherOpen ? "var(--card-2)" : "transparent",
              opacity: launcherOpen ? 1 : 0.55,
              fontSize: 13,
            }}
          >
            ✦
          </button>
        </div>
        <div style={{ height: 12 }} />

        <div className="relative">
          <div className="glass rgb-focus" style={{ borderRadius: 20, padding: 20 }}>
            <div className="flex flex-col md:flex-row gap-4">
              {/* left column */}
              <div className="flex-1 min-w-0" style={{ flexBasis: "54%" }}>
                <div className="flex items-center gap-2.5">
                  <span
                    className={`dot ${snapshot.connection === "Connected" ? "dot-live" : ""}`}
                    style={{ background: dotColor, color: dotColor }}
                  />
                  <div
                    className="text-[13px] font-semibold truncate flex-1"
                    style={{
                      color:
                        typeof snapshot.connection === "object"
                          ? "var(--danger)"
                          : "var(--text-2)",
                    }}
                  >
                    {connectionLabel(snapshot.connection, settings.connection_mode)}
                  </div>
                  <div className="font-mono text-[13px] tabular-nums" style={{ color: "var(--text-muted)" }}>
                    {formatDuration(elapsed)}
                  </div>
                </div>

                <div style={{ height: 16 }} />

                <div className="flex items-center gap-2.5 min-w-0">
                  <CountryFlag code={selected?.country_code} size={34} />
                  <div className="flex-1 min-w-0 flex items-center gap-2">
                    <div className="truncate font-semibold text-[21px] leading-tight min-w-0" style={{ color: "var(--text-1)" }}>
                      {selected ? cleanNodeName(selected.name, selected.country_code) : "Сервер не выбран"}
                    </div>
                    {selected ? (
                      <>
                        <button
                          type="button"
                          className="shrink-0 grid place-items-center w-[26px] h-[26px]"
                          onClick={() => act({ ToggleFavoriteServer: selected.id })}
                          aria-label="В избранное"
                          style={{
                            color: settings.favorite_server_ids.includes(selected.id)
                              ? "var(--accent)"
                              : "var(--text-muted)",
                          }}
                        >
                          <Icon
                            name={settings.favorite_server_ids.includes(selected.id) ? "star-filled" : "star"}
                            size={15}
                          />
                        </button>
                        <span className="chip shrink-0 hidden sm:inline-flex">{protocolChip(selected)}</span>
                      </>
                    ) : null}
                  </div>
                </div>

                <div style={{ height: 16 }} />

                <button
                  type="button"
                  className="field-row w-full h-[44px] min-h-[44px] px-3.5 text-left"
                  style={{ borderRadius: 14, color: "var(--text-2)" }}
                  onClick={() => navigate("servers")}
                >
                  <Icon name="search" size={16} className="shrink-0" />
                  <span className="text-[13.5px] flex-1 truncate">Выбрать сервер или подписку...</span>
                  <Icon name="chevron-right" size={14} className="shrink-0" />
                </button>

                <div style={{ height: 16 }} />

                <div className="flex items-stretch gap-2.5">
                  {isActive ? (
                    <button
                      type="button"
                      className="btn btn-muted rgb-focus flex-1 h-[46px] relative overflow-hidden"
                      onClick={() => act("Disconnect")}
                    >
                      {snapshot.connection === "Connecting" ? <span className="shimmer absolute inset-0" /> : null}
                      <span className="relative">Отключить</span>
                    </button>
                  ) : snapshot.nodes.length === 0 ? (
                    <button
                      type="button"
                      className="btn btn-accent rgb-focus flex-1 h-[46px]"
                      onClick={() => navigate("servers")}
                    >
                      Добавить узел
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-accent rgb-focus flex-1 h-[46px]"
                      onClick={() => act("ConnectSelected")}
                    >
                      Подключить
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-glass w-[46px] h-[46px] p-0 shrink-0"
                    title="Перезапустить ядро"
                    aria-label="Перезапустить ядро"
                    onClick={() => act("RestartCore")}
                  >
                    <Icon name="restart" size={18} />
                  </button>
                </div>

                {!snapshot.is_admin ? (
                  <div className="flex items-center gap-2 mt-2.5">
                    <span className="text-[12px] flex-1 truncate warn-text">
                      Для TUN Mode и Local DPI нужны права UAC
                    </span>
                    <button
                      type="button"
                      className="btn btn-glass h-[28px] min-h-[28px] px-3 text-[11.5px]"
                      onClick={() => act("RelaunchElevated")}
                    >
                      Повысить UAC
                    </button>
                  </div>
                ) : null}
              </div>

              {/* right column */}
              <div className="flex-1 min-w-0 flex flex-col gap-2.5" style={{ flexBasis: "46%" }}>
                <SwitchTile
                  title="Режим TUN Mode"
                  subtitle="Системный перехват сетевого трафика"
                  on={tunOn}
                  onToggle={() => act({ SetConnectionMode: tunOn ? "SystemProxy" : "VpnTun" })}
                  onGear={() => navigate("settings")}
                />
                <SwitchTile
                  title="Smart Routing (Bypass RU)"
                  subtitle="Прямой маршрут для банков и сервисов РФ"
                  on={smartOn}
                  onToggle={() => act({ SetRoutingMode: smartOn ? "Global" : "AllExceptRu" })}
                  onGear={() => navigate("settings")}
                />
                <SwitchTile
                  title="Local DPI • Zapret 2.0"
                  subtitle={`Стратегия: ${settings.selected_zapret_preset}${settings.telegram_dpi_enabled ? " • TG" : ""}`}
                  on={zapOn}
                  onToggle={() => act({ ToggleZapret: !zapOn })}
                  onGear={() => navigate("zapret")}
                />
              </div>
            </div>
          </div>
        </div>

        <div style={{ height: 20 }} />
        <div className="flex items-center justify-between gap-3">
          <h2 className="page-title" style={{ fontSize: 17 }}>Телеметрия и инструменты</h2>
          {onOpenPulse ? (
            <button
              type="button"
              className="btn btn-glass h-[30px] px-3 text-[11.5px] tabular-nums"
              onClick={onOpenPulse}
              title="Открыть диагностику канала ASTAT Pulse («До / После»)"
            >
              <Icon name="gauge" size={13} style={{ color: "var(--accent)" }} />
              {snapshot.pulse.verdict
                ? `ASTAT Pulse • ${snapshot.pulse.verdict.score.toFixed(1)}/10`
                : "Диагностика Pulse"}
            </button>
          ) : null}
        </div>
        <div style={{ height: 12 }} />

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <TelemetryCard
            icon="arrow-up-down"
            title="Скорость канала"
            subtitle="Живой поток ядра"
          >
            <div className="flex items-center gap-1.5 flex-wrap font-mono text-[13px] tabular-nums">
              <Icon name="arrow-down" size={13} style={{ color: "var(--accent)" }} />
              <span style={{ color: "var(--text-1)" }}>{formatRate(down)}</span>
              <span style={{ color: "var(--text-muted)" }}>•</span>
              <Icon name="arrow-up" size={13} style={{ color: "var(--text-2)" }} />
              <span style={{ color: "var(--text-2)" }}>{formatRate(up)}</span>
            </div>
            <div className="mt-auto pt-4">
              <button
                type="button"
                className="btn btn-glass w-full h-[34px]"
                onClick={() => navigate("traffic")}
              >
                Трафик ({snapshot.app_traffic.length})
              </button>
            </div>
          </TelemetryCard>

          <TelemetryCard
            icon="sliders"
            title="Пресеты Zapret 2.0"
            subtitle="Движок winws2.exe"
          >
            <div
              className="font-mono text-[12.5px] truncate"
              style={{ color: snapshot.zapret_running ? "var(--accent)" : "var(--text-2)" }}
            >
              {snapshot.zapret_running
                ? `${snapshot.zapret_presets.length} стратегий • ${snapshot.active_zapret_preset ?? "ALT"}`
                : `${snapshot.zapret_presets.length} стратегий • Готов`}
            </div>
            <div className="mt-auto pt-4">
              <button
                type="button"
                className="btn btn-glass w-full h-[34px]"
                onClick={() => navigate("zapret")}
              >
                Настроить DPI
              </button>
            </div>
          </TelemetryCard>

          <TelemetryCard icon="gauge" title="Задержка узла" subtitle="TCP отклик сервера">
            <div className="flex items-baseline gap-1">
              <span
                className="font-mono text-[26px] leading-none tabular-nums"
                style={{
                  color:
                    delay === null
                      ? "var(--text-2)"
                      : delay < 130
                        ? "var(--accent)"
                        : delay < 260
                          ? "var(--warn)"
                          : "var(--danger)",
                }}
              >
                {delay === null ? "—" : Math.round(ping)}
              </span>
              <span className="font-mono text-[13px]" style={{ color: "var(--text-muted)" }}>ms</span>
            </div>
            <div className="mt-2.5">
              <DelayScale delay={delay} />
            </div>
            <div className="mt-auto pt-4">
              <button
                type="button"
                className="btn btn-glass w-full h-[34px]"
                disabled={snapshot.testing_delays}
                onClick={() => act("TestAllDelays")}
              >
                {snapshot.testing_delays ? "Замер..." : "Замерить пинг"}
              </button>
            </div>
          </TelemetryCard>
        </div>

        {launcherOpen ? (
          <div className="mt-3">
            <Nested radius={20} style={{ padding: 14 }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13px] font-semibold" style={{ color: "var(--text-2)" }}>
                  Мини-игры и инструменты
                </span>
                <span className="font-mono text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                  fun edition
                </span>
              </div>
              <div className="grid grid-cols-3 gap-2.5 mt-2.5">
                <button type="button" className="btn btn-glass h-[38px]" onClick={() => onOpenGame("blast")}>
                  🎮 Блок Бласт
                </button>
                <button type="button" className="btn btn-glass h-[38px]" onClick={() => onOpenGame("snake")}>
                  🐍 Змейка
                </button>
                <button type="button" className="btn btn-glass h-[38px]" onClick={() => onOpenGame("calc")}>
                  🧮 Калькулятор
                </button>
              </div>
              <div className="flex items-center justify-between mt-2 text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                <span>Блок Бласт: рекорд {records.block_blast_best}</span>
                <span>Змейка: рекорд {records.snake_best}</span>
              </div>
            </Nested>
          </div>
        ) : null}

        <div style={{ height: 4 }} />
      </div>
    </div>
  );
}

function SwitchTile({
  title,
  subtitle,
  on,
  onToggle,
  onGear,
}: {
  title: string;
  subtitle: string;
  on: boolean;
  onToggle: () => void;
  onGear: () => void;
}) {
  return (
    <div className="switch-tile">
      <div className="flex-1 min-w-0">
        <div className="text-[14px] font-semibold truncate" style={{ color: "var(--text-1)" }}>
          {title}
        </div>
        <div className="text-[11.5px] truncate mt-0.5" style={{ color: "var(--text-muted)" }}>
          {subtitle}
        </div>
      </div>
      <Toggle checked={on} onChange={onToggle} label={title} />
      <button type="button" className="gear-btn" onClick={onGear} aria-label={`Настроить ${title}`}>
        <Icon name="settings" size={14} />
      </button>
    </div>
  );
}

function TelemetryCard({
  icon,
  title,
  subtitle,
  children,
}: {
  icon: "arrow-up-down" | "sliders" | "gauge";
  title: string;
  subtitle: string;
  children: React.ReactNode;
}) {
  return (
    <div className="stat-card glass" style={{ borderRadius: 20, padding: 16, minHeight: 168 }}>
      <div className="flex items-center gap-3">
        <span className="telemetry-icon">
          <Icon name={icon} size={18} />
        </span>
        <div className="min-w-0">
          <div className="text-[14px] font-semibold truncate" style={{ color: "var(--text-1)" }}>
            {title}
          </div>
          <div className="text-[12px] truncate" style={{ color: "var(--text-muted)" }}>
            {subtitle}
          </div>
        </div>
      </div>
      <div className="mt-3.5 flex-1 flex flex-col">{children}</div>
    </div>
  );
}

function DelayScale({ delay }: { delay: number | null }) {
  const segments = 18;
  const active = delay === null ? 0 : Math.max(1, Math.min(segments, segments - delay / 22));
  const endColor = delay === null ? "#22d3ee" : delay < 130 ? "#22d3ee" : delay < 260 ? "#f59e0b" : "#f87171";
  return (
    <div className="segments" title="Замерить пинг">
      {Array.from({ length: segments }, (_, i) => {
        const lit = Math.max(0, Math.min(1, active - i));
        const t = i / (segments - 1);
        const color = `color-mix(in srgb, var(--accent) ${Math.round((1 - t) * 100)}%, ${endColor})`;
        return (
          <span
            key={i}
            className={`segment ${lit > 0.5 ? "lit" : ""}`}
            style={{
              background:
                lit > 0
                  ? `color-mix(in srgb, ${color} ${Math.round(lit * 100)}%, var(--item))`
                  : "var(--item)",
              ...(lit > 0.5 && Math.abs(lit - 1) < 0.001
                ? { boxShadow: "0 0 0 1px rgba(255,255,255,.55), 0 0 12px rgba(16,185,129,.4)" }
                : {}),
            }}
          />
        );
      })}
    </div>
  );
}

export function trafficTotals(rows: AppTrafficRow[]): { down: number; up: number } {
  return rows.reduce(
    (acc, row) => ({ down: acc.down + row.down_bytes, up: acc.up + row.up_bytes }),
    { down: 0, up: 0 },
  );
}

export type { ServerNode, Action };
