import { useCallback, useEffect, useRef, useState } from "react";
import type { Action, AppTrafficRow, ServerNode } from "../types";
import type { PageProps } from "./types";
import {
  connectionLabel,
  formatBytes,
  formatDuration,
  formatRate,
  cleanNodeName,
  humanizeError,
  protocolChip,
} from "../lib/format";
import { CountryFlag, Icon, StatusGlyph } from "../components/Icons";
import { StateCard, Toggle, useTicker } from "../components/ui";
import type { RippleOrigin } from "../components/GlassBackdrop";

export interface HomeProps extends PageProps {
  paused: boolean;
  onPowerOriginChange?: (origin: RippleOrigin) => void;
}

const SPARKLINE_LEN = 36;

function useSmoothNumber(target: number, rate = 8.5, paused = false): number {
  const [value, setValue] = useState(target);
  const valueRef = useRef(target);

  useEffect(() => {
    if (paused) {
      valueRef.current = target;
      setValue(target);
      return;
    }
    if (Math.abs(target - valueRef.current) <= 0.5) {
      if (valueRef.current !== target) {
        valueRef.current = target;
        setValue(target);
      }
      return;
    }
    let last = performance.now();
    const id = window.setInterval(() => {
      const now = performance.now();
      const dt = Math.min((now - last) / 1000, 0.15);
      last = now;
      const diff = target - valueRef.current;
      if (Math.abs(diff) <= 0.5) {
        valueRef.current = target;
        setValue(target);
        window.clearInterval(id);
      } else {
        valueRef.current += diff * (1 - Math.exp(-dt * rate));
        setValue(valueRef.current);
      }
    }, 90);
    return () => window.clearInterval(id);
  }, [target, rate, paused]);

  return value;
}

export function HomePage({
  snapshot,
  act,
  navigate,
  onOpenPulse,
  paused,
  onPowerOriginChange,
}: HomeProps) {
  const now = useTicker(1000, !paused && snapshot.connection === "Connected");
  const settings = snapshot.settings;
  const activeNode =
    snapshot.connected_server ??
    snapshot.nodes.find((n) => n.id === settings.selected_server_id) ??
    snapshot.nodes[0] ??
    null;

  const [rippleKey, setRippleKey] = useState(0);
  const prevConnRef = useRef(snapshot.connection);
  const powerWrapRef = useRef<HTMLDivElement | null>(null);
  const lastNonTunModeRef = useRef<"Local" | "SystemProxy">(
    settings.connection_mode === "Local" ? "Local" : "SystemProxy",
  );

  useEffect(() => {
    if (settings.connection_mode === "Local" || settings.connection_mode === "SystemProxy") {
      lastNonTunModeRef.current = settings.connection_mode;
    }
  }, [settings.connection_mode]);

  const [rateHistory, setRateHistory] = useState<Array<{ d: number; u: number }>>(() =>
    Array.from({ length: SPARKLINE_LEN }, () => ({ d: 0, u: 0 })),
  );

  const measurePowerOrigin = useCallback(() => {
    const el = powerWrapRef.current;
    if (!el || !onPowerOriginChange) return;
    const rect = el.getBoundingClientRect();
    const vw = Math.max(1, window.innerWidth);
    const vh = Math.max(1, window.innerHeight);
    onPowerOriginChange({
      x: (rect.left + rect.width / 2) / vw,
      y: (rect.top + rect.height / 2) / vh,
    });
  }, [onPowerOriginChange]);

  useEffect(() => {
    measurePowerOrigin();
    window.addEventListener("resize", measurePowerOrigin);
    const observer =
      typeof ResizeObserver !== "undefined" && powerWrapRef.current
        ? new ResizeObserver(measurePowerOrigin)
        : null;
    if (observer && powerWrapRef.current) {
      observer.observe(powerWrapRef.current);
    }
    return () => {
      window.removeEventListener("resize", measurePowerOrigin);
      observer?.disconnect();
    };
  }, [measurePowerOrigin]);

  useEffect(() => {
    if (snapshot.connection === "Connected" && prevConnRef.current !== "Connected") {
      measurePowerOrigin();
      setRippleKey((k) => k + 1);
    }
    prevConnRef.current = snapshot.connection;
  }, [snapshot.connection, measurePowerOrigin]);

  useEffect(() => {
    if (paused) return;
    setRateHistory((prev) => {
      const next = prev.slice(-(SPARKLINE_LEN - 1));
      next.push({ d: snapshot.download_bps, u: snapshot.upload_bps });
      return next;
    });
  }, [snapshot.download_bps, snapshot.upload_bps, paused]);

  const elapsed =
    snapshot.connection === "Connected" && snapshot.connected_since
      ? Math.max(0, Math.floor(now / 1000) - snapshot.connected_since)
      : 0;

  const isConnected = snapshot.connection === "Connected";
  const isConnecting = snapshot.connection === "Connecting";
  const isErrored = typeof snapshot.connection === "object";
  const isActive = isConnected || isConnecting;

  const dotColor = isConnected
    ? "var(--ping-ok)"
    : isConnecting
      ? "var(--warn)"
      : isErrored
        ? "var(--danger)"
        : "var(--text-muted)";

  const selected = activeNode;
  const delay = selected?.delay_ms ?? null;

  const down = useSmoothNumber(snapshot.download_bps, 8.5, paused);
  const up = useSmoothNumber(snapshot.upload_bps, 8.5, paused);
  const ping = useSmoothNumber(delay ?? 0, 14, paused);

  const tunOn = settings.connection_mode === "VpnTun";
  const smartOn = settings.routing_mode === "AllExceptRu";
  const zapOn = settings.zapret_enabled;

  const pingColor =
    delay === null
      ? "var(--text-2)"
      : delay < 130
        ? "var(--ping-ok)"
        : delay < 260
          ? "var(--warn)"
          : "var(--danger)";

  const pingQualityLabel =
    delay === null
      ? "Нет замера"
      : delay < 85
        ? "Отличный канал"
        : delay < 150
          ? "Стабильный отклик"
          : delay < 260
            ? "Повышенная задержка"
            : "Высокий пинг";

  const handlePrimaryPower = () => {
    measurePowerOrigin();
    if (isActive) {
      act("Disconnect");
    } else if (snapshot.nodes.length === 0) {
      navigate("servers");
    } else {
      act("ConnectSelected");
    }
  };

  const sessionTotal = snapshot.session_down + snapshot.session_up;

  return (
    <div className="page">
      <div className="page-scroll flex flex-col gap-3">
        {/* Clean Header */}
        <div className="flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <h1 className="page-title tracking-tight">ASTAT</h1>
            <span className="section-label hidden sm:inline" style={{ opacity: 0.72 }}>
              RELAY ENGINE
            </span>
          </div>
          {!snapshot.is_admin ? (
            <button
              type="button"
              className="btn btn-glass h-[28px] px-2.5 text-[11px]"
              style={{ color: "var(--warn)" }}
              onClick={() => act("RelaunchElevated")}
              title="Для системного туннеля и Local DPI требуются права администратора"
            >
              <Icon name="shield" size={12} />
              Права адм.
            </button>
          ) : (
            <span className="chip tabular-nums" style={{ color: "var(--text-2)" }}>
              Серверов: {snapshot.nodes.length}
            </span>
          )}
        </div>

        {/* Top Row: Hero Connection Card + Modes Panel */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 flex-[1.08] min-h-[248px]">
          {/* Left Hero Connection Panel */}
          <div
            className={`glass glass-reactive hero-rim md:col-span-7 relative overflow-hidden flex flex-col justify-between ${isConnected ? "connected" : ""}`}
            style={{ borderRadius: 24, padding: 18 }}
          >

            {/* Status + Timer */}
            <div className="flex items-center gap-2 relative z-10">
              <span style={{ color: dotColor }} className="shrink-0 grid place-items-center">
                <StatusGlyph
                  state={isConnected ? "connected" : isConnecting ? "connecting" : isErrored ? "error" : "off"}
                  size={16}
                />
              </span>
              <span
                className="text-[12.5px] font-semibold truncate flex-1"
                style={{ color: isErrored ? "var(--danger)" : "var(--text-2)" }}
              >
                {connectionLabel(snapshot.connection, settings)}
              </span>
              <span
                className="font-mono text-[12px] tabular-nums"
                style={{ color: isConnected ? "var(--text-1)" : "var(--text-muted)" }}
              >
                {formatDuration(elapsed)}
              </span>
            </div>

            {/* Node Identity + Power Orb */}
            <div className="flex items-center gap-4 my-3 relative z-10">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-3 min-w-0">
                  <CountryFlag code={selected?.country_code} size={34} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span
                        className="truncate font-semibold text-[19px] leading-tight min-w-0"
                        style={{ color: "var(--text-1)" }}
                      >
                        {selected
                          ? cleanNodeName(selected.name, selected.country_code)
                          : "Сервер не выбран"}
                      </span>
                      {selected ? (
                        <button
                          type="button"
                          className="shrink-0 grid place-items-center w-[22px] h-[22px] rounded-[6px] hover:bg-[var(--hover)]"
                          onClick={() => act({ ToggleFavoriteServer: selected.id })}
                          aria-label="В избранное"
                          style={{
                            color: settings.favorite_server_ids.includes(selected.id)
                              ? "var(--accent)"
                              : "var(--text-muted)",
                          }}
                        >
                          <Icon
                            name={
                              settings.favorite_server_ids.includes(selected.id)
                                ? "star-filled"
                                : "star"
                            }
                            size={14}
                          />
                        </button>
                      ) : null}
                    </div>
                    {selected ? (
                      <div className="flex items-center gap-2 mt-1.5 min-w-0">
                        <span className="chip shrink-0">{protocolChip(selected)}</span>
                        <span
                          className="font-mono text-[11px] tabular-nums truncate"
                          style={{ color: "var(--text-muted)" }}
                        >
                          {selected.server}:{selected.port}
                        </span>
                      </div>
                    ) : (
                      <div className="text-[12px] mt-1" style={{ color: "var(--text-muted)" }}>
                        Импортируйте подписку или URI для старта
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {/* Power Orb + Concentric Rings + Restart Core */}
              <div className="flex items-center gap-2.5 shrink-0">
                <div ref={powerWrapRef} className="power-wrap">
                  {!paused && rippleKey > 0 ? (
                    <span key={`bloom-${rippleKey}`} className="power-bloom" />
                  ) : null}
                  {!paused && isConnected ? <span className="breath-ring" /> : null}
                  <button
                    type="button"
                    className={`power-btn ${
                      isConnected
                        ? "connected"
                        : isConnecting
                          ? "connecting"
                          : snapshot.nodes.length > 0
                            ? "ready"
                            : ""
                    }`}
                    onClick={handlePrimaryPower}
                    aria-label={
                      isActive
                        ? "Отключить"
                        : snapshot.nodes.length === 0
                          ? "Добавить сервер"
                          : "Подключить"
                    }
                    title={
                      isActive
                        ? "Отключить"
                        : snapshot.nodes.length === 0
                          ? "Добавить сервер"
                          : "Подключить"
                    }
                  >
                    <Icon
                      name={snapshot.nodes.length === 0 && !isActive ? "plus" : "power"}
                      size={24}
                    />
                  </button>
                </div>

                <button
                  type="button"
                  className="btn btn-glass w-[38px] h-[38px] p-0 shrink-0"
                  title="Не грузит? Автоматически подобрать более стабильный сервер или TCP-резерв"
                  aria-label="Не грузит?"
                  onClick={() => act("RunAutoFix")}
                >
                  <Icon name="shield" size={16} />
                </button>

                <button
                  type="button"
                  className="btn btn-glass w-[38px] h-[38px] p-0 shrink-0"
                  title="Перезапустить ядро"
                  aria-label="Перезапустить ядро"
                  onClick={() => act("RestartCore")}
                >
                  <Icon name="restart" size={16} />
                </button>
              </div>
            </div>

            {snapshot.smart_status && (
              <div
                className="relative z-10 text-[11.5px] px-2.5 py-1.5 rounded-[10px]"
                style={{
                  background: "var(--accent-soft)",
                  color: "var(--text-1)",
                  border: "1px solid color-mix(in srgb, var(--accent) 28%, transparent)",
                }}
              >
                {snapshot.smart_status}
              </div>
            )}

            {/* Bottom Selector + Session Strip */}
            <div className="flex items-center gap-2 relative z-10">
              <button
                type="button"
                className="flex items-center gap-2 flex-1 min-w-0 h-[36px] px-3 text-left rounded-[10px] transition-colors row-hover"
                style={{
                  background: "var(--card-2)",
                  border: "1px solid var(--glass-border)",
                  color: "var(--text-2)",
                }}
                onClick={() => navigate("servers")}
              >
                <Icon name="search" size={14} className="shrink-0" />
                <span className="text-[12.5px] flex-1 truncate">
                  {snapshot.nodes.length > 0
                    ? `Выбрать сервер (${snapshot.nodes.length})...`
                    : "Добавить подписку или сервер..."}
                </span>
                <Icon name="chevron-right" size={14} className="shrink-0" />
              </button>

              {sessionTotal > 0 ? (
                <button
                  type="button"
                  className="btn btn-glass h-[36px] px-3 font-mono text-[11px] tabular-nums shrink-0"
                  onClick={() => navigate("traffic")}
                  title="Трафик за текущую сессию"
                >
                  {formatBytes(sessionTotal)}
                </button>
              ) : null}
            </div>
          </div>

          {/* Right Mode Switches Panel */}
          <div
            className="glass glass-reactive md:col-span-5 flex flex-col justify-between overflow-hidden"
            style={{ borderRadius: 24 }}
          >
            <div className="px-4 pt-3.5 pb-1 flex items-center justify-between shrink-0">
              <span className="section-label">РЕЖИМЫ МАРШРУТА</span>
              <span className="font-mono text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                Citrus + DPI
              </span>
            </div>

            <div className="flex-1 flex flex-col justify-evenly">
              <CompactSwitchRow
                label="TUN Mode"
                subtitle="Системный перехват трафика"
                tag={tunOn ? "Wintun" : settings.connection_mode === "Local" ? "Local" : "Proxy"}
                on={tunOn}
                onToggle={() =>
                  act({
                    SetConnectionMode: tunOn ? lastNonTunModeRef.current : "VpnTun",
                  })
                }
                onGear={() => navigate("settings")}
              />
              <div className="divider mx-4" />
              <CompactSwitchRow
                label="Smart Routing"
                subtitle="Прямой доступ к РФ сервисам"
                tag={smartOn ? "Без РФ" : settings.routing_mode === "OnlyRu" ? "Только РФ" : "Global"}
                on={smartOn}
                onToggle={() => act({ SetRoutingMode: smartOn ? "Global" : "AllExceptRu" })}
                onGear={() => navigate("settings")}
              />
              <div className="divider mx-4" />
              <CompactSwitchRow
                label="Zapret DPI"
                subtitle="Десинхронизация без прокси"
                tag={`${settings.selected_zapret_preset}${settings.telegram_dpi_enabled ? " +TG" : ""}`}
                on={zapOn}
                onToggle={() => act({ ToggleZapret: !zapOn })}
                onGear={() => navigate("zapret")}
              />
            </div>
          </div>
        </div>

        {isErrored && typeof snapshot.connection === "object" && "Error" in snapshot.connection ? (() => {
          const info = humanizeError(snapshot.connection.Error);
          return (
            <StateCard
              compact
              tone="danger"
              icon={info.kind === "offline" ? "wifi-off" : info.kind === "server" ? "cloud-off" : "alert-circle"}
              title={info.title}
              description={info.description}
              actions={
                <>
                  {info.kind === "admin" ? (
                    <button
                      type="button"
                      className="btn btn-accent min-h-[30px] px-3 text-[12px]"
                      onClick={() => act("RelaunchElevated")}
                    >
                      Права адм.
                    </button>
                  ) : null}
                  {snapshot.nodes.length > 0 ? (
                    <button
                      type="button"
                      className="btn btn-accent min-h-[30px] px-3 text-[12px]"
                      onClick={() => act("ConnectSelected")}
                    >
                      Повторить
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="btn btn-glass min-h-[30px] px-3 text-[12px]"
                    onClick={() => navigate("servers")}
                  >
                    Серверы
                  </button>
                </>
              }
            />
          );
        })() : null}

        {/* Bottom Balanced Bento Row (Fills viewport height cleanly with no dead space) */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 flex-1 min-h-[214px]">
          {/* Speed & Live Sparkline */}
          <div
            className="glass md:col-span-5 flex flex-col justify-between overflow-hidden"
            style={{ borderRadius: 24, padding: 16 }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="section-label">СКОРОСТЬ КАНАЛА</span>
              <button
                type="button"
                className="btn btn-glass h-[26px] px-2.5 text-[11px] tabular-nums"
                onClick={() => navigate("traffic")}
              >
                Трафик ({snapshot.app_traffic.length})
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 my-2">
              <div className="min-w-0">
                <div className="text-[10.5px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                  Входящий
                </div>
                <div
                  className="flex items-center gap-1.5 mt-0.5 font-mono text-[17px] font-bold tabular-nums truncate"
                  style={{ color: "var(--text-1)" }}
                >
                  <Icon name="arrow-down" size={14} style={{ color: "var(--accent)" }} />
                  {formatRate(down)}
                </div>
              </div>
              <div className="min-w-0">
                <div className="text-[10.5px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
                  Исходящий
                </div>
                <div
                  className="flex items-center gap-1.5 mt-0.5 font-mono text-[17px] font-bold tabular-nums truncate"
                  style={{ color: "var(--text-2)" }}
                >
                  <Icon name="arrow-up" size={14} style={{ color: "var(--text-2)" }} />
                  {formatRate(up)}
                </div>
              </div>
            </div>

            <ThroughputSparkline samples={rateHistory} />

            <div className="flex items-center justify-between text-[11px] font-mono tabular-nums pt-1" style={{ color: "var(--text-muted)" }}>
              <span>Сессия: ↓ {formatBytes(snapshot.session_down)}</span>
              <span>↑ {formatBytes(snapshot.session_up)}</span>
            </div>
          </div>

          {/* Node Latency & Quick Switch */}
          <div
            className="glass md:col-span-4 flex flex-col justify-between overflow-hidden"
            style={{ borderRadius: 24, padding: 16 }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="section-label">ЗАДЕРЖКА СЕРВЕРА</span>
              <button
                type="button"
                className="font-mono text-[11px] hover:underline disabled:opacity-50"
                style={{ color: "var(--accent)" }}
                disabled={snapshot.testing_delays}
                onClick={() => act("TestAllDelays")}
              >
                {snapshot.testing_delays ? "Замер..." : "Замер"}
              </button>
            </div>

            <div className="my-2">
              <div className="flex items-baseline justify-between gap-2">
                <div className="flex items-baseline gap-1.5">
                  <span
                    className="font-mono font-bold text-[26px] leading-none tabular-nums"
                    style={{ color: pingColor }}
                  >
                    {delay === null ? "—" : Math.round(ping)}
                  </span>
                  <span className="font-mono text-[12px]" style={{ color: "var(--text-muted)" }}>
                    ms
                  </span>
                </div>
                <span className="text-[11.5px] font-medium truncate" style={{ color: "var(--text-2)" }}>
                  {pingQualityLabel}
                </span>
              </div>

              <div className="mt-3">
                <DelayScale
                  delay={delay}
                  disabled={snapshot.testing_delays}
                  onTest={() => act("TestAllDelays")}
                />
              </div>
            </div>

            <div className="pt-2 border-t" style={{ borderColor: "var(--glass-border)" }}>
              <div className="text-[11px] font-mono truncate" style={{ color: "var(--text-muted)" }}>
                Нажмите на шкалу для обновления замера
              </div>
            </div>
          </div>

          {/* Diagnostics & DPI Tools */}
          <div
            className="glass md:col-span-3 relative overflow-hidden flex flex-col justify-between"
            style={{ borderRadius: 24, padding: 16 }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="section-label">ИНСТРУМЕНТЫ</span>
              <span
                className={`dot ${snapshot.zapret_running ? "dot-live" : ""}`}
                style={{ background: snapshot.zapret_running ? "var(--ping-ok)" : "var(--text-muted)" }}
                title={snapshot.zapret_running ? "Zapret 2.0 активен" : "Zapret 2.0 остановлен"}
              />
            </div>

            <div className="flex flex-col gap-2 my-1.5">
              {onOpenPulse ? (
                <button
                  type="button"
                  className="field-row w-full text-left row-hover"
                  style={{ minHeight: 54, padding: "8px 11px", borderRadius: 10 }}
                  onClick={onOpenPulse}
                  title="Открыть диагностику канала ASTAT Pulse («До / После»)"
                >
                  <span
                    className="telemetry-icon shrink-0"
                    style={{ width: 30, height: 30, flexBasis: 30, color: "var(--accent)", background: "var(--accent-soft)" }}
                  >
                    <Icon name="gauge" size={14} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-[12.5px] font-semibold truncate" style={{ color: "var(--text-1)" }}>
                      ASTAT Pulse
                    </div>
                    <div className="font-mono text-[10.5px] truncate tabular-nums" style={{ color: "var(--text-muted)" }}>
                      {snapshot.pulse.verdict
                        ? `Оценка ${snapshot.pulse.verdict.score.toFixed(1)}/10`
                        : "Тест До / После"}
                    </div>
                  </div>
                </button>
              ) : null}

              <button
                type="button"
                className="field-row w-full text-left row-hover"
                style={{ minHeight: 54, padding: "8px 11px", borderRadius: 10 }}
                onClick={() => navigate("zapret")}
                title="Стратегии Zapret 2.0"
              >
                <span
                  className="telemetry-icon shrink-0"
                  style={{
                    width: 30,
                    height: 30,
                    flexBasis: 30,
                    color: snapshot.zapret_running ? "var(--ping-ok)" : "var(--text-2)",
                  }}
                >
                  <Icon name="sliders" size={14} />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="text-[12.5px] font-semibold truncate" style={{ color: "var(--text-1)" }}>
                    Zapret DPI
                  </div>
                  <div className="font-mono text-[10.5px] truncate" style={{ color: "var(--text-muted)" }}>
                    {snapshot.zapret_running
                      ? `Активен · ${settings.selected_zapret_preset}`
                      : `Готов · ${snapshot.zapret_presets.length} пресетов`}
                  </div>
                </div>
              </button>
            </div>

            <button
              type="button"
              className="flex items-center justify-between text-[11px] font-mono hover:underline pt-1"
              style={{ color: "var(--text-muted)" }}
              onClick={() => navigate("logs")}
            >
              <span>Логи ядра</span>
              <span className="tabular-nums">{snapshot.logs.length} →</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function ThroughputSparkline({ samples }: { samples: Array<{ d: number; u: number }> }) {
  const maxVal = Math.max(
    64 * 1024,
    ...samples.map((s) => Math.max(s.d, s.u)),
  );
  const w = 240;
  const h = 44;
  const stepX = w / Math.max(1, samples.length - 1);

  const buildPath = (pick: (s: { d: number; u: number }) => number) =>
    samples
      .map((s, idx) => {
        const x = (idx * stepX).toFixed(1);
        const norm = Math.sqrt(Math.max(0, pick(s)) / maxVal);
        const y = (h - 3 - norm * (h - 8)).toFixed(1);
        return `${idx === 0 ? "M" : "L"}${x},${y}`;
      })
      .join(" ");

  const downLine = buildPath((s) => s.d);
  const upLine = buildPath((s) => s.u);
  const areaPath = `${downLine} L${w},${h} L0,${h} Z`;

  return (
    <div
      className="w-full h-[50px] rounded-[8px] px-1.5 py-1 flex items-center"
      style={{ background: "var(--input)", border: "1px solid var(--glass-border)" }}
    >
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-full overflow-visible" preserveAspectRatio="none">
        <defs>
          <linearGradient id="astat-dl-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.32" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
          </linearGradient>
        </defs>
        <path d={areaPath} fill="url(#astat-dl-fill)" />
        <path d={upLine} fill="none" stroke="rgba(146, 164, 191, 0.45)" strokeWidth="1.2" strokeLinecap="round" />
        <path d={downLine} fill="none" stroke="var(--accent)" strokeWidth="1.7" strokeLinecap="round" />
      </svg>
    </div>
  );
}

function CompactSwitchRow({
  label,
  subtitle,
  tag,
  on,
  onToggle,
  onGear,
}: {
  label: string;
  subtitle: string;
  tag: string;
  on: boolean;
  onToggle: () => void;
  onGear: () => void;
}) {
  return (
    <div className="switch-row-compact px-4 py-2.5">
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 min-w-0">
          <span className="text-[13.5px] font-semibold truncate" style={{ color: "var(--text-1)" }}>
            {label}
          </span>
          <span className="chip shrink-0 truncate max-w-[104px]" title={tag}>
            {tag}
          </span>
        </div>
        <div className="text-[11px] truncate mt-0.5" style={{ color: "var(--text-muted)" }}>
          {subtitle}
        </div>
      </div>
      <Toggle checked={on} onChange={onToggle} label={label} />
      <button type="button" className="gear-btn shrink-0" onClick={onGear} aria-label={`Настроить ${label}`}>
        <Icon name="settings" size={13} />
      </button>
    </div>
  );
}

function DelayScale({
  delay,
  disabled,
  onTest,
}: {
  delay: number | null;
  disabled?: boolean;
  onTest: () => void;
}) {
  const segments = 16;
  const active =
    delay === null ? 0 : Math.max(1, Math.min(segments, Math.round(segments - delay / 22)));
  const fillColor =
    delay === null
      ? "var(--item)"
      : delay < 130
        ? "var(--ping-ok)"
        : delay < 260
          ? "var(--warn)"
          : "var(--danger)";
  return (
    <button
      type="button"
      className="segments"
      disabled={disabled}
      onClick={onTest}
      aria-label={delay === null ? "Замерить задержку сервера" : `Задержка ${delay} мс — нажать для повторного замера`}
      title={disabled ? "Выполняется замер…" : "Нажмите для замера пинга"}
    >
      {Array.from({ length: segments }, (_, i) => (
        <span
          key={i}
          className="segment"
          style={{
            height: 16,
            background: i < active ? fillColor : "var(--item)",
            opacity: i < active ? 0.55 + (0.45 * (i + 1)) / segments : 1,
          }}
        />
      ))}
    </button>
  );
}

export function trafficTotals(rows: AppTrafficRow[]): { down: number; up: number } {
  return rows.reduce(
    (acc, row) => ({ down: acc.down + row.down_bytes, up: acc.up + row.up_bytes }),
    { down: 0, up: 0 },
  );
}

export type { ServerNode, Action };
