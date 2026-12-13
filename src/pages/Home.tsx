import { useEffect, useRef, useState } from "react";
import type { Action, AppSettings, AppTrafficRow, ServerNode, UiSnapshot } from "../types";
import type { PageProps } from "./types";
import { formatDuration, formatRate, cleanNodeName, protocolChip } from "../lib/format";
import { CountryFlag, Icon } from "../components/Icons";
import { Toggle, useTicker } from "../components/ui";

export interface HomeProps extends PageProps {
  paused: boolean;
}

function connectionLabel(connection: UiSnapshot["connection"], mode: AppSettings["connection_mode"]): string {
  if (connection === "Disconnected") return "Отключено";
  if (connection === "Connecting") return "Подключение...";
  if (connection === "Connected") {
    const label = mode === "VpnTun" ? "TUN Mode" : mode === "SystemProxy" ? "System proxy" : "Local";
    return `Подключено · ${label}`;
  }
  return connection.Error;
}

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
  meta,
  act,
  navigate,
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

  const [rippleKey, setRippleKey] = useState(0);
  const prevConnRef = useRef(snapshot.connection);

  useEffect(() => {
    if (snapshot.connection === "Connected" && prevConnRef.current !== "Connected") {
      setRippleKey((k) => k + 1);
    }
    prevConnRef.current = snapshot.connection;
  }, [snapshot.connection]);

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

  const handlePrimaryPower = () => {
    if (isActive) {
      act("Disconnect");
    } else if (snapshot.nodes.length === 0) {
      navigate("servers");
    } else {
      act("ConnectSelected");
    }
  };

  return (
    <div className="page">
      <div className="page-scroll pr-0.5 flex flex-col gap-3">
        {/* Compact Header */}
        <div className="flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <h1 className="page-title">ASTAT</h1>
            <span className="chip font-mono shrink-0">{meta.elementSymbol || "85 At"}</span>
          </div>
          {!snapshot.is_admin ? (
            <button
              type="button"
              className="btn btn-glass h-[28px] px-2.5 text-[11px]"
              style={{ color: "var(--warn)" }}
              onClick={() => act("RelaunchElevated")}
              title="Для TUN Mode и Local DPI требуются права администратора"
            >
              <Icon name="shield" size={12} />
              UAC Admin
            </button>
          ) : null}
        </div>

        {/* Top Bento Row: Connection Card + Compact Switches Card */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 shrink-0">
          {/* Left Hero Connection Panel */}
          <div
            className="glass md:col-span-7 relative overflow-hidden flex flex-col justify-between"
            style={{ borderRadius: 12, padding: 16, minHeight: 192 }}
          >
            {/* Status + Timer */}
            <div className="flex items-center gap-2 relative z-10">
              <span
                className={`dot ${isConnected ? "dot-live" : ""}`}
                style={{ background: dotColor }}
              />
              <span
                className="text-[12.5px] font-semibold truncate flex-1"
                style={{ color: isErrored ? "var(--danger)" : "var(--text-2)" }}
              >
                {connectionLabel(snapshot.connection, settings.connection_mode)}
              </span>
              <span className="font-mono text-[12px] tabular-nums" style={{ color: "var(--text-muted)" }}>
                {formatDuration(elapsed)}
              </span>
            </div>

            {/* Node Identity + Power Button with Concentric Ripple */}
            <div className="flex items-center gap-4 my-3.5 relative z-10">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2.5 min-w-0">
                  <CountryFlag code={selected?.country_code} size={30} />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span
                        className="truncate font-semibold text-[18px] leading-tight min-w-0"
                        style={{ color: "var(--text-1)" }}
                      >
                        {selected ? cleanNodeName(selected.name, selected.country_code) : "Сервер не выбран"}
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
                            name={settings.favorite_server_ids.includes(selected.id) ? "star-filled" : "star"}
                            size={14}
                          />
                        </button>
                      ) : null}
                    </div>
                    {selected ? (
                      <div className="flex items-center gap-2 mt-1 min-w-0">
                        <span className="chip shrink-0">{protocolChip(selected)}</span>
                        <span
                          className="font-mono text-[11px] tabular-nums truncate"
                          style={{ color: "var(--text-muted)" }}
                        >
                          {selected.server}:{selected.port}
                        </span>
                      </div>
                    ) : null}
                  </div>
                </div>
              </div>

              {/* Power Control + Concentric Ripple Rings */}
              <div className="flex items-center gap-2 shrink-0">
                <div className="power-wrap">
                  {!paused && rippleKey > 0 ? (
                    <>
                      <span key={`r1-${rippleKey}`} className="ripple-ring" style={{ animationDelay: "0ms" }} />
                      <span key={`r2-${rippleKey}`} className="ripple-ring" style={{ animationDelay: "180ms" }} />
                      <span key={`r3-${rippleKey}`} className="ripple-ring" style={{ animationDelay: "360ms" }} />
                    </>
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
                          ? "Добавить узел"
                          : "Подключить"
                    }
                    title={
                      isActive
                        ? "Отключить"
                        : snapshot.nodes.length === 0
                          ? "Добавить узел"
                          : "Подключить"
                    }
                  >
                    <Icon name={snapshot.nodes.length === 0 && !isActive ? "plus" : "power"} size={22} />
                  </button>
                </div>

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

            {/* Server Selector Strip */}
            <button
              type="button"
              className="relative z-10 flex items-center gap-2 w-full h-[34px] px-3 text-left rounded-[8px] transition-colors row-hover"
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
                  ? `Выбрать узел (${snapshot.nodes.length})...`
                  : "Добавить подписку или узел..."}
              </span>
              <Icon name="chevron-right" size={14} className="shrink-0" />
            </button>
          </div>

          {/* Right Switches Panel with 1px Dividers */}
          <div
            className="glass md:col-span-5 flex flex-col justify-between overflow-hidden"
            style={{ borderRadius: 12 }}
          >
            <CompactSwitchRow
              label="TUN Mode"
              tag={tunOn ? "Wintun" : "Proxy"}
              on={tunOn}
              onToggle={() => act({ SetConnectionMode: tunOn ? "SystemProxy" : "VpnTun" })}
              onGear={() => navigate("settings")}
            />
            <div className="divider" />
            <CompactSwitchRow
              label="Smart Routing"
              tag={smartOn ? "Без РФ" : settings.routing_mode === "OnlyRu" ? "Только РФ" : "Global"}
              on={smartOn}
              onToggle={() => act({ SetRoutingMode: smartOn ? "Global" : "AllExceptRu" })}
              onGear={() => navigate("settings")}
            />
            <div className="divider" />
            <CompactSwitchRow
              label="Zapret DPI"
              tag={`${settings.selected_zapret_preset}${settings.telegram_dpi_enabled ? " +TG" : ""}`}
              on={zapOn}
              onToggle={() => act({ ToggleZapret: !zapOn })}
              onGear={() => navigate("zapret")}
            />
          </div>
        </div>

        {/* Dense Telemetry & Tools Bento Strip */}
        <div
          className="glass grid grid-cols-1 sm:grid-cols-12 overflow-hidden shrink-0"
          style={{ borderRadius: 12 }}
        >
          {/* Speed */}
          <div
            className="sm:col-span-5 flex items-center justify-between gap-3 px-4 py-3.5 sm:border-r"
            style={{ borderColor: "var(--glass-border)" }}
          >
            <div className="min-w-0">
              <div className="section-label">СКОРОСТЬ КАНАЛА</div>
              <div className="flex items-center gap-3 mt-1.5 font-mono text-[13px] tabular-nums">
                <span className="inline-flex items-center gap-1" style={{ color: "var(--text-1)" }}>
                  <Icon name="arrow-down" size={13} style={{ color: "var(--accent)" }} />
                  {formatRate(down)}
                </span>
                <span className="inline-flex items-center gap-1" style={{ color: "var(--text-2)" }}>
                  <Icon name="arrow-up" size={13} style={{ color: "var(--text-2)" }} />
                  {formatRate(up)}
                </span>
              </div>
            </div>
            <button
              type="button"
              className="btn btn-glass h-[30px] px-2.5 text-[11.5px] tabular-nums shrink-0"
              onClick={() => navigate("traffic")}
            >
              Трафик ({snapshot.app_traffic.length})
            </button>
          </div>

          {/* Ping */}
          <div
            className="sm:col-span-4 flex flex-col justify-center px-4 py-3.5 border-t sm:border-t-0 sm:border-r"
            style={{ borderColor: "var(--glass-border)" }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="section-label">ЗАДЕРЖКА</span>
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
            <div className="flex items-center gap-3 mt-1.5">
              <div className="flex items-baseline gap-1 shrink-0">
                <span
                  className="font-mono font-bold text-[18px] leading-none tabular-nums"
                  style={{ color: pingColor }}
                >
                  {delay === null ? "—" : Math.round(ping)}
                </span>
                <span className="font-mono text-[11px]" style={{ color: "var(--text-muted)" }}>
                  ms
                </span>
              </div>
              <div className="flex-1 min-w-0" onClick={() => act("TestAllDelays")}>
                <DelayScale delay={delay} />
              </div>
            </div>
          </div>

          {/* Diagnostic & DPI Tools */}
          <div
            className="sm:col-span-3 flex items-center justify-between gap-2 px-4 py-3.5 border-t sm:border-t-0"
            style={{ borderColor: "var(--glass-border)" }}
          >
            {onOpenPulse ? (
              <button
                type="button"
                className="btn btn-glass flex-1 h-[34px] px-2.5 text-[11.5px] tabular-nums"
                onClick={onOpenPulse}
                title="Открыть диагностику канала ASTAT Pulse («До / После»)"
              >
                <Icon name="gauge" size={13} style={{ color: "var(--accent)" }} />
                <span className="truncate">
                  {snapshot.pulse.verdict
                    ? `Pulse ${snapshot.pulse.verdict.score.toFixed(1)}`
                    : "ASTAT Pulse"}
                </span>
              </button>
            ) : null}
            <button
              type="button"
              className="btn btn-glass h-[34px] px-2.5 text-[11.5px] shrink-0"
              onClick={() => navigate("zapret")}
              title="Стратегии Zapret 2.0"
            >
              <Icon name="sliders" size={13} style={{ color: snapshot.zapret_running ? "var(--ping-ok)" : "var(--text-2)" }} />
              DPI
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function CompactSwitchRow({
  label,
  tag,
  on,
  onToggle,
  onGear,
}: {
  label: string;
  tag: string;
  on: boolean;
  onToggle: () => void;
  onGear: () => void;
}) {
  return (
    <div className="switch-row-compact flex-1">
      <div className="flex-1 min-w-0 flex items-center gap-2">
        <span className="text-[13px] font-semibold truncate" style={{ color: "var(--text-1)" }}>
          {label}
        </span>
        <span className="chip shrink-0 truncate max-w-[110px]" title={tag}>
          {tag}
        </span>
      </div>
      <Toggle checked={on} onChange={onToggle} label={label} />
      <button type="button" className="gear-btn shrink-0" onClick={onGear} aria-label={`Настроить ${label}`}>
        <Icon name="settings" size={13} />
      </button>
    </div>
  );
}

function DelayScale({ delay }: { delay: number | null }) {
  const segments = 14;
  const active = delay === null ? 0 : Math.max(1, Math.min(segments, Math.round(segments - delay / 26)));
  const fillColor =
    delay === null
      ? "var(--item)"
      : delay < 130
        ? "var(--ping-ok)"
        : delay < 260
          ? "var(--warn)"
          : "var(--danger)";
  return (
    <div className="segments" title="Нажмите для замера пинга">
      {Array.from({ length: segments }, (_, i) => (
        <span
          key={i}
          className="segment"
          style={{
            background: i < active ? fillColor : "var(--item)",
            opacity: i < active ? 0.55 + (0.45 * (i + 1)) / segments : 1,
          }}
        />
      ))}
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
