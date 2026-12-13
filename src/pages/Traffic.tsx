import { useEffect, useMemo, useRef, useState } from "react";
import { CONNECTION_MODES } from "../types";
import type { AppTrafficRow } from "../types";
import type { PageProps } from "./types";
import { connectionLabel, formatBytes, formatDuration, formatRate } from "../lib/format";
import { Icon } from "../components/Icons";
import {
  GlassCard,
  Nested,
  PageTitle,
  ProgressBar,
  SectionLabel,
  useTicker,
} from "../components/ui";

const MAX_RATE = 20 * 1024 * 1024;

function useSmoothNumber(target: number, rate = 9.5, paused = false): number {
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

function displayProcessName(raw: string): string {
  const trimmed = raw.trim().replace(/^"+|"+$/g, "");
  if (!trimmed) return "Фоновые службы";
  const cut = Math.max(trimmed.lastIndexOf("\\"), trimmed.lastIndexOf("/"));
  return cut >= 0 ? trimmed.slice(cut + 1) || trimmed : trimmed;
}

function RateStat({
  icon,
  label,
  value,
  color,
  progress,
}: {
  icon: "arrow-down" | "arrow-up";
  label: string;
  value: string;
  color: string;
  progress: number;
}) {
  return (
    <div className="stat-card glass" style={{ borderRadius: 20, padding: 16 }}>
      <div className="flex items-center gap-2 min-w-0">
        <Icon name={icon} size={13} className="shrink-0" style={{ color }} />
        <SectionLabel>{label}</SectionLabel>
      </div>
      <div
        className="font-mono text-[20px] leading-none mt-2.5 tabular-nums truncate"
        style={{ color }}
      >
        {value}
      </div>
      <div className="mt-auto pt-4">
        <ProgressBar value={progress} color={color} />
      </div>
    </div>
  );
}

function TrafficRow({ row, maxBytes }: { row: AppTrafficRow; maxBytes: number }) {
  const total = row.down_bytes + row.up_bytes;
  const name = displayProcessName(row.process_name);

  return (
    <Nested radius={14} className="row-hover" style={{ padding: "10px 12px" }}>
      <div className="flex items-center gap-2.5 min-w-0">
        <span
          className="text-[13.5px] font-semibold truncate min-w-0"
          style={{ color: "var(--text-1)" }}
          title={row.process_name}
        >
          {name}
        </span>
        <span className="mini-chip shrink-0">
          {row.active_connections > 0
            ? `${row.active_connections} соед.`
            : "за сессию"}
        </span>
        <span
          className="ml-auto shrink-0 font-mono text-[12.5px] tabular-nums"
          style={{ color: "var(--text-2)" }}
        >
          {formatBytes(total)}
        </span>
      </div>
      <div className="mt-2">
        <ProgressBar value={total / Math.max(1, maxBytes)} />
      </div>
    </Nested>
  );
}

export function TrafficPage({ snapshot, act, navigate, paused = false }: PageProps & { paused?: boolean }) {
  const now = useTicker(1000, !paused && snapshot.connection === "Connected");
  const settings = snapshot.settings;
  const down = useSmoothNumber(snapshot.download_bps, 9.5, paused);
  const up = useSmoothNumber(snapshot.upload_bps, 9.5, paused);
  const sessionTotal = snapshot.session_down + snapshot.session_up;
  const sessionSmooth = useSmoothNumber(sessionTotal, 9.5, paused);

  const connected = snapshot.connection === "Connected";
  const connecting = snapshot.connection === "Connecting";
  const errored = typeof snapshot.connection === "object";
  const dotColor = connected
    ? "var(--accent-dot)"
    : connecting
      ? "var(--warn)"
      : errored
        ? "var(--danger)"
        : "var(--text-muted)";

  const elapsed =
    connected && snapshot.connected_since
      ? Math.max(0, Math.floor(now / 1000) - snapshot.connected_since)
      : null;

  const modeLabel =
    CONNECTION_MODES.find((mode) => mode.id === settings.connection_mode)?.label ??
    settings.connection_mode;

  const rows = useMemo(
    () =>
      [...snapshot.app_traffic].sort(
        (a, b) =>
          b.down_bytes + b.up_bytes - (a.down_bytes + a.up_bytes) ||
          b.active_connections - a.active_connections ||
          a.process_name.localeCompare(b.process_name),
      ),
    [snapshot.app_traffic],
  );

  const topBytes = rows.reduce(
    (max, row) => Math.max(max, row.down_bytes + row.up_bytes),
    0,
  );

  return (
    <div className="page">
      <div className="page-scroll scroll-thin">
        <PageTitle>Трафик приложений</PageTitle>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 mt-2.5">
          <div className="flex items-center gap-2 min-w-0">
            <span
              className={`dot ${connected ? "dot-live" : ""}`}
              style={{ background: dotColor, color: dotColor }}
            />
            <span
              className="text-[13px] font-semibold truncate"
              style={{ color: errored ? "var(--danger)" : "var(--text-2)" }}
            >
              {connectionLabel(snapshot.connection, settings)}
            </span>
          </div>

          {elapsed !== null ? (
            <span
              className="font-mono text-[12px] tabular-nums"
              style={{ color: "var(--text-muted)" }}
            >
              {formatDuration(elapsed)}
            </span>
          ) : null}

          <button
            type="button"
            className="chip gap-1.5"
            onClick={() => navigate("settings")}
            title="Изменить режим подключения"
          >
            <Icon name="settings" size={11} />
            {modeLabel}
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mt-3.5">
          <RateStat
            icon="arrow-down"
            label="ЗАГРУЗКА"
            value={formatRate(down)}
            color="var(--accent)"
            progress={Math.sqrt(Math.min(1, Math.max(0, snapshot.download_bps / MAX_RATE)))}
          />
          <RateStat
            icon="arrow-up"
            label="ОТДАЧА"
            value={formatRate(up)}
            color="var(--text-1)"
            progress={Math.sqrt(Math.min(1, Math.max(0, snapshot.upload_bps / MAX_RATE)))}
          />

          <div className="stat-card glass" style={{ borderRadius: 20, padding: 16 }}>
            <div className="flex items-center gap-2 min-w-0">
              <Icon
                name="arrow-up-down"
                size={13}
                className="shrink-0"
                style={{ color: "var(--text-muted)" }}
              />
              <SectionLabel>СЕССИЯ</SectionLabel>
            </div>
            <div
              className="font-mono text-[20px] leading-none mt-2.5 tabular-nums truncate"
              style={{ color: "var(--text-1)" }}
            >
              {formatBytes(sessionSmooth)}
            </div>
            <div
              className="mt-auto pt-4 flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums"
              style={{ color: "var(--text-muted)" }}
            >
              <span>Вх: {formatBytes(snapshot.session_down)}</span>
              <span>Исх: {formatBytes(snapshot.session_up)}</span>
            </div>
          </div>
        </div>

        <div style={{ height: 14 }} />

        <GlassCard radius={22}>
          <SectionLabel>
            ТРАФИК ПРОЦЕССОВ ЗА СЕССИЮ ({snapshot.app_traffic.length})
          </SectionLabel>
          <div style={{ height: 10 }} />

          {rows.length === 0 ? (
            <div className="empty-card">
              Трафик приложений за текущую сессию пока не зафиксирован.
            </div>
          ) : (
            <div className="flex flex-col gap-1.5">
              {rows.map((row) => (
                <TrafficRow
                  key={row.process_name}
                  row={row}
                  maxBytes={topBytes}
                />
              ))}
            </div>
          )}
        </GlassCard>

        <div className="flex items-start gap-2 mt-3 text-[11.5px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
          <Icon
            name="traffic"
            size={13}
            className="shrink-0"
            style={{ marginTop: 2 }}
          />
          <span>
            Трафик считается по соединениям Clash API за текущую сессию. В списке —
            до 24 самых активных процессов.
          </span>
        </div>

        <div style={{ height: 4 }} />
      </div>
    </div>
  );
}
