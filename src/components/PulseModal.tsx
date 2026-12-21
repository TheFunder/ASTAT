import { useEffect, useState } from "react";
import type {
  Action,
  LeakAuditResult,
  PulseSample,
  PulseState,
  RoutingMode,
} from "../types";
import { runWebRtcStunProbe, type WebRtcProbeResult } from "../lib/webrtcProbe";
import { Icon } from "./Icons";
import { Nested, ProgressBar } from "./ui";

export function PulseModal({
  open,
  pulse,
  leakAudit,
  leakAuditRunning = false,
  isConnected,
  zapretRunning,
  routingMode,
  act,
  onOpenServers,
  onClose,
}: {
  open: boolean;
  pulse: PulseState;
  leakAudit?: LeakAuditResult | null;
  leakAuditRunning?: boolean;
  isConnected: boolean;
  zapretRunning: boolean;
  routingMode: RoutingMode;
  act: (action: Action) => void;
  onOpenServers: () => void;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const [webrtcProbe, setWebrtcProbe] = useState<WebRtcProbeResult | null>(null);
  const [webrtcBusy, setWebrtcBusy] = useState(false);

  const handleRunLeakAudit = () => {
    act("RunLeakAudit");
    setWebrtcBusy(true);
    void runWebRtcStunProbe()
      .then((res) => setWebrtcProbe(res))
      .finally(() => setWebrtcBusy(false));
  };

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const busy =
    pulse.stage === "RunningBaseline" || pulse.stage === "RunningActive";

  const errText =
    typeof pulse.stage === "object" && "Error" in pulse.stage ? pulse.stage.Error : null;

  const verdict = pulse.verdict;
  const scoreColor =
    !verdict
      ? "var(--text-2)"
      : verdict.score >= 8.5
        ? "#34d399"
        : verdict.score >= 6.8
          ? "var(--accent)"
          : verdict.score >= 4.5
            ? "var(--warn)"
            : "var(--danger)";

  const hasActiveRoute = isConnected || zapretRunning;

  const handleHint = (kind: string) => {
    if (kind === "switch_node") {
      onClose();
      onOpenServers();
      return;
    }
    if (kind === "enable_smart_ru") {
      if (routingMode !== "AllExceptRu") {
        act({ SetRoutingMode: "AllExceptRu" });
      }
      return;
    }
    if (kind === "enable_telegram_dpi") {
      act({ SetTelegramDpiEnabled: true });
      return;
    }
    if (kind === "copy_report" && verdict?.anonymized_report) {
      navigator.clipboard
        ?.writeText(verdict.anonymized_report)
        .then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1800);
        })
        .catch(() => undefined);
    }
  };

  return (
    <div
      className="modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-label="ASTAT Pulse диагностика"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-card w-[760px] max-w-full" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-body">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <span className="badge-new">ASTAT PULSE</span>
                <span className="font-mono text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                  Движок «До / После»
                </span>
              </div>
              <h2 className="font-display font-semibold text-[20px] mt-1.5" style={{ color: "var(--text-1)" }}>
                Диагностика маршрута и разблокировки
              </h2>
            </div>

            <button
              type="button"
              className="icon-btn shrink-0"
              onClick={onClose}
              aria-label="Закрыть диагностику"
            >
              <Icon name="x" size={16} />
            </button>
          </div>

          {/* Action toolbar */}
          <div className="flex flex-wrap items-center gap-2 mt-4">
            <button
              type="button"
              className={`btn h-[34px] px-4 ${!hasActiveRoute ? "btn-accent" : "btn-glass"}`}
              disabled={busy || hasActiveRoute}
              onClick={() => act({ RunPulseBaseline: { force_refresh: true } })}
            >
              <Icon name="gauge" size={15} />
              Замерить прямой канал (До)
            </button>
            <button
              type="button"
              className={`btn h-[34px] px-4 ${hasActiveRoute ? "btn-accent" : "btn-glass"}`}
              disabled={busy || !hasActiveRoute}
              onClick={() => act("RunPulseActive")}
            >
              Замерить активный маршрут (После)
            </button>
            <button
              type="button"
              className="btn btn-glass h-[34px] px-4"
              disabled={leakAuditRunning || webrtcBusy}
              onClick={handleRunLeakAudit}
            >
              <Icon name="shield" size={14} />
              {leakAuditRunning || webrtcBusy ? "Проверка утечек…" : "Проверка утечек (STUN / DNS)"}
            </button>
            {busy ? (
              <button
                type="button"
                className="btn btn-danger-ghost h-[36px] ml-auto"
                onClick={() => act("CancelPulse")}
              >
                Отменить
              </button>
            ) : pulse.baseline || pulse.active ? (
              <button
                type="button"
                className="btn btn-glass h-[36px] ml-auto"
                onClick={() => act("ResetPulse")}
              >
                Сбросить
              </button>
            ) : null}
          </div>

          {hasActiveRoute && !busy ? (
            <div
              className="mt-2.5 rounded-[8px] px-3.5 py-2 text-[12px]"
              style={{
                background: "var(--accent-soft)",
                color: "var(--accent)",
                border: "1px solid color-mix(in srgb, var(--accent) 28%, transparent)",
              }}
            >
              Отключите маршрут на главной, чтобы замерить чистый канал провайдера
            </div>
          ) : null}

        {/* Progress / Error */}
        {busy || pulse.current_step ? (
          <Nested radius={8} className="mt-3 p-3">
            <div className="flex items-center justify-between gap-2 text-[12px]">
              <span style={{ color: errText ? "var(--danger)" : "var(--text-2)" }}>
                {errText ?? (pulse.current_step || "Готово к диагностике")}
              </span>
              <span className="font-mono tabular-nums text-[11px]" style={{ color: "var(--text-muted)" }}>
                {pulse.progress_pct}%
              </span>
            </div>
            <div className="mt-2">
              <ProgressBar
                value={pulse.progress_pct / 100}
                color={errText ? "var(--danger)" : undefined}
              />
            </div>
          </Nested>
        ) : null}

        {/* Verdict Hero */}
        {verdict ? (
          <Nested radius={12} className="mt-3.5 p-4">
            <div className="flex flex-col sm:flex-row sm:items-center gap-4">
              <div
                className="shrink-0 w-[86px] h-[72px] rounded-[8px] flex flex-col items-center justify-center"
                style={{
                  background: "var(--item)",
                  border: `1px solid color-mix(in srgb, ${scoreColor} 45%, transparent)`,
                }}
              >
                <div
                  className="font-mono font-bold text-[24px] leading-none tabular-nums"
                  style={{ color: scoreColor }}
                >
                  {verdict.score.toFixed(1)}
                </div>
                <div className="font-mono text-[10px] mt-1" style={{ color: "var(--text-muted)" }}>
                  из 10.0
                </div>
              </div>

              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[14.5px] font-semibold" style={{ color: "var(--text-1)" }}>
                    {verdict.headline}
                  </span>
                  <span
                    className="chip"
                    style={{
                      background: `color-mix(in srgb, ${scoreColor} 16%, transparent)`,
                      color: scoreColor,
                    }}
                  >
                    {verdict.grade}
                  </span>
                </div>
                <div className="text-[12.5px] mt-1" style={{ color: "var(--text-2)" }}>
                  {verdict.summary}
                </div>
                {verdict.findings.length > 0 ? (
                  <div className="flex flex-col gap-1 mt-2">
                    {verdict.findings.map((f) => (
                      <div key={f} className="text-[11.5px]" style={{ color: "var(--text-muted)" }}>
                        • {f}
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            </div>

            {verdict.hints.length > 0 ? (
              <div className="flex flex-wrap gap-2 mt-3.5 pt-3" style={{ borderTop: "1px solid var(--item)" }}>
                {verdict.hints.map((hint) => {
                  const isCopy = hint.action_kind === "copy_report";
                  return (
                    <button
                      key={hint.id}
                      type="button"
                      className={`btn h-[32px] px-3.5 text-[11.5px] ${
                        isCopy ? "btn-glass" : "btn-muted"
                      }`}
                      onClick={() => handleHint(hint.action_kind)}
                    >
                      {isCopy && copied ? "Отчёт скопирован" : hint.label}
                    </button>
                  );
                })}
              </div>
            ) : null}
          </Nested>
        ) : null}

        {/* Before / After comparison cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mt-3.5">
          <SampleCard
            title="До (Прямой канал)"
            sample={pulse.baseline}
            emptyHint="Отключите маршрут на главной и нажмите «Замерить прямой канал (До)»."
          />
          <SampleCard
            title="После (Активный маршрут)"
            sample={pulse.active}
            baseline={pulse.baseline}
            emptyHint={
              hasActiveRoute
                ? "Нажмите «Замерить активный маршрут (После)»."
                : "Подключите сервер или включите Zapret 2.0 для сравнения."
            }
          />
        </div>

        {/* Leak Audit (IPv4 / IPv6 / DNS / WebRTC STUN) */}
        {leakAudit || webrtcProbe || leakAuditRunning || webrtcBusy ? (
          <Nested radius={12} className="mt-3.5 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="section-label">ПРОВЕРКА УТЕЧЕК (IPv4 / IPv6 / DNS / WebRTC STUN)</span>
              {leakAudit ? (
                <span
                  className={leakAudit.has_leak || leakAudit.webrtc_risk ? "badge-warn" : "chip"}
                  style={
                    leakAudit.has_leak || leakAudit.webrtc_risk
                      ? undefined
                      : { background: "rgba(16, 185, 129, 0.14)", color: "var(--ping-ok)" }
                  }
                >
                  {leakAudit.has_leak ? "Обнаружен риск утечки" : "Чисто"}
                </span>
              ) : null}
            </div>

            {leakAudit?.summary ? (
              <div className="text-[12px] mt-1.5" style={{ color: "var(--text-2)" }}>
                {leakAudit.summary}
              </div>
            ) : null}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 mt-3">
              <MetricCell
                label="IPv4"
                value={leakAudit?.ipv4 ?? (leakAuditRunning ? "…" : "—")}
              />
              <MetricCell
                label="IPv6"
                value={leakAudit?.ipv6 ?? (leakAuditRunning ? "…" : "Не обнаружен")}
              />
              <MetricCell
                label="DNS статус"
                value={
                  leakAudit
                    ? leakAudit.dns_leak_warning
                      ? "Внимание"
                      : "Защищён"
                    : leakAuditRunning
                      ? "…"
                      : "—"
                }
              />
            </div>

            <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
              <span style={{ color: "var(--text-muted)" }}>STUN (ядро):</span>
              {leakAudit && leakAudit.stun_ips.length > 0 ? (
                leakAudit.stun_ips.map((ip) => (
                  <span key={`core-${ip}`} className="chip">{ip}</span>
                ))
              ) : (
                <span style={{ color: "var(--text-muted)" }}>{leakAuditRunning ? "проверка…" : "—"}</span>
              )}
            </div>

            <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
              <span style={{ color: "var(--text-muted)" }}>WebRTC STUN (клиент):</span>
              {webrtcProbe && webrtcProbe.ips.length > 0 ? (
                webrtcProbe.ips.map((ip) => (
                  <span
                    key={`rtc-${ip}`}
                    className={
                      leakAudit?.ipv4 && ip !== leakAudit.ipv4 ? "badge-warn" : "chip"
                    }
                  >
                    {ip}
                  </span>
                ))
              ) : (
                <span style={{ color: "var(--text-muted)" }}>
                  {webrtcBusy ? "проверка…" : webrtcProbe?.error ?? "Публичные кандидаты не раскрыты"}
                </span>
              )}
            </div>
          </Nested>
        ) : null}

        <div className="mt-3 text-[11px] leading-relaxed" style={{ color: "var(--text-muted)" }}>
          Диагностика обращается к внешним сервисам проверки (ipwho.is, api.ip.sb, httpbin.org) для
          измерения скорости и доступности. Учётные данные и IP-адреса не сохраняются в отчёте.
        </div>
        </div>
      </div>
    </div>
  );
}

function SampleCard({
  title,
  sample,
  baseline,
  emptyHint,
}: {
  title: string;
  sample: PulseSample | null;
  baseline?: PulseSample | null;
  emptyHint: string;
}) {
  if (!sample) {
    return (
      <Nested radius={12} className="p-4 flex flex-col justify-center min-h-[170px]">
        <div className="section-label">{title}</div>
        <div className="text-[12px] mt-2" style={{ color: "var(--text-muted)" }}>
          {emptyHint}
        </div>
      </Nested>
    );
  }

  const downDelta =
    baseline?.download_mbps && sample.download_mbps
      ? Math.round(((sample.download_mbps - baseline.download_mbps) / baseline.download_mbps) * 100)
      : null;

  return (
    <Nested radius={12} className="p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="section-label">{title}</span>
        <span className="chip">{sample.country_code ?? "—"}</span>
      </div>
      <div className="text-[12px] truncate mt-1" style={{ color: "var(--text-2)" }} title={sample.isp ?? undefined}>
        {sample.mode_label} {sample.isp ? `• ${sample.isp}` : ""}
      </div>

      <div className="grid grid-cols-3 gap-2 mt-3">
        <MetricCell
          label="Download"
          value={sample.download_mbps !== null ? `${sample.download_mbps.toFixed(1)} Mbps` : "—"}
          delta={downDelta !== null ? `${downDelta >= 0 ? "+" : ""}${downDelta}%` : undefined}
        />
        <MetricCell
          label="Upload"
          value={sample.upload_mbps !== null ? `${sample.upload_mbps.toFixed(1)} Mbps` : "—"}
        />
        <MetricCell
          label="Ping / Loss"
          value={sample.ping_ms !== null ? `${sample.ping_ms} ms` : "—"}
          delta={`J ${sample.jitter_ms ?? 0}ms • L ${sample.packet_loss_pct}%`}
        />
      </div>

      <div className="mt-3 pt-2.5 flex flex-wrap gap-1.5" style={{ borderTop: "1px solid var(--item)" }}>
        {sample.services.map((svc) => (
          <span
            key={svc.id}
            title={`${svc.category.toUpperCase()} • ${svc.detail}${svc.latency_ms ? ` (${svc.latency_ms} ms)` : ""}`}
            className="chip tabular-nums"
            style={{
              height: 21,
              fontSize: 10,
              background: svc.reachable
                ? "rgba(52, 211, 153, 0.14)"
                : "rgba(248, 113, 113, 0.14)",
              color: svc.reachable ? "#34d399" : "var(--danger)",
            }}
          >
            {svc.label}
            {svc.latency_ms ? ` ${svc.latency_ms}ms` : ""}
          </span>
        ))}
      </div>
    </Nested>
  );
}

function MetricCell({
  label,
  value,
  delta,
}: {
  label: string;
  value: string;
  delta?: string;
}) {
  return (
    <div className="rounded-[8px] p-2" style={{ background: "var(--item)" }}>
      <div className="text-[10px] font-mono uppercase" style={{ color: "var(--text-muted)" }}>
        {label}
      </div>
      <div className="font-mono font-semibold text-[12.5px] tabular-nums mt-0.5 truncate" style={{ color: "var(--text-1)" }}>
        {value}
      </div>
      {delta ? (
        <div className="font-mono text-[10px] tabular-nums truncate mt-0.5" style={{ color: "var(--text-muted)" }}>
          {delta}
        </div>
      ) : null}
    </div>
  );
}
