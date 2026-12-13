import type { ReactNode } from "react";
import { useEffect, useState } from "react";

export function GlassCard({
  children,
  className = "",
  radius = 18,
  onClick,
}: {
  children: ReactNode;
  className?: string;
  radius?: number;
  onClick?: () => void;
}) {
  return (
    <div
      className={`glass ${className}`}
      style={{ borderRadius: radius, padding: radius >= 14 ? 16 : 14 }}
      onClick={onClick}
    >
      {children}
    </div>
  );
}

export function Nested({
  children,
  className = "",
  radius = 10,
  style,
}: {
  children: ReactNode;
  className?: string;
  radius?: number;
  style?: React.CSSProperties;
}) {
  return (
    <div className={`glass-2 ${className}`} style={{ borderRadius: radius, ...style }}>
      {children}
    </div>
  );
}

export function SectionLabel({ children }: { children: ReactNode }) {
  return <div className="section-label">{children}</div>;
}

export function Toggle({
  checked,
  onChange,
  disabled,
  label,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label ?? "Переключатель"}
      disabled={disabled}
      className="toggle"
      onClick={() => onChange(!checked)}
      style={disabled ? { opacity: 0.55, cursor: "default" } : undefined}
    />
  );
}

export function PillSwitch<T extends string | number | boolean>({
  options,
  value,
  onChange,
  style,
}: {
  options: Array<{ value: T; label: ReactNode; title?: string }>;
  value: T;
  onChange: (next: T) => void;
  style?: React.CSSProperties;
}) {
  return (
    <div className="pill-switch" style={style}>
      {options.map((opt) => (
        <button
          key={String(opt.value)}
          type="button"
          title={opt.title}
          className={`pill-option ${opt.value === value ? "active" : ""}`}
          onClick={() => onChange(opt.value)}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}

export function FieldRow({
  title,
  subtitle,
  children,
  className = "",
  onClick,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  children?: ReactNode;
  className?: string;
  onClick?: () => void;
}) {
  return (
    <div className={`field-row ${className}`} onClick={onClick}>
      <div className="min-w-0 flex-1">
        <div className="text-[13.5px] leading-snug" style={{ color: "var(--text-1)" }}>
          {title}
        </div>
        {subtitle ? (
          <div className="text-[11.5px] leading-snug mt-0.5" style={{ color: "var(--text-muted)" }}>
            {subtitle}
          </div>
        ) : null}
      </div>
      {children}
    </div>
  );
}

export function ProgressBar({ value, color }: { value: number; color?: string }) {
  return (
    <div className="progress">
      <span
        style={{
          width: `${Math.max(0, Math.min(1, value)) * 100}%`,
          ...(color ? { background: color } : {}),
        }}
      />
    </div>
  );
}

export function PageTitle({ children, right }: { children: ReactNode; right?: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3 shrink-0">
      <h1 className="page-title truncate">{children}</h1>
      {right}
    </div>
  );
}

export function Tooltip({
  tip,
  placement = "top",
  children,
  className = "",
}: {
  tip: string;
  placement?: "top" | "right" | "bottom";
  children: ReactNode;
  className?: string;
}) {
  const posCls =
    placement === "right"
      ? "tooltip-right"
      : placement === "bottom"
        ? "tooltip-bottom"
        : "";
  return (
    <span className={`tooltip-host ${posCls} inline-flex ${className}`} data-tip={tip}>
      {children}
    </span>
  );
}

export function useTicker(intervalMs = 1000, enabled = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!enabled) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs, enabled]);
  return now;
}
