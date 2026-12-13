import { ArrowDownToLine } from "lucide-react";
import type { Tab, UpdateState } from "../types";
import { Icon, type IconName } from "./Icons";
import { Tooltip } from "./ui";

const TOP_NAV: Array<{ tab: Tab; icon: IconName; label: string }> = [
  { tab: "home", icon: "home", label: "Главная" },
  { tab: "servers", icon: "servers", label: "Серверы" },
  { tab: "zapret", icon: "zapret", label: "Zapret 2.0" },
  { tab: "traffic", icon: "traffic", label: "Трафик приложений" },
  { tab: "logs", icon: "logs", label: "Логи" },
];

const BOTTOM_NAV: Array<{ tab: Tab; icon: IconName; label: string }> = [
  { tab: "updates", icon: "updates", label: "Обновления" },
  { tab: "settings", icon: "settings", label: "Настройки" },
];

export function Sidebar({
  tab,
  onNavigate,
  updateState,
}: {
  tab: Tab;
  onNavigate: (tab: Tab) => void;
  updateState: UpdateState;
}) {
  const updateBadge =
    typeof updateState === "object" &&
    ("Downloading" in updateState || "Downloaded" in updateState);

  return (
    <aside className="sidebar glass">
      <Tooltip tip="ASTAT • 85 At" placement="right">
        <button
          type="button"
          className="logo-tile rgb-focus"
          onClick={() => onNavigate("home")}
          aria-label="ASTAT"
        >
          <div className="flex flex-col items-center justify-center leading-none">
            <span className="font-mono text-[9px] font-bold tracking-wider" style={{ color: "var(--text-2)" }}>
              85
            </span>
            <span className="font-display text-[14px] font-bold" style={{ color: "var(--accent)" }}>
              At
            </span>
          </div>
        </button>
      </Tooltip>

      <div className="flex flex-col items-center gap-1.5 mt-4 flex-1">
        {TOP_NAV.map((item) => (
          <NavTile
            key={item.tab}
            active={tab === item.tab}
            icon={item.icon}
            label={item.label}
            onClick={() => onNavigate(item.tab)}
          />
        ))}
      </div>

      <div className="flex flex-col items-center gap-1.5">
        {BOTTOM_NAV.map((item) => (
          <NavTile
            key={item.tab}
            active={tab === item.tab}
            icon={item.icon}
            label={item.label}
            badge={item.tab === "updates" && updateBadge}
            onClick={() => onNavigate(item.tab)}
          />
        ))}
      </div>
    </aside>
  );
}

function NavTile({
  active,
  icon,
  label,
  badge,
  onClick,
}: {
  active: boolean;
  icon: IconName;
  label: string;
  badge?: boolean;
  onClick: () => void;
}) {
  return (
    <Tooltip tip={label} placement="right">
      <button
        type="button"
        className={`nav-tile ${active ? "active rgb-focus" : ""}`}
        onClick={onClick}
        aria-label={label}
        aria-current={active ? "page" : undefined}
      >
        {icon === "updates" ? (
          <ArrowDownToLine size={19} strokeWidth={1.75} aria-hidden="true" />
        ) : (
          <Icon name={icon} size={19} />
        )}
        {badge ? <span className="nav-indicator" /> : null}
      </button>
    </Tooltip>
  );
}
