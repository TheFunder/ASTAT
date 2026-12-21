import { useEffect, useState } from "react";
import type { Subscription, Tab } from "../types";
import {
  windowHide,
  windowIsMaximized,
  windowMinimize,
  windowStartDrag,
  windowToggleMaximize,
} from "../lib/api";
import { brandLabel } from "../lib/format";
import { Icon } from "./Icons";
import { Tooltip } from "./ui";

export function Titlebar({
  dark,
  subscriptions,
  unread,
  announcementOpen = false,
  onToggleTheme,
  onOpenAnnouncement,
  onOpenPalette,
  onNavigate,
}: {
  dark: boolean;
  subscriptions: Subscription[];
  unread: boolean;
  announcementOpen?: boolean;
  onToggleTheme: () => void;
  onOpenAnnouncement: () => void;
  onOpenPalette?: () => void;
  onNavigate: (tab: Tab) => void;
}) {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    let alive = true;
    const sync = async () => {
      const next = await windowIsMaximized().catch(() => false);
      if (alive) setMaximized(next);
    };
    void sync();
    window.addEventListener("resize", sync);
    window.addEventListener("focus", sync);
    return () => {
      alive = false;
      window.removeEventListener("resize", sync);
      window.removeEventListener("focus", sync);
    };
  }, []);

  const rawProfile = subscriptions.find((s) => s.name.trim())?.name.trim() ?? "Профиль ASTAT";
  const profile = brandLabel(rawProfile);

  const handleHeaderDrag = (event: React.PointerEvent<HTMLElement>) => {
    if (event.button !== 0 || event.detail > 1) return;
    const target = event.target as HTMLElement | null;
    if (target?.closest("button, .profile-pill, .window-capsule")) return;
    event.preventDefault();
    void windowStartDrag();
  };

  const handleHeaderDoubleClick = (event: React.MouseEvent<HTMLElement>) => {
    const target = event.target as HTMLElement | null;
    if (target?.closest("button, .profile-pill, .window-capsule")) return;
    void windowToggleMaximize();
  };

  return (
    <header
      className="topbar shrink-0"
      onPointerDown={handleHeaderDrag}
      onDoubleClick={handleHeaderDoubleClick}
    >
      <button
        type="button"
        className="profile-pill"
        onClick={() => onNavigate("servers")}
        aria-label="Профиль и подписки"
        title={profile}
      >
        <span className="avatar shrink-0">
          <img
            src="/astat-logo.png"
            alt=""
            className="w-3.5 h-3.5 object-contain select-none"
            draggable={false}
          />
        </span>
        <span className="truncate min-w-0 text-[12.5px] font-semibold" style={{ color: "var(--text-1)" }}>
          {profile}
        </span>
        <Icon name="chevron-down" size={13} className="ml-auto shrink-0" />
      </button>

      <div className="flex-1 min-w-4 h-full" aria-hidden="true" />

      <div className="flex items-center gap-2 ml-auto relative z-10 shrink-0">
        {onOpenPalette ? (
          <Tooltip tip="Палитра команд (Ctrl+K)" placement="bottom">
            <button
              type="button"
              className="profile-pill px-2.5 gap-1.5"
              style={{ minHeight: 30, height: 30 }}
              onClick={onOpenPalette}
              aria-label="Открыть палитру команд"
            >
              <Icon name="search" size={13} style={{ color: "var(--text-muted)" }} />
              <span className="hide-narrow text-[11px]" style={{ color: "var(--text-muted)" }}>
                Поиск
              </span>
              <span className="kbd-hint">Ctrl+K</span>
            </button>
          </Tooltip>
        ) : null}
        <Tooltip tip="Уведомления" placement="bottom">
          <button
            type="button"
            className="icon-btn"
            onClick={onOpenAnnouncement}
            aria-label="Уведомления"
            aria-expanded={announcementOpen}
          >
            <Icon name="bell" size={17} />
            {unread ? (
              <span
                className="absolute rounded-full"
                style={{
                  top: 6,
                  right: 6,
                  width: 6,
                  height: 6,
                  background: "var(--accent)",
                  boxShadow: "0 0 8px var(--accent)",
                }}
              />
            ) : null}
          </button>
        </Tooltip>
        <Tooltip tip="Переключить тему" placement="bottom">
          <button
            type="button"
            className="icon-btn"
            onClick={onToggleTheme}
            aria-label="Переключить тему"
          >
            <Icon name={dark ? "sun" : "moon"} size={16} />
          </button>
        </Tooltip>

        <div className="window-capsule">
          <Tooltip tip="Свернуть" placement="bottom">
            <button
              type="button"
              className="window-slot"
              onClick={() => void windowMinimize()}
              aria-label="Свернуть"
            >
              <Icon name="minimize" size={15} />
            </button>
          </Tooltip>
          <Tooltip tip={maximized ? "Восстановить" : "Развернуть"} placement="bottom">
            <button
              type="button"
              className="window-slot"
              onClick={() => void windowToggleMaximize()}
              aria-label={maximized ? "Восстановить" : "Развернуть"}
            >
              <Icon name={maximized ? "restore" : "maximize"} size={14} />
            </button>
          </Tooltip>
          <Tooltip tip="Свернуть в трей" placement="bottom">
            <button
              type="button"
              className="window-slot close"
              onClick={() => void windowHide()}
              aria-label="Свернуть в трей"
            >
              <Icon name="close" size={15} />
            </button>
          </Tooltip>
        </div>
      </div>
    </header>
  );
}
