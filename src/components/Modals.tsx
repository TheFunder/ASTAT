import { useEffect } from "react";
import type { UpdateState } from "../types";
import { APP_VERSION, formatBytes } from "../lib/format";
import { Icon } from "./Icons";
import { Markdown } from "./Markdown";
import { ProgressBar } from "./ui";

export const ANNOUNCEMENT = {
  id: `v${APP_VERSION}`,
  eyebrow: `ИСПРАВЛЕНИЕ • V${APP_VERSION}`,
  title: `ASTAT ${APP_VERSION}`,
  description:
    "Срочное исправление чёткости и рендера интерфейса: убрано искажение текста и иконок на стеклянных панелях, а также засвечивающее свечение под курсором.",
  items: [
    "Чёткий текст и иконки: полностью удалён SVG-фильтр преломления, вызывавший волнистые контуры, полосы и пикселизацию на боковой панели, главной карточке и в палитре команд.",
    "Чистая читаемость карточек при наведении: убрано яркое световое пятно поверх текста — заменено на деликатную подсветку рамки без потери контраста.",
  ],
  footer: `ASTAT · HOTFIX ${APP_VERSION}`,
};

export function AnnouncementModal({
  onClose,
  onLaunchPulse,
}: {
  onClose: () => void;
  onLaunchPulse?: () => void;
}) {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  return (
    <div
      className="modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-label={`Что нового в ASTAT ${APP_VERSION}`}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-card w-[600px] max-w-full" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-body" style={{ padding: "22px 24px 20px" }}>
          <div className="flex items-start justify-between gap-3">
            <div className="text-[10.5px] font-mono uppercase tracking-[0.16em]" style={{ color: "var(--text-muted)" }}>
              {ANNOUNCEMENT.eyebrow}
            </div>
            <button
              type="button"
              className="gear-btn"
              onClick={onClose}
              aria-label="Закрыть"
            >
              <Icon name="close" size={14} />
            </button>
          </div>
          <h2 className="font-display font-bold text-[24px] leading-tight mt-2" style={{ color: "var(--text-1)" }}>
            {ANNOUNCEMENT.title}
          </h2>
          <p className="text-[13px] leading-relaxed mt-2" style={{ color: "var(--text-2)" }}>
            {ANNOUNCEMENT.description}
          </p>
          <div className="flex flex-col gap-2 mt-4">
            {ANNOUNCEMENT.items.map((item) => (
              <div
                key={item}
                className="rounded-[8px] px-3.5 py-2.5 text-[12.5px] leading-relaxed"
                style={{ background: "var(--item)", color: "var(--text-1)" }}
              >
                {item}
              </div>
            ))}
          </div>
          <div className="flex items-center justify-between gap-3 mt-5">
            <div className="text-[10.5px] font-mono tracking-[0.08em]" style={{ color: "var(--text-footer)" }}>
              {ANNOUNCEMENT.footer}
            </div>
            <div className="flex items-center gap-2">
              {onLaunchPulse ? (
                <button
                  type="button"
                  className="btn btn-glass h-[38px] px-4"
                  onClick={() => {
                    onClose();
                    onLaunchPulse();
                  }}
                >
                  Открыть ASTAT Pulse
                </button>
              ) : null}
              <button type="button" className="btn btn-accent w-[112px] h-[36px]" onClick={onClose}>
                Готово
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function UpdateReadyModal({
  state,
  version,
  onInstall,
  onLater,
}: {
  state: Extract<UpdateState, { Downloaded: unknown }>;
  version: string;
  onInstall: () => void;
  onLater: () => void;
}) {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onLater();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onLater]);

  const tag = state.Downloaded.tag;
  const notes = state.Downloaded.notes?.trim() ?? "";
  return (
    <div
      className="modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-label="Обновление готово"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onLater();
      }}
    >
      <div className="modal-card w-[520px] max-w-full" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-body" style={{ padding: 22 }}>
          <div className="text-[10.5px] font-mono tracking-[0.1em]" style={{ color: "var(--accent)" }}>
            ОБНОВЛЕНИЕ ГОТОВО К УСТАНОВКЕ
          </div>
          <h2 className="font-display font-semibold text-[19px] mt-1" style={{ color: "var(--text-1)" }}>
            ASTAT {tag}
          </h2>
          <p className="text-[12.5px] mt-1" style={{ color: "var(--text-2)" }}>
            Текущая версия: v{version} → Новая: {tag}
          </p>
          {notes ? (
            <div
              className="rounded-[10px] p-3 mt-3 max-h-[220px] overflow-y-auto scroll-thin"
              style={{
                background: "var(--card-2)",
                border: "1px solid var(--glass-border)",
              }}
            >
              <Markdown text={notes} />
            </div>
          ) : null}
          <div className="flex gap-2 mt-4">
            <button type="button" className="btn btn-accent h-[38px] flex-1" onClick={onInstall}>
              Установить обновление
            </button>
            <button type="button" className="btn btn-glass h-[38px] w-[100px]" onClick={onLater}>
              Позже
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function UpdateInstallingModal({ state }: { state: Extract<UpdateState, { Installing: unknown }> }) {
  return (
    <div className="modal-overlay" role="dialog" aria-modal="true">
      <div className="modal-card w-[388px] max-w-full">
        <div className="modal-body" style={{ padding: 22 }}>
          <div className="text-[10.5px] font-mono tracking-[0.1em]" style={{ color: "var(--accent)" }}>
            УСТАНОВКА ОБНОВЛЕНИЯ
          </div>
          <h2 className="font-display font-semibold text-[17.5px] mt-1.5" style={{ color: "var(--text-1)" }}>
            Запускаем установщик {state.Installing.tag}...
          </h2>
          <p className="text-[12.5px] mt-1" style={{ color: "var(--text-2)" }}>
            Туннель и системный прокси безопасно отключаются перед обновлением.
          </p>
          <ProgressBar value={0.72} />
        </div>
      </div>
    </div>
  );
}

export function UpdateBytes({ downloaded, total }: { downloaded: number; total: number }) {
  return (
    <span className="font-mono text-[11.5px]" style={{ color: "var(--text-2)" }}>
      {formatBytes(downloaded)}
      {total > 0 ? ` / ${formatBytes(total)}` : ""}
    </span>
  );
}
