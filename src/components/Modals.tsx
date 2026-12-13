import type { UpdateState } from "../types";
import { formatBytes } from "../lib/format";
import { ProgressBar } from "./ui";

export const ANNOUNCEMENT = {
  id: "v3.0.1",
  eyebrow: "ОБНОВЛЕНИЕ СТАБИЛЬНОСТИ • 85 At • V3.0.1",
  title: "ASTAT 3.0.1",
  description:
    "Патч стабильности WebView2 (без OOM-крашей и с глубоким сном при Minimize), обновлённый Frosted Glass 3.0.1 и быстрая ручная диагностика ASTAT Pulse.",
  items: [
    "Устранён краш WebView2 «Out of Memory» при выходе из трея, добавлен сон при обычном сворачивании окна в панель задач и автовосстановление рендера при сбое.",
    "Тёмные контрастные карточки Frosted Glass без грязных теней, плавная 1.8с изумрудная волна при подключении с сохранением пресета фона и единый читаемый серый текст #A3B1C6.",
    "ASTAT Pulse 3.0.1: только ручные замеры «До» и «После» без автопереключения туннеля, 3-поточный замер скорости CDN, прогретый пинг и проверка РФ/Global без Сбербанка.",
    "Исправлена вёрстка скроллбаров внутри скруглённых модалок и тултипов шапки, фильтр имён RemontyashVPN -> ASTAT Cloud.",
  ],
  footer: "ASTAT 85 At • RELEASE 3.0.1",
};

export function AnnouncementModal({
  onClose,
  onLaunchPulse,
}: {
  onClose: () => void;
  onLaunchPulse?: () => void;
}) {
  return (
    <div className="modal-overlay" role="dialog" aria-modal="true" aria-label="Что нового в ASTAT 3.0.1">
      <div className="modal-card w-[620px] max-w-full">
        <div className="modal-body" style={{ padding: "26px 28px 24px" }}>
          <div className="text-[10.5px] font-mono uppercase tracking-[0.16em]" style={{ color: "var(--text-muted)" }}>
            {ANNOUNCEMENT.eyebrow}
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
                className="rounded-[14px] px-4 py-2.5 text-[12.5px] leading-relaxed"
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
              <button type="button" className="btn btn-accent rgb-focus w-[112px] h-[38px]" onClick={onClose}>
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
  const tag = state.Downloaded.tag;
  const notes = state.Downloaded.notes?.trim() ?? "";
  return (
    <div className="modal-overlay" role="dialog" aria-modal="true" aria-label="Обновление готово">
      <div className="modal-card w-[452px] max-w-full">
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
              className="rounded-[14px] p-3 mt-3 text-[12px] leading-relaxed max-h-[150px] overflow-y-auto scroll-thin"
              style={{ background: "var(--card-2)", color: "var(--text-2)" }}
            >
              {notes.slice(0, 600)}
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
