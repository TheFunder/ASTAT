import { useEffect, useState } from "react";
import type { Action, AppSettings } from "../types";
import { APP_VERSION, isValidImportPayload, isValidSubscriptionUrl } from "../lib/format";
import { Icon } from "./Icons";
import { FieldRow, Nested, PillSwitch } from "./ui";
import { PALETTE_LIST } from "../lib/themes";

export function OnboardingModal({
  settings,
  isAdmin,
  act,
  onStartLocalMode,
  onFinish,
  onLaunchPulse,
}: {
  settings: AppSettings;
  isAdmin: boolean;
  act: (action: Action) => void;
  onStartLocalMode: () => void;
  onFinish: () => void;
  onLaunchPulse: () => void;
}) {
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [inputValue, setInputValue] = useState("");
  const [clipboardStatus, setClipboardStatus] = useState<string | null>(null);
  const [inputError, setInputError] = useState<string | null>(null);
  const [importedNow, setImportedNow] = useState(false);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onFinish();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onFinish]);

  const pasteFromClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      const trimmed = text.trim();
      if (!trimmed) {
        setClipboardStatus("Буфер обмена пуст");
        return;
      }
      setInputValue(trimmed);
      setInputError(null);
      setClipboardStatus("Подхвачено из буфера обмена");
    } catch {
      setClipboardStatus("Нет доступа к буферу — вставьте через Ctrl+V");
    }
  };

  const applyImport = () => {
    const trimmed = inputValue.trim();
    if (!trimmed) {
      setInputError("Вставьте ссылку подписки или ключ доступа");
      return;
    }
    const singleLine = !trimmed.includes("\n") && !trimmed.includes("\r");
    if (singleLine && /^https?:\/\//i.test(trimmed)) {
      const check = isValidSubscriptionUrl(trimmed);
      if (!check.ok) {
        setInputError(check.error ?? "Некорректная ссылка подписки");
        return;
      }
      setInputError(null);
      act({ AddSubscription: { name: "Подписка ASTAT", url: trimmed } });
    } else if (isValidImportPayload(trimmed)) {
      setInputError(null);
      act({ ImportTextOrUri: trimmed });
    } else {
      setInputError("Не похоже на ссылку подписки (https://) или ключ сервера (vless://, hy2://, trojan://, ss://)");
      return;
    }
    setImportedNow(true);
    setStep(3);
  };

  return (
    <div
      className="modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-label={`Добро пожаловать в ASTAT ${APP_VERSION}`}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onFinish();
      }}
    >
      <div className="modal-card w-[580px] max-w-full" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-body" style={{ padding: "22px 24px 20px" }}>
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <span className="badge-new">ASTAT</span>
            <span className="text-[11px] font-mono uppercase tracking-[0.14em]" style={{ color: "var(--text-muted)" }}>
              Шаг {step} из 3
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            {[1, 2, 3].map((idx) => (
              <span
                key={idx}
                className="h-1.5 rounded-full transition-all"
                style={{
                  width: step === idx ? 26 : 10,
                  background: step >= idx ? "var(--accent)" : "var(--item)",
                }}
              />
            ))}
          </div>
        </div>

        {step === 1 ? (
          <div className="mt-4">
            <h2 className="font-display font-bold text-[22px] leading-tight" style={{ color: "var(--text-1)" }}>
              Добро пожаловать в ASTAT {APP_VERSION}
            </h2>
            <p className="text-[13px] leading-relaxed mt-2" style={{ color: "var(--text-2)" }}>
              Интерфейс матового стекла с рассеянным светом, ядро Citrus, локальный режим Zapret 2.0
              и встроенная диагностика канала ASTAT Pulse. Выберите тему и палитру:
            </p>

            <div className="flex flex-col gap-2 mt-4">
              <FieldRow title="Тема интерфейса">
                <PillSwitch
                  options={[
                    { value: true, label: "Тёмная" },
                    { value: false, label: "Светлая" },
                  ]}
                  value={settings.dark_mode}
                  onChange={(next) => act({ SetDarkMode: next })}
                />
              </FieldRow>
              <div className="glass-2 rounded-[10px] p-2.5">
                <div className="flex flex-wrap gap-1.5">
                  {PALETTE_LIST.map((pal) => {
                    const active = settings.backdrop_preset === pal.preset;
                    return (
                      <button
                        key={pal.preset}
                        type="button"
                        className={`palette-chip ${active ? "active" : ""}`}
                        style={{ padding: "6px 9px", fontSize: 11.5 }}
                        onClick={() => act({ SetBackdropPreset: pal.preset })}
                      >
                        <span
                          className="palette-swatch"
                          style={{
                            width: 13,
                            height: 13,
                            flexBasis: 13,
                            background: `linear-gradient(135deg, ${pal.swatchStart}, ${pal.swatchEnd})`,
                          }}
                        />
                        <span>{pal.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between gap-3 mt-6">
              <button
                type="button"
                className="btn btn-glass"
                onClick={onFinish}
              >
                Пропустить
              </button>
              <button
                type="button"
                className="btn btn-accent px-6 h-[36px]"
                onClick={() => setStep(2)}
              >
                Далее
                <Icon name="chevron-right" size={14} />
              </button>
            </div>
          </div>
        ) : null}

        {step === 2 ? (
          <div className="mt-4">
            <h2 className="font-display font-bold text-[22px] leading-tight" style={{ color: "var(--text-1)" }}>
              Подключение или локальный режим
            </h2>
            <p className="text-[13px] leading-relaxed mt-1.5" style={{ color: "var(--text-2)" }}>
              Вставьте ссылку подписки или ключ доступа (<span className="font-mono text-[11.5px]">vless://</span>,{" "}
              <span className="font-mono text-[11.5px]">hy2://</span>, <span className="font-mono text-[11.5px]">trojan://</span>),
              либо запустите бесплатный локальный DPI-обход без внешнего сервера.
            </p>

            <Nested radius={8} className="mt-4 p-3.5">
              <div className="flex items-center justify-between gap-2 mb-2">
                <span className="section-label">Ключ или URL подписки</span>
                <button
                  type="button"
                  className="text-[11.5px] font-semibold hover:underline"
                  style={{ color: "var(--accent)" }}
                  onClick={() => void pasteFromClipboard()}
                >
                  Вставить из буфера
                </button>
              </div>

              <div className="flex items-center gap-2">
                <input
                  value={inputValue}
                  onChange={(e) => {
                    setInputValue(e.target.value);
                    setClipboardStatus(null);
                    setInputError(null);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" && inputValue.trim()) {
                      e.preventDefault();
                      applyImport();
                    }
                  }}
                  className="input flex-1"
                  placeholder="https://... или vless://..."
                  spellCheck={false}
                />
                <button
                  type="button"
                  className="btn btn-accent h-[34px] px-4"
                  disabled={!inputValue.trim()}
                  onClick={applyImport}
                >
                  Добавить
                </button>
              </div>

              {inputError ? (
                <div className="mt-1.5 text-[11px]" style={{ color: "var(--danger)" }}>
                  {inputError}
                </div>
              ) : clipboardStatus ? (
                <div className="mt-1.5 font-mono text-[11px]" style={{ color: "var(--accent)" }}>
                  {clipboardStatus}
                </div>
              ) : null}
            </Nested>

            <div className="mt-3">
              <button
                type="button"
                className="field-row w-full text-left hover:brightness-110 transition-all"
                style={{ cursor: "pointer" }}
                onClick={() => {
                  onStartLocalMode();
                  setStep(3);
                }}
              >
                <span className="telemetry-icon" style={{ color: "var(--accent)", background: "var(--accent-soft)" }}>
                  <Icon name="shield" size={18} />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="text-[13.5px] font-semibold" style={{ color: "var(--text-1)" }}>
                    Нет ключа — запустить локальный режим
                  </div>
                  <div className="text-[11.5px] mt-0.5" style={{ color: "var(--text-muted)" }}>
                    {isAdmin
                      ? "Включает Zapret 2.0 + усиление Telegram (MTProto, медиа и звонки)"
                      : "Требует прав администратора — настроит профили для быстрого старта"}
                  </div>
                </div>
                <Icon name="chevron-right" size={15} style={{ color: "var(--accent)" }} />
              </button>
            </div>

            <div className="flex items-center justify-between gap-3 mt-6">
              <button type="button" className="btn btn-glass" onClick={() => setStep(1)}>
                Назад
              </button>
              <button type="button" className="btn btn-glass" onClick={() => setStep(3)}>
                Настрою позже
              </button>
            </div>
          </div>
        ) : null}

        {step === 3 ? (
          <div className="mt-4">
            <h2 className="font-display font-bold text-[22px] leading-tight" style={{ color: "var(--text-1)" }}>
              Калибровка канала ASTAT Pulse
            </h2>
            <p className="text-[13px] leading-relaxed mt-1.5" style={{ color: "var(--text-2)" }}>
              {importedNow
                ? "Подписка добавлена. Рекомендуем снять эталон скорости и доступности сервисов, чтобы позже сравнивать результаты «До» и «После» по 10-балльной шкале."
                : "Диагностика замерит прямой канал (провайдер, скорость, пинг и матрицу сервисов РФ/Global) и сравнит его с активным маршрутом."}
            </p>

            <Nested radius={8} className="mt-4 p-4">
              <div className="flex items-start gap-3">
                <span className="telemetry-icon" style={{ color: "var(--accent)", background: "var(--accent-soft)" }}>
                  <Icon name="gauge" size={18} />
                </span>
                <div className="text-[12.5px] leading-relaxed" style={{ color: "var(--text-2)" }}>
                  Эталонный замер кешируется на 30 минут. Ваши IP-адреса и ключи никогда не попадают в отчёт.
                </div>
              </div>
            </Nested>

            <div className="flex items-center justify-between gap-3 mt-6">
              <button type="button" className="btn btn-glass" onClick={onFinish}>
                Открыть ASTAT
              </button>
              <button
                type="button"
                className="btn btn-accent px-6 h-[36px]"
                onClick={onLaunchPulse}
              >
                <Icon name="gauge" size={15} />
                Запустить ASTAT Pulse
              </button>
            </div>
          </div>
        ) : null}
        </div>
      </div>
    </div>
  );
}
