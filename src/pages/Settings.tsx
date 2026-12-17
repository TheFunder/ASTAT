import { useState } from "react";
import type { ReactNode } from "react";
import {
  CONNECTION_MODES,
  ROUTING_MODES,
  type AppSettings,
  type ConnectionState,
  type ZapretPreset,
} from "../types";
import type { PageProps } from "./types";
import {
  FieldRow,
  GlassCard,
  Nested,
  PageTitle,
  PillSwitch,
  SectionLabel,
  Toggle,
} from "../components/ui";
import { Icon, type IconName } from "../components/Icons";
import { PALETTE_LIST } from "../lib/themes";

type SettingsSection = "general" | "startup" | "network" | "core" | "advanced";

const SECTIONS: Array<{ value: SettingsSection; label: string }> = [
  { value: "general", label: "Интерфейс" },
  { value: "startup", label: "Запуск" },
  { value: "network", label: "Сеть" },
  { value: "core", label: "Ядро / Zapret" },
  { value: "advanced", label: "Дополнительно" },
];

export function SettingsPage({ snapshot, meta, act, navigate, onOpenPulse }: PageProps) {
  const [section, setSection] = useState<SettingsSection>("general");
  const settings = snapshot.settings;

  return (
    <div className="page">
      <PageTitle>Настройки</PageTitle>

      <div className="mt-2.5 shrink-0 overflow-x-auto scroll-thin pb-0.5">
        <PillSwitch options={SECTIONS} value={section} onChange={setSection} />
      </div>

      <div className="page-scroll mt-3 pb-1">
        <div className="flex max-w-[920px] flex-col gap-2">
          {section === "general" ? <GeneralSection settings={settings} act={act} /> : null}
          {section === "startup" ? (
            <StartupSection settings={settings} isAdmin={snapshot.is_admin} act={act} />
          ) : null}
          {section === "network" ? (
            <NetworkSection settings={settings} meta={meta} act={act} />
          ) : null}
          {section === "core" ? (
            <CoreSection
              connection={snapshot.connection}
              settings={settings}
              zapretPresets={snapshot.zapret_presets}
              act={act}
            />
          ) : null}
          {section === "advanced" ? (
            <AdvancedSection
              meta={meta}
              isAdmin={snapshot.is_admin}
              act={act}
              onNavigate={navigate}
              onOpenPulse={onOpenPulse}
            />
          ) : null}
        </div>
      </div>
    </div>
  );
}

function SettingsCard({ label, children }: { label: string; children: ReactNode }) {
  return (
    <GlassCard radius={24}>
      <SectionLabel>{label}</SectionLabel>
      <div className="mt-2.5 flex flex-col gap-2">{children}</div>
    </GlassCard>
  );
}

function ActionButton({
  children,
  onClick,
  icon,
  title,
  ariaLabel,
  accent,
}: {
  children: ReactNode;
  onClick: () => void;
  icon?: IconName;
  title?: string;
  ariaLabel?: string;
  accent?: boolean;
}) {
  return (
    <button
      type="button"
      className={`btn ${accent ? "btn-accent" : "btn-glass"} h-8 shrink-0 px-3 text-[12px]`}
      onClick={onClick}
      title={title}
      aria-label={ariaLabel}
    >
      {icon ? <Icon name={icon} size={14} /> : null}
      {children}
    </button>
  );
}

function SwitchRow({
  title,
  subtitle,
  checked,
  onChange,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  checked: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <FieldRow title={title} subtitle={subtitle}>
      <Toggle
        checked={checked}
        onChange={onChange}
        label={typeof title === "string" ? title : "Переключатель"}
      />
    </FieldRow>
  );
}

function SelectBox({
  value,
  onChange,
  ariaLabel,
  dark,
  width,
  children,
}: {
  value: string | number;
  onChange: (value: string) => void;
  ariaLabel: string;
  dark: boolean;
  width: number;
  children: ReactNode;
}) {
  return (
    <div className="relative shrink-0" style={{ width }}>
      <select
        aria-label={ariaLabel}
        className="input w-full cursor-pointer appearance-none"
        value={value}
        style={{ colorScheme: dark ? "dark" : "light", paddingRight: 34 }}
        onChange={(event) => onChange(event.target.value)}
      >
        {children}
      </select>
      <Icon
        name="chevron-down"
        size={14}
        className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2"
        style={{ color: "var(--text-muted)" }}
      />
    </div>
  );
}

function InfoLine({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-4">
      <span className="text-[13px] leading-snug" style={{ color: "var(--text-2)" }}>
        {label}
      </span>
      <span className="shrink-0 font-mono text-[12.5px] tabular-nums" style={{ color: "var(--text-1)" }}>
        {value}
      </span>
    </div>
  );
}

function DataDirRow({ dataDir, act }: { dataDir: string; act: PageProps["act"] }) {
  return (
    <FieldRow
      title="Папка конфигурации и логов"
      subtitle={
        <span className="block truncate font-mono text-[11px] select-text" title={dataDir}>
          {dataDir}
        </span>
      }
    >
      <ActionButton icon="folder" onClick={() => act("OpenDataDir")}>
        Открыть папку
      </ActionButton>
    </FieldRow>
  );
}

function AdminRow({ isAdmin, act }: { isAdmin: boolean; act: PageProps["act"] }) {
  return (
    <FieldRow
      title={
        <span
          className="text-[13px] leading-snug"
          style={{ color: isAdmin ? "var(--ping-ok)" : "var(--warn)" }}
        >
          {isAdmin
            ? "Права администратора: активны (TUN и Zapret готовы)"
            : "Права администратора: ограниченные (ошибка UAC 740)"}
        </span>
      }
    >
      {!isAdmin ? (
        <ActionButton icon="shield" accent onClick={() => act("RelaunchElevated")}>
          Перезапустить с UAC
        </ActionButton>
      ) : null}
    </FieldRow>
  );
}

function GeneralSection({
  settings,
  act,
}: {
  settings: AppSettings;
  act: PageProps["act"];
}) {
  return (
    <SettingsCard label="ОФОРМЛЕНИЕ">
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

      <div className="glass-2 rounded-[10px] p-3">
        <div className="flex items-center justify-between gap-2 mb-2.5">
          <div>
            <div className="text-[13.5px] leading-snug" style={{ color: "var(--text-1)" }}>
              Палитра и фигура фона
            </div>
            <div className="text-[11.5px] leading-snug mt-0.5" style={{ color: "var(--text-muted)" }}>
              Цвет объёмной фигуры, студийного фона и акцентов интерфейса
            </div>
          </div>
        </div>
        <div className="palette-grid">
          {PALETTE_LIST.map((pal) => {
            const active = settings.backdrop_preset === pal.preset;
            return (
              <button
                key={pal.preset}
                type="button"
                className={`palette-chip ${active ? "active" : ""}`}
                aria-pressed={active}
                onClick={() => act({ SetBackdropPreset: pal.preset })}
              >
                <span
                  className="palette-swatch"
                  style={{
                    background: `linear-gradient(135deg, ${pal.swatchStart}, ${pal.swatchEnd})`,
                  }}
                />
                <span className="truncate">{pal.label}</span>
              </button>
            );
          })}
        </div>

        <div className="divider my-3" />

        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div>
              <div className="text-[12.5px] font-semibold" style={{ color: "var(--text-1)" }}>
                Тонкая настройка атмосферы
              </div>
              <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                Насыщенность и оттенок автоматически берегут читаемость светлой темы
              </div>
            </div>
            {(settings.backdrop_intensity !== 90 ||
              (settings.backdrop_saturation ?? 105) !== 105 ||
              (settings.backdrop_hue_shift ?? 0) !== 0 ||
              (settings.backdrop_speed ?? 100) !== 100) ? (
              <button
                type="button"
                className="btn btn-glass h-[28px] px-2.5 text-[11px]"
                onClick={() => {
                  act({ SetBackdropIntensity: 90 });
                  act({ SetBackdropSaturation: 105 });
                  act({ SetBackdropHueShift: 0 });
                  act({ SetBackdropSpeed: 100 });
                }}
              >
                Сбросить тон
              </button>
            ) : null}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="flex flex-col gap-1.5 min-w-0">
              <div className="flex items-center justify-between text-[11.5px]">
                <span style={{ color: "var(--text-2)" }}>Выразительность</span>
                <span className="font-mono tabular-nums" style={{ color: "var(--text-muted)" }}>
                  {settings.backdrop_intensity}%
                </span>
              </div>
              <input
                type="range"
                min={25}
                max={100}
                step={1}
                value={settings.backdrop_intensity}
                onChange={(e) => act({ SetBackdropIntensity: Number(e.target.value) })}
                className="range-slider w-full"
                aria-label="Выразительность фона"
              />
            </label>

            <label className="flex flex-col gap-1.5 min-w-0">
              <div className="flex items-center justify-between text-[11.5px]">
                <span style={{ color: "var(--text-2)" }}>Насыщенность</span>
                <span className="font-mono tabular-nums" style={{ color: "var(--text-muted)" }}>
                  {settings.backdrop_saturation ?? 105}%
                </span>
              </div>
              <input
                type="range"
                min={60}
                max={145}
                step={1}
                value={settings.backdrop_saturation ?? 105}
                onChange={(e) => act({ SetBackdropSaturation: Number(e.target.value) })}
                className="range-slider w-full"
                aria-label="Насыщенность фона"
              />
            </label>

            <label className="flex flex-col gap-1.5 min-w-0">
              <div className="flex items-center justify-between text-[11.5px]">
                <span style={{ color: "var(--text-2)" }}>Сдвиг оттенка</span>
                <span className="font-mono tabular-nums" style={{ color: "var(--text-muted)" }}>
                  {(settings.backdrop_hue_shift ?? 0) > 0
                    ? `+${settings.backdrop_hue_shift}°`
                    : `${settings.backdrop_hue_shift ?? 0}°`}
                </span>
              </div>
              <input
                type="range"
                min={-180}
                max={180}
                step={2}
                value={settings.backdrop_hue_shift ?? 0}
                onChange={(e) => act({ SetBackdropHueShift: Number(e.target.value) })}
                className="range-slider w-full"
                aria-label="Сдвиг оттенка фона"
              />
            </label>

            <label className="flex flex-col gap-1.5 min-w-0">
              <div className="flex items-center justify-between text-[11.5px]">
                <span style={{ color: "var(--text-2)" }}>Скорость анимации</span>
                <span className="font-mono tabular-nums" style={{ color: "var(--text-muted)" }}>
                  {(settings.backdrop_speed ?? 100) === 0
                    ? "Пауза"
                    : `${settings.backdrop_speed ?? 100}%`}
                </span>
              </div>
              <input
                type="range"
                min={0}
                max={250}
                step={5}
                value={settings.backdrop_speed ?? 100}
                onChange={(e) => act({ SetBackdropSpeed: Number(e.target.value) })}
                className="range-slider w-full"
                aria-label="Скорость анимации фона"
              />
            </label>
          </div>
        </div>
      </div>

      <SwitchRow
        title="Плавное движение фигуры"
        subtitle="Мягкое дыхание и перетекание объёма на фоне (в трее автоматически приостанавливается)"
        checked={settings.backdrop_animated}
        onChange={(next) => act({ SetBackdropAnimated: next })}
      />
    </SettingsCard>
  );
}

function StartupSection({
  settings,
  isAdmin,
  act,
}: {
  settings: AppSettings;
  isAdmin: boolean;
  act: PageProps["act"];
}) {
  return (
    <SettingsCard label="ЗАПУСК И ПРИВИЛЕГИИ WINDOWS">
      <SwitchRow
        title="Автоподключение при запуске"
        checked={settings.auto_connect_on_start}
        onChange={(next) => act({ SetAutoConnect: next })}
      />

      <SwitchRow
        title="Быстрый автозапуск вместе с Windows"
        subtitle="Мгновенный запуск при входе в систему через Планировщик задач"
        checked={settings.auto_start_with_windows}
        onChange={(next) => act({ SetAutoStart: next })}
      />

      <SwitchRow
        title="Запускать свёрнутым в трей"
        checked={settings.start_minimized}
        onChange={(next) => act({ SetStartMinimized: next })}
      />

      <AdminRow isAdmin={isAdmin} act={act} />
    </SettingsCard>
  );
}

function NetworkSection({
  settings,
  meta,
  act,
}: {
  settings: AppSettings;
  meta: PageProps["meta"];
  act: PageProps["act"];
}) {
  return (
    <SettingsCard label="СЕТЬ И МАРШРУТИЗАЦИЯ">
      <FieldRow title="Режим подключения">
        <PillSwitch
          options={CONNECTION_MODES.map((mode) => ({ value: mode.id, label: mode.label }))}
          value={settings.connection_mode}
          onChange={(next) => act({ SetConnectionMode: next })}
        />
      </FieldRow>

      <FieldRow title="Правила маршрутизации">
        <PillSwitch
          options={ROUTING_MODES.map((mode) => ({ value: mode.id, label: mode.label }))}
          value={settings.routing_mode}
          onChange={(next) => act({ SetRoutingMode: next })}
        />
      </FieldRow>

      <Nested className="flex flex-col gap-1.5 p-3">
        <InfoLine
          label="Локальный прокси-порт (Mixed HTTP/SOCKS5)"
          value={`127.0.0.1:${meta.mixedProxyPort}`}
        />
        <InfoLine label="Локальный Clash API (телеметрия ядра)" value={meta.clashApiAddr} />
      </Nested>
    </SettingsCard>
  );
}

function connectionView(connection: ConnectionState): { label: string; color: string; live: boolean } {
  if (connection === "Connected") {
    return {
      label: "Ядро Citrus: подключено",
      color: "var(--ping-ok)",
      live: false,
    };
  }
  if (connection === "Connecting") {
    return {
      label: "Ядро Citrus: запуск...",
      color: "var(--warn)",
      live: true,
    };
  }
  if (connection === "Disconnected") {
    return {
      label: "Ядро Citrus: остановлено",
      color: "var(--text-muted)",
      live: false,
    };
  }
  return {
    label: connection.Error || "Ошибка ядра Citrus",
    color: "var(--danger)",
    live: false,
  };
}

function CoreSection({
  connection,
  settings,
  zapretPresets,
  act,
}: {
  connection: ConnectionState;
  settings: AppSettings;
  zapretPresets: ZapretPreset[];
  act: PageProps["act"];
}) {
  const status = connectionView(connection);
  const coreActive = connection === "Connected" || connection === "Connecting";
  const presetIndex = Math.max(
    0,
    zapretPresets.findIndex((preset) => preset.id === settings.selected_zapret_preset),
  );

  return (
    <SettingsCard label="ЯДРО CITRUS И ZAPRET 2.0.0">
      <FieldRow
        title={
          <span className="flex min-w-0 items-center gap-2">
            <span
              className={`dot ${status.live ? "dot-live" : ""}`}
              style={{ background: status.color }}
            />
            <span className="truncate" title={status.label}>
              {status.label}
            </span>
          </span>
        }
      >
        <ActionButton icon="restart" onClick={() => act("RestartCore")}>
          {coreActive ? "Перезапустить ядро" : "Запустить ядро"}
        </ActionButton>
      </FieldRow>

      <SwitchRow
        title="Включить Local DPI — Zapret 2.0 (winws2.exe)"
        checked={settings.zapret_enabled}
        onChange={(next) => act({ ToggleZapret: next })}
      />

      <SwitchRow
        title="Усиление Telegram (MTProto, медиа и звонки)"
        subtitle="Подсети ipset-telegram и десинхронизация TCP 80/443/5222, UDP 1024-65535"
        checked={settings.telegram_dpi_enabled}
        onChange={(next) => act({ SetTelegramDpiEnabled: next })}
      />

      <SwitchRow
        title="GameFilter (порты 1024–65535 TCP/UDP)"
        checked={settings.game_filter}
        onChange={(next) => act({ SetGameFilter: next })}
      />

      <FieldRow title="Активная стратегия Zapret">
        {zapretPresets.length === 0 ? (
          <span className="font-mono text-[12px]" style={{ color: "var(--text-muted)" }}>
            Стратегии не найдены
          </span>
        ) : (
          <SelectBox
            ariaLabel="Активная стратегия Zapret"
            dark={settings.dark_mode}
            width={230}
            value={presetIndex}
            onChange={(value) => {
              const preset = zapretPresets[Number(value)];
              if (preset) act({ SelectZapretPreset: preset.id });
            }}
          >
            {zapretPresets.map((preset, index) => (
              <option key={preset.id} value={index}>
                {preset.name}
              </option>
            ))}
          </SelectBox>
        )}
      </FieldRow>
    </SettingsCard>
  );
}

function AdvancedSection({
  meta,
  isAdmin,
  act,
  onNavigate,
  onOpenPulse,
}: {
  meta: PageProps["meta"];
  isAdmin: boolean;
  act: PageProps["act"];
  onNavigate: PageProps["navigate"];
  onOpenPulse?: () => void;
}) {
  return (
    <SettingsCard label="ДИАГНОСТИКА И ДАННЫЕ">
      {onOpenPulse ? (
        <FieldRow
          title="Диагностика канала ASTAT Pulse («До / После»)"
          subtitle="Замер эталона, сравнение скорости/пинга и проверка доступности сервисов"
        >
          <ActionButton icon="gauge" accent onClick={onOpenPulse}>
            Открыть Pulse
          </ActionButton>
        </FieldRow>
      ) : null}

      <DataDirRow dataDir={meta.dataDir} act={act} />

      <FieldRow title="Сбросить настройки системного прокси Windows">
        <ActionButton icon="refresh" onClick={() => act("ResetSystemProxy")}>
          Сбросить прокси
        </ActionButton>
      </FieldRow>

      <div className="mt-1 flex items-center justify-between gap-3 px-1">
        <SectionLabel>О ПРИЛОЖЕНИИ</SectionLabel>
        <button
          type="button"
          className="text-[11px] font-semibold hover:underline"
          style={{ color: "var(--accent)" }}
          onClick={() => onNavigate("updates")}
        >
          Проверить обновления
        </button>
      </div>

      <FieldRow title="GitHub-репозиторий">
        <span
          className="inline-block max-w-[320px] truncate align-middle font-mono text-[12px] select-text"
          title={`https://github.com/${meta.githubRepo}`}
          style={{ color: "var(--text-1)" }}
        >
          github.com/{meta.githubRepo}
        </span>
      </FieldRow>

      <AdminRow isAdmin={isAdmin} act={act} />

      <Nested className="flex items-center gap-2.5 px-3 py-2.5">
        <Icon name="sparkles" size={14} style={{ color: "var(--accent)" }} />
        <span className="font-mono text-[11.5px] leading-relaxed tabular-nums" style={{ color: "var(--text-muted)" }}>
          ASTAT v{meta.version} · TheFunder (MIT) · Citrus + Zapret 2.0.0
        </span>
      </Nested>
    </SettingsCard>
  );
}
