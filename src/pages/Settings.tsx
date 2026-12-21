import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import {
  CLIENT_FINGERPRINTS,
  CONNECTION_MODES,
  DNS_PRESETS,
  GRAPHICS_QUALITIES,
  PERF_PROFILES,
  ROUTING_MODES,
  TUN_STACKS,
  UA_PRESETS,
  type AppSettings,
  type ConnectionState,
  type ZapretPreset,
} from "../types";
import type { PageProps } from "./types";
import { validateCustomDnsUrl, validateCustomRuleInput } from "../lib/format";
import {
  EFFECTIVE_QUALITY_LABELS,
  runViewTransition,
  type EffectiveQuality,
} from "../lib/perf";
import {
  FieldRow,
  GlassCard,
  Nested,
  PageTitle,
  PillSwitch,
  SectionLabel,
  Toggle,
} from "../components/ui";
import { BackupModal } from "../components/BackupModal";
import { Icon, type IconName } from "../components/Icons";
import { PALETTE_LIST } from "../lib/themes";

type SettingsTier = "basic" | "advanced";

const TIERS: Array<{ value: SettingsTier; label: string }> = [
  { value: "basic", label: "Простой" },
  { value: "advanced", label: "Расширенный" },
];

const RULE_KINDS = ["DOMAIN-SUFFIX", "DOMAIN", "IP-CIDR", "PROCESS-NAME"] as const;
type RuleKind = (typeof RULE_KINDS)[number];
const RULE_ACTIONS = ["DIRECT", "PROXY", "REJECT"] as const;
type RuleAction = (typeof RULE_ACTIONS)[number];

export function SettingsPage({
  snapshot,
  meta,
  act,
  navigate,
  onOpenPulse,
  detectedQuality = "balanced",
  effectiveQuality = "balanced",
}: PageProps) {
  const settings = snapshot.settings;
  const tier: SettingsTier = settings.ui_mode === "advanced" ? "advanced" : "basic";
  const setTier = (next: SettingsTier) => act({ SetUiMode: next === "advanced" ? "advanced" : "simple" });
  const [backupModal, setBackupModal] = useState<"export" | "import" | null>(null);
  const [diagCopied, setDiagCopied] = useState(false);

  useEffect(() => {
    const report = snapshot.diagnostic_report;
    if (!report) return;
    navigator.clipboard?.writeText(report).catch(() => {});
    setDiagCopied(true);
    const t = window.setTimeout(() => {
      setDiagCopied(false);
      act("ClearDiagnosticReport");
    }, 2200);
    return () => window.clearTimeout(t);
  }, [snapshot.diagnostic_report, act]);

  return (
    <div className="page">
      <PageTitle
        right={
          <PillSwitch options={TIERS} value={tier} onChange={setTier} />
        }
      >
        Настройки
      </PageTitle>

      <div className="page-scroll scroll-thin mt-3 pb-2">
        {tier === "basic" ? (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 items-start">
            <div className="flex flex-col gap-3 min-w-0">
              <NetworkBasicCard settings={settings} meta={meta} act={act} />
              <PrivacyCard
                settings={settings}
                helperAvailable={snapshot.helper_available}
                act={act}
              />
            </div>
            <div className="flex flex-col gap-3 min-w-0">
              <AppearanceCard
                settings={settings}
                detectedQuality={detectedQuality}
                effectiveQuality={effectiveQuality}
                act={act}
              />
              <StartupCard settings={settings} isAdmin={snapshot.is_admin} act={act} />
              <GlassCard className="p-4 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-[13px] font-semibold" style={{ color: "var(--text-1)" }}>
                    Диагностика
                  </div>
                  <div className="text-[11.5px]" style={{ color: "var(--text-muted)" }}>
                    Обезличенный отчёт без ключей, IP и путей
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-glass shrink-0"
                  onClick={() => act("BuildDiagnosticReport")}
                >
                  {diagCopied ? "Скопировано!" : "Скопировать"}
                </button>
              </GlassCard>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 items-start">
            <div className="flex flex-col gap-3 min-w-0">
              <DnsNetworkAdvancedCard settings={settings} act={act} />
              <CustomRulesCard settings={settings} act={act} />
            </div>
            <div className="flex flex-col gap-3 min-w-0">
              <CoreCard
                connection={snapshot.connection}
                settings={settings}
                zapretPresets={snapshot.zapret_presets}
                act={act}
              />
              <DiagnosticsCard
                meta={meta}
                isAdmin={snapshot.is_admin}
                backupNotice={snapshot.last_backup_notice}
                act={act}
                onNavigate={navigate}
                onOpenPulse={onOpenPulse}
                onOpenBackup={setBackupModal}
              />
            </div>
          </div>
        )}
      </div>

      <BackupModal
        open={backupModal !== null}
        mode={backupModal ?? "export"}
        onClose={() => setBackupModal(null)}
        onSubmit={(path, passphrase) => {
          if (backupModal === "export") {
            act({ ExportBackup: { path, passphrase } });
          } else if (backupModal === "import") {
            act({ ImportBackup: { path, passphrase } });
          }
        }}
      />
    </div>
  );
}

function SettingsCard({ label, icon, children }: { label: string; icon?: IconName; children: ReactNode }) {
  return (
    <GlassCard radius={22} className="glass-reactive">
      <div className="flex items-center gap-2">
        {icon ? <Icon name={icon} size={13} style={{ color: "var(--accent)" }} /> : null}
        <SectionLabel>{label}</SectionLabel>
      </div>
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
  width?: number;
  children: ReactNode;
}) {
  return (
    <div className="relative shrink-0" style={width ? { width } : { minWidth: 148 }}>
      <select
        aria-label={ariaLabel}
        className="input w-full cursor-pointer appearance-none"
        value={value}
        style={{ colorScheme: dark ? "dark" : "light", paddingRight: 32 }}
        onChange={(event) => onChange(event.target.value)}
      >
        {children}
      </select>
      <Icon
        name="chevron-down"
        size={14}
        className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2"
        style={{ color: "var(--text-muted)" }}
      />
    </div>
  );
}

function InfoLine({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-4">
      <span className="text-[12.5px] leading-snug" style={{ color: "var(--text-2)" }}>
        {label}
      </span>
      <span className="shrink-0 font-mono text-[12px] tabular-nums" style={{ color: "var(--text-1)" }}>
        {value}
      </span>
    </div>
  );
}

function AdminRow({ isAdmin, act }: { isAdmin: boolean; act: PageProps["act"] }) {
  return (
    <FieldRow
      title={
        <span
          className="text-[12.5px] leading-snug"
          style={{ color: isAdmin ? "var(--ping-ok)" : "var(--warn)" }}
        >
          {isAdmin
            ? "Права администратора: активны (TUN и Zapret готовы)"
            : "Права администратора: требуются для TUN и Zapret"}
        </span>
      }
    >
      {!isAdmin ? (
        <ActionButton icon="shield" accent onClick={() => act("RelaunchElevated")}>
          Перезапустить
        </ActionButton>
      ) : null}
    </FieldRow>
  );
}

function NetworkBasicCard({
  settings,
  meta,
  act,
}: {
  settings: AppSettings;
  meta: PageProps["meta"];
  act: PageProps["act"];
}) {
  return (
    <SettingsCard label="СЕТЬ И ПОДКЛЮЧЕНИЕ" icon="globe">
      <FieldRow title="Режим подключения">
        <PillSwitch
          options={CONNECTION_MODES.map((mode) => ({ value: mode.id, label: mode.label }))}
          value={settings.connection_mode}
          onChange={(next) => act({ SetConnectionMode: next })}
        />
      </FieldRow>

      <div className="flex flex-col gap-2 py-1">
        <div className="text-[13px] font-semibold text-t1">Правила маршрутизации</div>
        <div className="flex flex-wrap">
          <PillSwitch
            options={ROUTING_MODES.map((mode) => ({ value: mode.id, label: mode.label }))}
            value={settings.routing_mode}
            onChange={(next) => act({ SetRoutingMode: next })}
          />
        </div>
      </div>

      <SwitchRow
        title="Авто-выбор быстрого сервера"
        subtitle="Создаёт группу url-test и направляет трафик через минимальную задержку"
        checked={Boolean(settings.auto_fastest_enabled)}
        onChange={(next) => act({ SetAutoFastestEnabled: next })}
      />

      <Nested className="flex flex-col gap-1.5 p-3">
        <InfoLine
          label="Локальный прокси (Mixed HTTP/SOCKS5)"
          value={`127.0.0.1:${meta.mixedProxyPort}`}
        />
        <InfoLine label="Локальный Clash API" value={meta.clashApiAddr} />
      </Nested>
    </SettingsCard>
  );
}

function PrivacyCard({
  settings,
  helperAvailable,
  act,
}: {
  settings: AppSettings;
  helperAvailable: boolean;
  act: PageProps["act"];
}) {
  const [uaCustomDraft, setUaCustomDraft] = useState(settings.ua_custom ?? "");
  const [uaError, setUaError] = useState<string | null>(null);

  useEffect(() => {
    setUaCustomDraft(settings.ua_custom ?? "");
  }, [settings.ua_custom]);

  const currentUaPreset = settings.ua_preset || "native";

  const handleUaPresetChange = (preset: string) => {
    setUaError(null);
    act({ SetUaMask: { preset, custom: preset === "custom" ? uaCustomDraft.trim() : "" } });
  };

  const saveUaCustom = () => {
    const trimmed = uaCustomDraft.trim();
    if (!trimmed) {
      setUaError("Введите строку User-Agent");
      return;
    }
    if (trimmed.length > 200 || !/^[\x20-\x7e]+$/.test(trimmed)) {
      setUaError("Только печатные ASCII-символы (до 200)");
      return;
    }
    setUaError(null);
    act({ SetUaMask: { preset: "custom", custom: trimmed } });
  };

  return (
    <SettingsCard label="ПРИВАТНОСТЬ И БЕЗОПАСНОСТЬ" icon="lock">
      <div className="field-row flex-col items-stretch gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="text-[13px] leading-snug" style={{ color: "var(--text-1)" }}>
              Маскировка User-Agent
            </div>
            <div className="text-[11px] leading-snug mt-0.5" style={{ color: "var(--text-muted)" }}>
              Заголовок для загрузки и обновления подписок
            </div>
          </div>
          <SelectBox
            ariaLabel="Маскировка User-Agent"
            dark={settings.dark_mode}
            width={176}
            value={currentUaPreset}
            onChange={handleUaPresetChange}
          >
            {UA_PRESETS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </SelectBox>
        </div>

        {currentUaPreset === "custom" ? (
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <input
                value={uaCustomDraft}
                onChange={(e) => {
                  setUaCustomDraft(e.target.value);
                  if (uaError) setUaError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    saveUaCustom();
                  }
                }}
                className="input h-[32px] flex-1 text-[12px]"
                placeholder="Например: MyClient/1.0"
                spellCheck={false}
              />
              <button
                type="button"
                className="btn btn-glass min-h-[32px] px-3 text-[11.5px]"
                onClick={saveUaCustom}
              >
                Применить
              </button>
            </div>
            {uaError ? (
              <span className="text-[11px]" style={{ color: "var(--danger)" }}>
                {uaError}
              </span>
            ) : null}
          </div>
        ) : null}
      </div>

      <SwitchRow
        title="Передавать ID устройства по HTTPS"
        subtitle="Никогда не отправляется по незашифрованному HTTP"
        checked={Boolean(settings.send_device_identity)}
        onChange={(next) => act({ SetSendDeviceIdentity: next })}
      />

      <SwitchRow
        title="Блокировать небезопасный TLS"
        subtitle="Запрещает пропуск проверки сертификата (skip-cert-verify / allowInsecure)"
        checked={Boolean(settings.reject_insecure_tls)}
        onChange={(next) => act({ SetRejectInsecureTls: next })}
      />

      <SwitchRow
        title="Блокировка рекламы"
        subtitle="Отклоняет домены из базы category-ads-all на уровне ядра"
        checked={Boolean(settings.adblock_enabled)}
        onChange={(next) => act({ SetAdblockEnabled: next })}
      />

      <SwitchRow
        title="Защита от обрыва сети (Kill Switch)"
        subtitle={
          helperAvailable
            ? "Системный помощник активен — блокирует трафик при падении туннеля"
            : "Требует установленного системного помощника (astat-helper)"
        }
        checked={Boolean(settings.kill_switch_enabled)}
        onChange={(next) => act({ SetKillSwitchEnabled: next })}
      />
    </SettingsCard>
  );
}

function AppearanceCard({
  settings,
  detectedQuality,
  effectiveQuality,
  act,
}: {
  settings: AppSettings;
  detectedQuality: EffectiveQuality;
  effectiveQuality: EffectiveQuality;
  act: PageProps["act"];
}) {
  const tuningDirty =
    settings.backdrop_intensity !== 90 ||
    (settings.backdrop_saturation ?? 105) !== 105 ||
    (settings.backdrop_hue_shift ?? 0) !== 0 ||
    (settings.backdrop_speed ?? 100) !== 100;

  return (
    <SettingsCard label="ОФОРМЛЕНИЕ" icon="sparkles">
      <FieldRow title="Тема интерфейса">
        <PillSwitch
          options={[
            { value: true, label: "Тёмная" },
            { value: false, label: "Светлая" },
          ]}
          value={settings.dark_mode}
          onChange={(next) =>
            runViewTransition(() => act({ SetDarkMode: next }), effectiveQuality !== "lite")
          }
        />
      </FieldRow>

      <FieldRow
        title="Качество графики"
        subtitle={
          settings.graphics_quality === "auto"
            ? `Автоопределение: ${EFFECTIVE_QUALITY_LABELS[detectedQuality]}`
            : `Выбран режим: ${EFFECTIVE_QUALITY_LABELS[effectiveQuality]}`
        }
      >
        <PillSwitch
          options={GRAPHICS_QUALITIES.map((q) => ({
            value: q.id,
            label:
              q.id === "auto"
                ? `Авто · ${EFFECTIVE_QUALITY_LABELS[detectedQuality]}`
                : q.label,
          }))}
          value={settings.graphics_quality || "auto"}
          onChange={(next) => act({ SetGraphicsQuality: next })}
        />
      </FieldRow>

      <div className="glass-2 rounded-[12px] p-3">
        <div className="mb-2">
          <div className="text-[13px] leading-snug" style={{ color: "var(--text-1)" }}>
            Палитра и фигура фона
          </div>
          <div className="text-[11px] leading-snug mt-0.5" style={{ color: "var(--text-muted)" }}>
            Цвет объёмной фигуры, фона и акцентов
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
                onClick={() =>
                  runViewTransition(
                    () => act({ SetBackdropPreset: pal.preset }),
                    effectiveQuality !== "lite",
                  )
                }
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

        <div className="flex flex-col gap-2.5">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div>
              <div className="text-[12.5px] font-semibold" style={{ color: "var(--text-1)" }}>
                Тонкая настройка атмосферы
              </div>
              <div className="text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                Автоматически бережёт читаемость светлой темы
              </div>
            </div>
            {tuningDirty ? (
              <button
                type="button"
                className="btn btn-glass min-h-[28px] px-2.5 text-[11px]"
                onClick={() => act("ResetBackdropTuning")}
              >
                Сбросить тон
              </button>
            ) : null}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <label className="flex flex-col gap-1 min-w-0">
              <div className="flex items-center justify-between text-[11px]">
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

            <label className="flex flex-col gap-1 min-w-0">
              <div className="flex items-center justify-between text-[11px]">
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

            <label className="flex flex-col gap-1 min-w-0">
              <div className="flex items-center justify-between text-[11px]">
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

            <label className="flex flex-col gap-1 min-w-0">
              <div className="flex items-center justify-between text-[11px]">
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
        subtitle="В трее анимация автоматически ставится на паузу"
        checked={settings.backdrop_animated}
        onChange={(next) => act({ SetBackdropAnimated: next })}
      />
    </SettingsCard>
  );
}

function StartupCard({
  settings,
  isAdmin,
  act,
}: {
  settings: AppSettings;
  isAdmin: boolean;
  act: PageProps["act"];
}) {
  return (
    <SettingsCard label="ЗАПУСК И ПРАВА" icon="bolt">
      <SwitchRow
        title="Автоподключение при запуске"
        checked={settings.auto_connect_on_start}
        onChange={(next) => act({ SetAutoConnect: next })}
      />

      <SwitchRow
        title="Автозапуск вместе с системой"
        subtitle="Запуск при входе в систему через Планировщик задач"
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

function DnsNetworkAdvancedCard({
  settings,
  act,
}: {
  settings: AppSettings;
  act: PageProps["act"];
}) {
  const [customDnsDraft, setCustomDnsDraft] = useState(settings.custom_dns_url ?? "");
  const [dnsError, setDnsError] = useState<string | null>(null);

  useEffect(() => {
    setCustomDnsDraft(settings.custom_dns_url ?? "");
  }, [settings.custom_dns_url]);

  const dnsPreset = settings.dns_preset || "yandex_doh";

  const saveCustomDns = () => {
    const trimmed = customDnsDraft.trim();
    const check = validateCustomDnsUrl(trimmed);
    if (!check.ok) {
      setDnsError(check.error ?? "Некорректный DoH URL");
      return;
    }
    setDnsError(null);
    act({ SetCustomDnsUrl: trimmed });
  };

  return (
    <SettingsCard label="DNS И ТРАНСПОРТ" icon="shield">
      <div className="field-row flex-col items-stretch gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="text-[13px] leading-snug" style={{ color: "var(--text-1)" }}>
              DNS-сервер (DoH)
            </div>
            <div className="text-[11px] leading-snug mt-0.5" style={{ color: "var(--text-muted)" }}>
              {DNS_PRESETS.find((p) => p.id === dnsPreset)?.desc ?? "Шифрованный DNS поверх HTTPS"}
            </div>
          </div>
          <SelectBox
            ariaLabel="DNS-сервер"
            dark={settings.dark_mode}
            width={176}
            value={dnsPreset}
            onChange={(val) => {
              setDnsError(null);
              act({ SetDnsPreset: val });
            }}
          >
            {DNS_PRESETS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </SelectBox>
        </div>

        {dnsPreset === "custom" ? (
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <input
                value={customDnsDraft}
                onChange={(e) => {
                  setCustomDnsDraft(e.target.value);
                  if (dnsError) setDnsError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    saveCustomDns();
                  }
                }}
                className="input h-[32px] flex-1 text-[12px]"
                placeholder="https://dns.example/dns-query"
                spellCheck={false}
              />
              <button
                type="button"
                className="btn btn-glass min-h-[32px] px-3 text-[11.5px]"
                onClick={saveCustomDns}
              >
                Сохранить
              </button>
            </div>
            {dnsError ? (
              <span className="text-[11px]" style={{ color: "var(--danger)" }}>
                {dnsError}
              </span>
            ) : null}
          </div>
        ) : null}
      </div>

      <FieldRow
        title="Режим DNS"
        subtitle={settings.fake_ip_enabled ? "Быстрая маршрутизация без DNS-задержек" : "Классическое сопоставление Redir-Host"}
      >
        <PillSwitch
          options={[
            { value: true, label: "Fake-IP" },
            { value: false, label: "Redir-Host" },
          ]}
          value={Boolean(settings.fake_ip_enabled)}
          onChange={(next) => act({ SetFakeIpEnabled: next })}
        />
      </FieldRow>

      <FieldRow
        title="Стек TUN"
        subtitle="Сетевой стек перехвата в режиме системного туннеля"
      >
        <PillSwitch
          options={TUN_STACKS.map((s) => ({ value: s.id, label: s.label }))}
          value={settings.tun_stack || "gvisor"}
          onChange={(next) => act({ SetTunStack: next })}
        />
      </FieldRow>

      <FieldRow
        title="Профиль производительности"
        subtitle={
          PERF_PROFILES.find((p) => p.id === (settings.perf_profile || "balanced"))?.desc ??
          "Тонкая настройка MTU, GSO и задержек"
        }
      >
        <PillSwitch
          options={PERF_PROFILES.map((p) => ({ value: p.id, label: p.label }))}
          value={settings.perf_profile || "balanced"}
          onChange={(next) => act({ SetPerfProfile: next })}
        />
      </FieldRow>

      <SwitchRow
        title="Бинарные правила .mrs"
        subtitle="Ускоренная загрузка и меньше RAM (с откатом на .dat при отсутствии)"
        checked={settings.use_mrs_rules !== false}
        onChange={(next) => act({ SetUseMrsRules: next })}
      />

      <FieldRow
        title="TLS Fingerprint (uTLS)"
        subtitle="Имитация отпечатка браузера для исходящих TLS-соединений"
      >
        <SelectBox
          ariaLabel="uTLS Fingerprint"
          dark={settings.dark_mode}
          width={158}
          value={settings.client_fingerprint ?? ""}
          onChange={(next) => act({ SetClientFingerprint: next })}
        >
          {CLIENT_FINGERPRINTS.map((fp) => (
            <option key={fp.id || "default"} value={fp.id}>
              {fp.label}
            </option>
          ))}
        </SelectBox>
      </FieldRow>
    </SettingsCard>
  );
}

function CustomRulesCard({
  settings,
  act,
}: {
  settings: AppSettings;
  act: PageProps["act"];
}) {
  const [kind, setKind] = useState<RuleKind>("DOMAIN-SUFFIX");
  const [value, setValue] = useState("");
  const [action, setAction] = useState<RuleAction>("DIRECT");
  const [error, setError] = useState<string | null>(null);

  const rules = settings.custom_rules ?? [];

  const addRule = () => {
    const target = value.trim();
    const check = validateCustomRuleInput(kind, target);
    if (!check.ok) {
      setError(check.error ?? "Некорректное правило");
      return;
    }
    const formatted = `${kind},${target},${action}`;
    if (rules.includes(formatted)) {
      setError("Такое правило уже добавлено");
      return;
    }
    setError(null);
    act({ SetCustomRules: [...rules, formatted] });
    setValue("");
  };

  const removeRule = (rule: string) => {
    act({ SetCustomRules: rules.filter((r) => r !== rule) });
  };

  return (
    <SettingsCard label={`СВОИ ПРАВИЛА (${rules.length})`} icon="sliders">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <SelectBox
            ariaLabel="Тип правила"
            dark={settings.dark_mode}
            width={148}
            value={kind}
            onChange={(v) => {
              setKind(v as RuleKind);
              setError(null);
            }}
          >
            {RULE_KINDS.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </SelectBox>

          <SelectBox
            ariaLabel="Действие правила"
            dark={settings.dark_mode}
            width={106}
            value={action}
            onChange={(v) => setAction(v as RuleAction)}
          >
            {RULE_ACTIONS.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </SelectBox>
        </div>

        <div className="flex items-center gap-2">
          <input
            value={value}
            onChange={(e) => {
              setValue(e.target.value);
              if (error) setError(null);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                addRule();
              }
            }}
            className="input h-[32px] flex-1 font-mono text-[11.5px]"
            placeholder={
              kind === "IP-CIDR"
                ? "10.0.0.0/8"
                : kind === "PROCESS-NAME"
                  ? "steam.exe"
                  : "example.com"
            }
            spellCheck={false}
          />
          <button
            type="button"
            className="btn btn-accent min-h-[32px] px-3 text-[11.5px]"
            disabled={!value.trim()}
            onClick={addRule}
          >
            <Icon name="plus" size={13} />
            Добавить
          </button>
        </div>

        {error ? (
          <div className="text-[11px]" style={{ color: "var(--danger)" }}>
            {error}
          </div>
        ) : null}
      </div>

      {rules.length === 0 ? (
        <div
          className="rounded-[10px] border border-dashed px-3 py-2.5 text-[11.5px]"
          style={{
            borderColor: "var(--glass-border)",
            background: "var(--item)",
            color: "var(--text-muted)",
          }}
        >
          Пользовательских правил пока нет. Они применяются выше общих правил маршрутизации.
        </div>
      ) : (
        <div className="scroll-thin max-h-[180px] overflow-y-auto flex flex-col gap-1 pr-0.5">
          {rules.map((rule) => (
            <div
              key={rule}
              className="flex items-center justify-between gap-2 rounded-[9px] px-2.5 py-1.5"
              style={{
                background: "var(--card-2)",
                border: "1px solid var(--glass-border)",
              }}
            >
              <span className="font-mono text-[11px] truncate select-text" style={{ color: "var(--text-1)" }}>
                {rule}
              </span>
              <button
                type="button"
                aria-label={`Удалить правило ${rule}`}
                className="grid h-6 w-6 shrink-0 place-items-center rounded-[7px] hover:bg-[var(--close-hover)]"
                style={{ color: "var(--text-muted)" }}
                onClick={() => removeRule(rule)}
              >
                <Icon name="x" size={12} />
              </button>
            </div>
          ))}
        </div>
      )}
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

function CoreCard({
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
    <SettingsCard label="ЯДРО CITRUS И ZAPRET 2.0" icon="zapret">
      <FieldRow
        title={
          <span className="flex min-w-0 items-center gap-2">
            <span
              className={`dot ${status.live ? "dot-live" : ""}`}
              style={{ background: status.color }}
            />
            <span className="truncate text-[13px]" title={status.label}>
              {status.label}
            </span>
          </span>
        }
      >
        <ActionButton icon="restart" onClick={() => act("RestartCore")}>
          {coreActive ? "Перезапуск" : "Запуск"}
        </ActionButton>
      </FieldRow>

      <SwitchRow
        title="Local DPI — Zapret 2.0 (winws2.exe)"
        checked={settings.zapret_enabled}
        onChange={(next) => act({ ToggleZapret: next })}
      />

      <SwitchRow
        title="Усиление Telegram (MTProto и звонки)"
        subtitle="Подсети ipset-telegram, TCP 80/443/5222, UDP"
        checked={settings.telegram_dpi_enabled}
        onChange={(next) => act({ SetTelegramDpiEnabled: next })}
      />

      <SwitchRow
        title="GameFilter (1024–65535 TCP/UDP)"
        subtitle="Автоматически перезапускает активный Zapret"
        checked={settings.game_filter}
        onChange={(next) => act({ SetGameFilter: next })}
      />

      <FieldRow title="Стратегия Zapret">
        {zapretPresets.length === 0 ? (
          <span className="font-mono text-[11.5px]" style={{ color: "var(--text-muted)" }}>
            Не найдены
          </span>
        ) : (
          <SelectBox
            ariaLabel="Активная стратегия Zapret"
            dark={settings.dark_mode}
            width={186}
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

function DiagnosticsCard({
  meta,
  isAdmin,
  backupNotice,
  act,
  onNavigate,
  onOpenPulse,
  onOpenBackup,
}: {
  meta: PageProps["meta"];
  isAdmin: boolean;
  backupNotice: string | null;
  act: PageProps["act"];
  onNavigate: PageProps["navigate"];
  onOpenPulse?: () => void;
  onOpenBackup: (mode: "export" | "import") => void;
}) {
  return (
    <SettingsCard label="ДИАГНОСТИКА И ДАННЫЕ" icon="gauge">
      {onOpenPulse ? (
        <FieldRow
          title="Диагностика ASTAT Pulse"
          subtitle="Сравнение канала «До / После» и проверка утечек"
        >
          <ActionButton icon="gauge" accent onClick={onOpenPulse}>
            Открыть
          </ActionButton>
        </FieldRow>
      ) : null}

      <FieldRow
        title="Шифрованная резервная копия"
        subtitle={
          backupNotice
            ? backupNotice
            : "Формат .astatbak (AES-256-GCM + PBKDF2-HMAC-SHA256)"
        }
      >
        <div className="flex items-center gap-1.5 shrink-0">
          <ActionButton icon="download" onClick={() => onOpenBackup("export")}>
            Экспорт
          </ActionButton>
          <ActionButton icon="upload" onClick={() => onOpenBackup("import")}>
            Импорт
          </ActionButton>
        </div>
      </FieldRow>

      <FieldRow
        title="Папка конфигурации и логов"
        subtitle={
          <span className="block truncate font-mono text-[11px] select-text" title={meta.dataDir}>
            {meta.dataDir}
          </span>
        }
      >
        <ActionButton icon="folder" onClick={() => act("OpenDataDir")}>
          Открыть
        </ActionButton>
      </FieldRow>

      <FieldRow title="Сбросить системный прокси">
        <ActionButton icon="refresh" onClick={() => act("ResetSystemProxy")}>
          Сбросить
        </ActionButton>
      </FieldRow>

      <div className="mt-0.5 flex items-center justify-between gap-3 px-1">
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

      <FieldRow title="Репозиторий">
        <span
          className="inline-block max-w-[240px] truncate align-middle font-mono text-[11.5px] select-text"
          title={`https://github.com/${meta.githubRepo}`}
          style={{ color: "var(--text-1)" }}
        >
          github.com/{meta.githubRepo}
        </span>
      </FieldRow>

      <AdminRow isAdmin={isAdmin} act={act} />

      <Nested className="flex items-center gap-2.5 px-3 py-2.5">
        <Icon name="sparkles" size={14} style={{ color: "var(--accent)" }} />
        <span className="font-mono text-[11px] leading-relaxed tabular-nums" style={{ color: "var(--text-muted)" }}>
          ASTAT v{meta.version} · TheFunder (MIT) · Citrus + Zapret 2.0
        </span>
      </Nested>
    </SettingsCard>
  );
}
