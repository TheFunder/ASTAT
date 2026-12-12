import type { PageProps } from "./types";
import { Icon } from "../components/Icons";
import { GlassCard, SectionLabel, Toggle } from "../components/ui";

export function ZapretPage({ snapshot, act }: PageProps) {
  const running = snapshot.zapret_running;
  const enabled = snapshot.settings.zapret_enabled;
  const gameFilter = snapshot.settings.game_filter;
  const telegramDpi = snapshot.settings.telegram_dpi_enabled;
  const presets = snapshot.zapret_presets;
  const selectedId = snapshot.settings.selected_zapret_preset;

  return (
    <div className="page">
      <div className="page-scroll scroll-thin">
        <h1 className="page-title">Local DPI • Zapret 2.0</h1>
        <div style={{ height: 12 }} />

        <GlassCard radius={20} className="relative overflow-hidden">
          <div
            aria-hidden="true"
            className="absolute inset-0 pointer-events-none"
            style={{
              background: running
                ? "radial-gradient(560px 240px at 12% 0%, rgba(16, 185, 129, 0.16), transparent 70%)"
                : "transparent",
            }}
          />

          <div className="relative flex flex-col md:flex-row md:items-center gap-5">
            <div className="flex items-center gap-4 min-w-0 flex-1">
              <div
                className="grid place-items-center shrink-0"
                style={{
                  width: 74,
                  height: 74,
                  borderRadius: 22,
                  background: running ? "var(--accent-soft)" : "var(--card-2)",
                  border: `1px solid ${
                    running
                      ? "color-mix(in srgb, var(--accent) 28%, transparent)"
                      : "var(--glass-border)"
                  }`,
                  color: running ? "var(--accent)" : "var(--text-2)",
                  boxShadow: running
                    ? "0 14px 36px rgba(16, 185, 129, 0.18), inset 0 1px 0 rgba(255, 255, 255, 0.08)"
                    : "inset 0 1px 0 rgba(255, 255, 255, 0.05)",
                  transition: "background 220ms ease, color 220ms ease, border-color 220ms ease",
                }}
              >
                <Icon name="shield" size={35} strokeWidth={1.5} />
              </div>

              <div className="min-w-0">
                <SectionLabel>LOCAL DPI ENGINE • ZAPRET 2.0 • WINWS2</SectionLabel>
                <div className="flex items-center gap-2.5 mt-2 min-w-0">
                  <span
                    className={`dot ${running ? "dot-live" : ""}`}
                    style={{
                      background: running ? "var(--accent-dot)" : "var(--text-muted)",
                      color: running ? "var(--accent-dot)" : "var(--text-muted)",
                    }}
                  />
                  <span
                    className="text-[15.5px] leading-snug font-semibold truncate"
                    style={{ color: running ? "var(--accent)" : "var(--text-2)" }}
                  >
                    {running
                      ? `Активен (winws2.exe${telegramDpi ? " + Telegram" : ""})`
                      : "Остановлен"}
                  </span>
                </div>
              </div>
            </div>

            <div className="flex flex-col gap-2 w-full md:w-[258px] shrink-0">
              <div className="switch-tile" style={{ padding: "10px 12px" }}>
                <div className="flex-1 min-w-0">
                  <div className="text-[13px] font-semibold" style={{ color: "var(--text-1)" }}>
                    Zapret Local DPI
                  </div>
                </div>
                <Toggle
                  checked={enabled}
                  onChange={(next) => act({ ToggleZapret: next })}
                  label="Zapret Local DPI"
                />
              </div>

              <div className="switch-tile" style={{ padding: "10px 12px" }}>
                <div className="flex-1 min-w-0">
                  <div className="text-[13px] font-semibold" style={{ color: "var(--text-1)" }}>
                    Telegram (MTProto + Звонки)
                  </div>
                  <div className="text-[10.5px] font-mono truncate" style={{ color: "var(--text-muted)" }}>
                    ipset-telegram • TCP 5222 / UDP
                  </div>
                </div>
                <Toggle
                  checked={telegramDpi}
                  onChange={(next) => act({ SetTelegramDpiEnabled: next })}
                  label="Telegram DPI"
                />
              </div>

              <div className="switch-tile" style={{ padding: "10px 12px" }}>
                <div className="flex-1 min-w-0">
                  <div className="text-[13px] font-semibold" style={{ color: "var(--text-1)" }}>
                    GameFilter
                  </div>
                </div>
                <Toggle
                  checked={gameFilter}
                  onChange={(next) => act({ SetGameFilter: next })}
                  label="GameFilter"
                />
              </div>
            </div>
          </div>

          {!snapshot.is_admin ? (
            <div
              className="relative flex flex-col sm:flex-row sm:items-center gap-2.5 mt-4 pt-4"
              style={{ borderTop: "1px solid var(--item)" }}
            >
              <div className="flex items-center gap-2 flex-1 min-w-0">
                <Icon
                  name="shield"
                  size={14}
                  className="shrink-0"
                  style={{ color: "var(--warn)" }}
                />
                <span className="text-[12.5px] leading-snug" style={{ color: "var(--warn)" }}>
                  Для запуска Zapret 2.0.0 требуются права администратора (UAC)
                </span>
              </div>
              <button
                type="button"
                className="btn btn-glass h-[30px] px-3.5 text-[11.5px] shrink-0"
                onClick={() => act("RelaunchElevated")}
              >
                Перезапустить с UAC
              </button>
            </div>
          ) : null}
        </GlassCard>

        <div style={{ height: 12 }} />

        <GlassCard radius={22}>
          <SectionLabel>СТРАТЕГИИ ({presets.length})</SectionLabel>
          <div style={{ height: 10 }} />

          {presets.length === 0 ? (
            <div className="empty-card">
              Пресеты Zapret не найдены рядом с программой в каталоге zapret/.
            </div>
          ) : (
            <div className="flex flex-col gap-1.5">
              {presets.map((preset) => {
                const selected = selectedId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    className="row-hover relative flex w-full items-center gap-3 text-left"
                    aria-pressed={selected}
                    onClick={() => act({ SelectZapretPreset: preset.id })}
                    style={{
                      borderRadius: 14,
                      padding: "10px 14px",
                      background: selected ? "var(--row-selected)" : "var(--card-2)",
                      border: `1px solid ${
                        selected
                          ? "color-mix(in srgb, var(--accent) 26%, transparent)"
                          : "rgba(255, 255, 255, 0.04)"
                      }`,
                      transition: "background 140ms ease, border-color 140ms ease",
                    }}
                  >
                    {selected ? (
                      <span
                        aria-hidden="true"
                        style={{
                          position: "absolute",
                          left: 8,
                          top: "50%",
                          transform: "translateY(-50%)",
                          width: 3.5,
                          height: 22,
                          borderRadius: 2,
                          background: "var(--accent)",
                        }}
                      />
                    ) : null}

                    <div className={`min-w-0 flex-1 ${selected ? "pl-2.5" : ""}`}>
                      <div
                        className="text-[13.5px] font-semibold truncate"
                        style={{ color: selected ? "var(--accent)" : "var(--text-1)" }}
                      >
                        {preset.name}
                      </div>
                      <div
                        className="text-[12px] truncate mt-0.5"
                        style={{ color: "var(--text-2)" }}
                        title={preset.description}
                      >
                        {preset.description}
                      </div>
                    </div>

                    <Icon
                      name={selected ? "check" : "chevron-right"}
                      size={14}
                      className="shrink-0"
                      style={{ color: selected ? "var(--accent)" : "var(--text-muted)" }}
                    />
                  </button>
                );
              })}
            </div>
          )}
        </GlassCard>

        <div style={{ height: 4 }} />
      </div>
    </div>
  );
}
