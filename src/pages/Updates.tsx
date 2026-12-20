import type { UpdateState } from "../types";
import type { PageProps } from "./types";
import { formatBytes, humanizeError, stripVersion } from "../lib/format";
import { Icon } from "../components/Icons";
import { Markdown } from "../components/Markdown";
import {
  GlassCard,
  Nested,
  PageTitle,
  ProgressBar,
  SectionLabel,
  StateCard,
} from "../components/ui";

function channelOf(version: string): string {
  const lower = version.toLowerCase();
  if (lower.includes("alpha")) return "ALPHA";
  if (lower.includes("beta")) return "BETA";
  if (lower.includes("rc")) return "RC";
  return "STABLE";
}

function StatusDot({ color, pulse = false }: { color: string; pulse?: boolean }) {
  return (
    <span
      className={`dot ${pulse ? "dot-live" : ""}`}
      style={{ background: color, color }}
    />
  );
}

function UpdateStateView({
  state,
  version,
  repo,
  onCheck,
  onInstall,
}: {
  state: UpdateState;
  version: string;
  repo: string;
  onCheck: () => void;
  onInstall: () => void;
}) {
  if (state === "Idle") {
    return (
      <div className="flex items-start gap-2.5">
        <StatusDot color="var(--text-muted)" />
        <span className="text-[13px] leading-relaxed" style={{ color: "var(--text-2)" }}>
          Фоновая проверка включена: приложение само находит и загружает новые версии.
        </span>
      </div>
    );
  }

  if (state === "Checking") {
    return (
      <div className="flex items-start gap-2.5">
        <StatusDot color="var(--warn)" pulse />
        <span className="text-[13px] leading-relaxed" style={{ color: "var(--text-2)" }}>
          Проверка релизов {repo}...
        </span>
      </div>
    );
  }

  if ("UpToDate" in state) {
    return (
      <div className="flex items-start gap-2.5">
        <StatusDot color="var(--accent-dot)" />
        <span className="text-[13px] leading-relaxed" style={{ color: "var(--accent)" }}>
          Установлена актуальная версия (v{stripVersion(state.UpToDate.version)}).
        </span>
      </div>
    );
  }

  if ("Downloading" in state) {
    const { tag, progress_pct, downloaded, total } = state.Downloading;
    const sizeText =
      total > 0
        ? `${formatBytes(downloaded)} / ${formatBytes(total)}`
        : formatBytes(downloaded);
    return (
      <div>
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5 min-w-0">
            <StatusDot color="var(--accent-dot)" pulse />
            <span
              className="text-[13.5px] font-semibold leading-relaxed"
              style={{ color: "var(--accent)" }}
            >
              Загрузка обновления {tag} ({progress_pct}%)...
            </span>
          </div>
          <span
            className="shrink-0 font-mono text-[11.5px] tabular-nums"
            style={{ color: "var(--text-2)" }}
          >
            {sizeText}
          </span>
        </div>
        <div className="mt-2.5">
          <ProgressBar value={progress_pct / 100} />
        </div>
      </div>
    );
  }

  if ("Downloaded" in state) {
    const { tag, notes } = state.Downloaded;
    const trimmedNotes = notes.trim();
    return (
      <div>
        <div className="flex items-start gap-2.5">
          <StatusDot color="var(--accent-dot)" />
          <span
            className="text-[13.5px] font-semibold leading-relaxed"
            style={{ color: "var(--accent)" }}
          >
            {`Обновление ${tag} загружено и готово к установке (установлена v${stripVersion(version)})`}
          </span>
        </div>

        {trimmedNotes ? (
          <div
            className="mt-2.5 rounded-[10px] p-3 max-h-[240px] overflow-y-auto scroll-thin"
            style={{
              background: "var(--item)",
              border: "1px solid var(--glass-border)",
            }}
          >
            <Markdown text={trimmedNotes} />
          </div>
        ) : null}

        <button
          type="button"
          className="btn btn-accent h-[36px] px-4 mt-3"
          onClick={onInstall}
        >
          Установить обновление
        </button>
      </div>
    );
  }

  if ("Installing" in state) {
    return (
      <div className="flex items-start gap-2.5">
        <StatusDot color="var(--accent-dot)" pulse />
        <span
          className="text-[13.5px] font-semibold leading-relaxed"
          style={{ color: "var(--accent)" }}
        >
          Запускаем установщик {state.Installing.tag} — приложение автоматически
          перезапустится...
        </span>
      </div>
    );
  }

  if ("Failed" in state) {
    const info = humanizeError(state.Failed);
    return (
      <StateCard
        compact
        tone="danger"
        icon={info.kind === "offline" ? "wifi-off" : "alert-circle"}
        title={info.title}
        description={info.description}
        actions={
          <button type="button" className="btn btn-glass min-h-[32px] px-3.5" onClick={onCheck}>
            Повторить проверку
          </button>
        }
      />
    );
  }

  return null;
}

export function UpdatesPage({ snapshot, act, meta }: PageProps) {
  const state = snapshot.update_state;
  const isChecking = state === "Checking";
  const isDownloading = typeof state === "object" && "Downloading" in state;
  const isInstalling = typeof state === "object" && "Installing" in state;
  const busy = isChecking || isDownloading || isInstalling;

  const checkLabel = isChecking
    ? "Проверка..."
    : isDownloading
      ? "Загрузка..."
      : isInstalling
        ? "Установка..."
        : "Проверить обновления";

  const version = stripVersion(meta.version);
  const channel = channelOf(meta.version);

  return (
    <div className="page">
      <div className="page-scroll scroll-thin">
        <PageTitle>Обновления</PageTitle>
        <div style={{ height: 12 }} />

        <GlassCard radius={24} className="relative overflow-hidden">
          <div className="relative flex flex-col md:flex-row md:items-center gap-4 justify-between">
            <div className="flex items-start gap-3.5 min-w-0">
              <span
                className="telemetry-icon shrink-0"
                style={{
                  width: 42,
                  height: 42,
                  flexBasis: 42,
                  color: "var(--accent)",
                  background: "var(--accent-soft)",
                }}
              >
                <Icon name="updates" size={20} />
              </span>

              <div className="min-w-0">
                <SectionLabel>GITHUB RELEASES</SectionLabel>
                <div
                  className="font-display font-semibold text-[19px] leading-tight mt-1 truncate"
                  style={{ color: "var(--text-1)" }}
                >
                  {meta.displayName}{" "}
                  <span
                    style={{
                      fontFamily: '"JetBrains Mono", monospace',
                      fontSize: 15,
                      color: "var(--text-2)",
                    }}
                  >
                    v{version}
                  </span>
                </div>

                <div
                  className="flex items-center gap-1.5 mt-1 min-w-0 text-[12.5px]"
                  style={{ color: "var(--text-2)" }}
                  title={`https://github.com/${meta.githubRepo}`}
                >
                  <Icon name="link" size={12} className="shrink-0" />
                  <span className="truncate">
                    Автообновление из github.com/{meta.githubRepo} (фон + 4 ч)
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 mt-2.5">
                  <span className="chip">КАНАЛ {channel}</span>
                  <span className="chip">BUILD {version}</span>
                </div>
              </div>
            </div>

            <button
              type="button"
              className="btn btn-accent h-[38px] min-w-[182px] shrink-0"
              disabled={busy}
              onClick={() => act("CheckUpdates")}
            >
              {checkLabel}
            </button>
          </div>
        </GlassCard>

        <div style={{ height: 12 }} />

        <GlassCard radius={24}>
          <SectionLabel>СОСТОЯНИЕ ОБНОВЛЕНИЯ</SectionLabel>
          <div style={{ height: 10 }} />

          <div aria-live="polite">
            <Nested
              radius={8}
              className={isChecking ? "shimmer" : ""}
              style={{ padding: 12 }}
            >
              <UpdateStateView
                state={state}
                version={meta.version}
                repo={meta.githubRepo}
                onCheck={() => act("CheckUpdates")}
                onInstall={() => act("InstallDownloadedUpdate")}
              />
            </Nested>
          </div>
        </GlassCard>

        <div
          className="flex items-start gap-2 mt-3 text-[11.5px] leading-relaxed"
          style={{ color: "var(--text-muted)" }}
        >
          <Icon name="updates" size={13} className="shrink-0" style={{ marginTop: 2 }} />
          <span>
            Обновления проверяются автоматически при запуске и повторно каждые 4
            часа. Установщик скачивается в фоне, а установка запускается только по
            команде.
          </span>
        </div>

        <div style={{ height: 4 }} />
      </div>
    </div>
  );
}
