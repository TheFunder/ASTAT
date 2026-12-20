import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { LogLevel } from "../types";
import type { PageProps } from "./types";
import { sanitizeLogsText } from "../lib/format";
import { Icon } from "../components/Icons";
import {
  GlassCard,
  Nested,
  PageTitle,
  PillSwitch,
  SectionLabel,
} from "../components/ui";

type LogFilter = "all" | LogLevel;

const FILTERS: Array<{ value: LogFilter; label: string }> = [
  { value: "all", label: "Все" },
  { value: "Info", label: "INFO" },
  { value: "Warn", label: "WARN" },
  { value: "Error", label: "ERROR" },
];

const LEVEL_COLORS: Record<LogLevel, string> = {
  Info: "var(--text-2)",
  Warn: "var(--warn)",
  Error: "var(--danger)",
};

export function LogsPage({ snapshot, act }: PageProps) {
  const [filter, setFilter] = useState<LogFilter>("all");
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [paused, setPaused] = useState(false);
  const [copied, setCopied] = useState(false);
  const listRef = useRef<HTMLDivElement | null>(null);
  const stickToBottom = useRef(true);
  const lastFilterKey = useRef("all|all|");
  const copyTimer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
    };
  }, []);

  const sources = useMemo(() => {
    const uniq = new Set<string>();
    for (const entry of snapshot.logs) {
      if (entry.source.trim()) uniq.add(entry.source.trim());
    }
    return ["all", ...Array.from(uniq).sort((a, b) => a.localeCompare(b))];
  }, [snapshot.logs]);

  const activeSource = sources.includes(sourceFilter) ? sourceFilter : "all";

  // Assign deterministic stable keys even for duplicate lines & sliding buffers
  const keyedLogs = useMemo(() => {
    const seen = new Map<string, number>();
    return snapshot.logs.map((entry) => {
      const base = `${entry.timestamp}|${entry.source}|${entry.level}|${entry.message}`;
      const occ = (seen.get(base) ?? 0) + 1;
      seen.set(base, occ);
      return { key: `${base}#${occ}`, entry };
    });
  }, [snapshot.logs]);

  const query = search.trim().toLowerCase();

  const entries = useMemo(() => {
    return keyedLogs.filter(({ entry }) => {
      if (filter !== "all" && entry.level !== filter) return false;
      if (activeSource !== "all" && entry.source.trim() !== activeSource) return false;
      if (!query) return true;
      return (
        entry.message.toLowerCase().includes(query) ||
        entry.source.toLowerCase().includes(query) ||
        entry.timestamp.toLowerCase().includes(query)
      );
    });
  }, [keyedLogs, filter, activeSource, query]);

  const filterKey = `${filter}|${activeSource}|${query}`;

  useLayoutEffect(() => {
    const list = listRef.current;
    if (!list) return;
    if (lastFilterKey.current !== filterKey) {
      lastFilterKey.current = filterKey;
      if (!paused) stickToBottom.current = true;
    }
    if (!paused && stickToBottom.current) {
      list.scrollTop = list.scrollHeight;
    }
  }, [entries.length, filterKey, paused]);

  const handleScroll = () => {
    const list = listRef.current;
    if (!list) return;
    stickToBottom.current =
      list.scrollHeight - list.scrollTop - list.clientHeight < 24;
  };

  const togglePause = () => {
    setPaused((prev) => {
      const next = !prev;
      if (!next) {
        stickToBottom.current = true;
      }
      return next;
    });
  };

  const copySanitizedLogs = () => {
    if (entries.length === 0) return;
    const raw = entries
      .map(
        ({ entry }) =>
          `[${entry.timestamp} ${entry.source}] [${entry.level.toUpperCase()}] ${entry.message}`,
      )
      .join("\n");
    const safe = sanitizeLogsText(raw);
    const clipboard = navigator.clipboard;
    if (!clipboard) return;
    void clipboard
      .writeText(safe)
      .then(() => {
        setCopied(true);
        if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
        copyTimer.current = window.setTimeout(() => setCopied(false), 1800);
      })
      .catch(() => undefined);
  };

  return (
    <div className="page">
      <PageTitle
        right={
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              className={`btn h-[30px] px-3 text-[11.5px] ${paused ? "btn-muted" : "btn-glass"}`}
              onClick={togglePause}
              aria-pressed={paused}
              title={paused ? "Возобновить автопрокрутку" : "Поставить прокрутку на паузу"}
            >
              <Icon name={paused ? "play" : "pause"} size={12} />
              {paused ? "Пауза" : "Автопрокрутка"}
            </button>
            <button
              type="button"
              className="btn btn-glass h-[30px] px-3 text-[11.5px]"
              disabled={entries.length === 0}
              onClick={copySanitizedLogs}
              title="Скопировать видимые записи с очисткой IP, ключей и путей"
            >
              <Icon name={copied ? "check" : "copy"} size={12} />
              {copied ? "Скопировано" : "Копировать"}
            </button>
            <button
              type="button"
              className="btn btn-glass h-[30px] px-3 text-[11.5px]"
              disabled={snapshot.logs.length === 0}
              onClick={() => act("ClearLogs")}
            >
              <Icon name="trash" size={12} />
              Очистить
            </button>
          </div>
        }
      >
        Системные логи
      </PageTitle>
      <div style={{ height: 12 }} />

      <GlassCard radius={24} className="flex flex-col flex-1 min-h-0">
        <div className="flex flex-col gap-2.5 shrink-0">
          <div className="flex flex-wrap items-center gap-2">
            <SectionLabel>
              ЗАПИСИ ({entries.length}
              {entries.length !== snapshot.logs.length ? ` / ${snapshot.logs.length}` : ""})
            </SectionLabel>

            <div className="ml-auto flex flex-wrap items-center gap-2">
              <PillSwitch options={FILTERS} value={filter} onChange={setFilter} />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[180px]">
              <Icon
                name="search"
                size={14}
                className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2"
                style={{ color: "var(--text-muted)" }}
              />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="input w-full h-[32px]"
                style={{ paddingLeft: 32, paddingRight: 30 }}
                placeholder="Поиск по тексту, источнику или времени…"
                aria-label="Поиск по логам"
                spellCheck={false}
              />
              {search ? (
                <button
                  type="button"
                  aria-label="Очистить поиск"
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 grid h-6 w-6 place-items-center rounded-full hover:bg-[var(--hover)]"
                  style={{ color: "var(--text-muted)" }}
                  onClick={() => setSearch("")}
                >
                  <Icon name="x" size={12} />
                </button>
              ) : null}
            </div>

            {sources.length > 2 ? (
              <div className="scroll-thin overflow-x-auto max-w-full">
                <PillSwitch
                  options={sources.map((src) => ({
                    value: src,
                    label: src === "all" ? "Все источники" : src,
                  }))}
                  value={activeSource}
                  onChange={setSourceFilter}
                />
              </div>
            ) : null}
          </div>
        </div>

        <div style={{ height: 10 }} />

        <Nested
          radius={10}
          className="flex-1 min-h-0 overflow-hidden flex"
          style={{ padding: 0 }}
        >
          <div
            ref={listRef}
            className="flex-1 min-h-0 overflow-y-auto scroll-thin"
            style={{ padding: "10px 12px" }}
            onScroll={handleScroll}
            role="log"
          >
            {entries.length === 0 ? (
              <div
                className="grid h-full place-items-center px-4 py-8 text-center text-[13px]"
                style={{ color: "var(--text-muted)" }}
              >
                {snapshot.logs.length === 0
                  ? "Журнал событий пуст."
                  : "По выбранным фильтрам записей нет."}
              </div>
            ) : (
              <div className="flex flex-col">
                {entries.map(({ key, entry }) => (
                  <div
                    key={key}
                    className="log-line flex gap-2 items-baseline min-w-0"
                  >
                    <span
                      className="shrink-0"
                      style={{ color: "var(--text-muted)" }}
                    >
                      [{entry.timestamp} {entry.source}]
                    </span>
                    <span
                      className="min-w-0 whitespace-pre-wrap break-words"
                      style={{ color: LEVEL_COLORS[entry.level] }}
                    >
                      {entry.message}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Nested>
      </GlassCard>
    </div>
  );
}
