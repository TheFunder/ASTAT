import { useLayoutEffect, useRef, useState } from "react";
import type { LogLevel } from "../types";
import type { PageProps } from "./types";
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
  { value: "Info", label: "Info" },
  { value: "Warn", label: "Warn" },
  { value: "Error", label: "Error" },
];

const LEVEL_COLORS: Record<LogLevel, string> = {
  Info: "var(--text-2)",
  Warn: "var(--warn)",
  Error: "var(--danger)",
};

export function LogsPage({ snapshot, act }: PageProps) {
  const [filter, setFilter] = useState<LogFilter>("all");
  const listRef = useRef<HTMLDivElement | null>(null);
  const stickToBottom = useRef(true);
  const lastFilter = useRef<LogFilter>("all");

  const entries =
    filter === "all"
      ? snapshot.logs
      : snapshot.logs.filter((entry) => entry.level === filter);

  useLayoutEffect(() => {
    const list = listRef.current;
    if (!list) return;
    if (lastFilter.current !== filter) {
      lastFilter.current = filter;
      stickToBottom.current = true;
    }
    if (stickToBottom.current) {
      list.scrollTop = list.scrollHeight;
    }
  }, [entries.length, filter]);

  const handleScroll = () => {
    const list = listRef.current;
    if (!list) return;
    stickToBottom.current =
      list.scrollHeight - list.scrollTop - list.clientHeight < 24;
  };

  return (
    <div className="page">
      <PageTitle>Системные логи</PageTitle>
      <div style={{ height: 12 }} />

      <GlassCard radius={14} className="flex flex-col flex-1 min-h-0">
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <SectionLabel>ЗАПИСИ ({snapshot.logs.length})</SectionLabel>

          <div className="ml-auto flex flex-wrap items-center gap-2">
            <PillSwitch options={FILTERS} value={filter} onChange={setFilter} />
            <button
              type="button"
              className="btn btn-glass h-[32px] px-3.5"
              onClick={() => act("ClearLogs")}
            >
              <Icon name="trash" size={13} />
              Очистить
            </button>
          </div>
        </div>

        <div style={{ height: 12 }} />

        <Nested
          radius={8}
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
                  : `Нет записей уровня ${filter}.`}
              </div>
            ) : (
              <div className="flex flex-col">
                {entries.map((entry, index) => (
                  <div
                    key={`${entry.timestamp}-${entry.source}-${index}`}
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
