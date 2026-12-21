import { useMemo, useState } from "react";
import type { ConnectionItem } from "../types";
import type { PageProps } from "./types";
import { formatBytes } from "../lib/format";
import { Icon } from "../components/Icons";
import {
  GlassCard,
  PageTitle,
  PillSwitch,
  SectionLabel,
  StateCard,
} from "../components/ui";

type ConnFilter = "all" | "tcp" | "udp" | "DIRECT" | "PROXY" | "REJECT";

const FILTER_OPTIONS: Array<{ value: ConnFilter; label: string }> = [
  { value: "all", label: "Все" },
  { value: "tcp", label: "TCP" },
  { value: "udp", label: "UDP" },
  { value: "DIRECT", label: "DIRECT" },
  { value: "PROXY", label: "PROXY" },
  { value: "REJECT", label: "REJECT" },
];

function classifyOutbound(conn: ConnectionItem): "DIRECT" | "PROXY" | "REJECT" {
  const joined = `${conn.chains.join(" ")} ${conn.rule}`.toUpperCase();
  if (joined.includes("REJECT") || joined.includes("BLOCK")) return "REJECT";
  if (joined.includes("DIRECT")) return "DIRECT";
  return "PROXY";
}

function buildQuickRule(conn: ConnectionItem, action: "DIRECT" | "PROXY" | "REJECT"): string | null {
  const host = conn.host.trim();
  if (host && host.includes(".") && !/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    return `DOMAIN-SUFFIX,${host},${action}`;
  }
  const ip = conn.destination_ip.trim();
  if (ip) {
    if (ip.includes(":")) return `IP-CIDR,${ip}/128,${action}`;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) return `IP-CIDR,${ip}/32,${action}`;
  }
  const proc = conn.process.trim();
  if (proc && !proc.includes("/") && !proc.includes("\\")) {
    return `PROCESS-NAME,${proc},${action}`;
  }
  return null;
}

export function ConnectionsPage({ snapshot, act }: PageProps) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<ConnFilter>("all");
  const [notice, setNotice] = useState<string | null>(null);

  const query = search.trim().toLowerCase();

  const filtered = useMemo(() => {
    return snapshot.connections.filter((conn) => {
      if (filter === "tcp" || filter === "udp") {
        if (conn.network.toLowerCase() !== filter) return false;
      } else if (filter !== "all") {
        if (classifyOutbound(conn) !== filter) return false;
      }
      if (!query) return true;
      return (
        conn.host.toLowerCase().includes(query) ||
        conn.destination_ip.toLowerCase().includes(query) ||
        conn.process.toLowerCase().includes(query) ||
        conn.rule.toLowerCase().includes(query) ||
        conn.rule_payload.toLowerCase().includes(query) ||
        conn.chains.some((c) => c.toLowerCase().includes(query))
      );
    });
  }, [snapshot.connections, filter, query]);

  const addQuickRule = (conn: ConnectionItem, action: "DIRECT" | "PROXY" | "REJECT") => {
    const rule = buildQuickRule(conn, action);
    if (!rule) {
      setNotice("Не удалось сформировать правило для этого соединения.");
      return;
    }
    const existing = snapshot.settings.custom_rules ?? [];
    if (existing.includes(rule)) {
      setNotice(`Правило уже существует: ${rule}`);
      return;
    }
    act({ SetCustomRules: [...existing, rule] });
    setNotice(`Добавлено правило: ${rule}`);
    window.setTimeout(() => setNotice(null), 2600);
  };

  return (
    <div className="page">
      <PageTitle
        right={
          <div className="flex flex-wrap items-center gap-2">
            <span className="mini-chip tabular-nums">
              активных: {snapshot.connections.length}
            </span>
            <button
              type="button"
              className="btn btn-glass h-[30px] px-3 text-[11.5px]"
              disabled={snapshot.connections.length === 0}
              style={snapshot.connections.length > 0 ? { color: "var(--danger)" } : undefined}
              onClick={() => act("CloseAllConnections")}
            >
              <Icon name="x" size={13} />
              Закрыть все
            </button>
          </div>
        }
      >
        Активные соединения
      </PageTitle>

      <div className="mt-3 flex flex-col gap-2.5 flex-1 min-h-0">
        {notice ? (
          <div
            className="rounded-[10px] px-3 py-2 text-[11.5px] font-mono shrink-0"
            style={{
              background: "var(--accent-soft)",
              color: "var(--accent)",
              border: "1px solid color-mix(in srgb, var(--accent) 28%, transparent)",
            }}
          >
            {notice}
          </div>
        ) : null}

        <GlassCard radius={22} className="glass-reactive flex flex-col flex-1 min-h-0 overflow-hidden">
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div className="relative flex-1 min-w-[200px]">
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
                placeholder="Поиск по домену, IP, процессу, правилу или маршруту…"
                aria-label="Поиск по соединениям"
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
            <div className="scroll-thin overflow-x-auto max-w-full">
              <PillSwitch options={FILTER_OPTIONS} value={filter} onChange={setFilter} />
            </div>
          </div>

          <div className="mt-2.5 flex items-center justify-between shrink-0">
            <SectionLabel>
              СОЕДИНЕНИЯ ({filtered.length}
              {filtered.length !== snapshot.connections.length ? ` / ${snapshot.connections.length}` : ""})
            </SectionLabel>
          </div>

          <div className="scroll-thin mt-2 flex-1 min-h-0 overflow-y-auto pr-1">
            {filtered.length === 0 ? (
              <StateCard
                className="min-h-[200px] justify-center"
                icon="activity"
                tone={snapshot.connection === "Connected" ? "neutral" : "accent"}
                title={
                  snapshot.connection === "Connected"
                    ? "Нет подходящих соединений"
                    : "Ядро сейчас не подключено"
                }
                description={
                  snapshot.connection === "Connected"
                    ? "Активные сокеты появятся здесь автоматически, как только приложения откроют сеть."
                    : "Подключите сервер на главной странице, чтобы просматривать и управлять живыми соединениями."
                }
              />
            ) : (
              <div className="flex flex-col gap-1.5">
                {filtered.map((conn) => {
                  const target = conn.host || conn.destination_ip || "—";
                  const dest = conn.port ? `${target}:${conn.port}` : target;
                  const outKind = classifyOutbound(conn);
                  const badgeStyle =
                    outKind === "REJECT"
                      ? { background: "rgba(239, 68, 68, 0.14)", color: "var(--danger)" }
                      : outKind === "DIRECT"
                        ? { background: "rgba(16, 185, 129, 0.14)", color: "var(--ping-ok)" }
                        : { background: "var(--accent-soft)", color: "var(--accent)" };
                  const routeLabel = conn.chains.length > 0 ? conn.chains[conn.chains.length - 1] : outKind;
                  const ruleText = conn.rule_payload
                    ? `${conn.rule}(${conn.rule_payload})`
                    : conn.rule || "Match";

                  return (
                    <div
                      key={conn.id}
                      className="rounded-[10px] border px-3 py-2 flex flex-wrap items-center gap-2.5 row-hover"
                      style={{
                        background: "var(--card-2)",
                        borderColor: "var(--glass-border)",
                      }}
                    >
                      <div className="min-w-[200px] flex-1">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span
                            className="font-mono text-[12px] font-semibold truncate select-text"
                            style={{ color: "var(--text-1)" }}
                            title={dest}
                          >
                            {dest}
                          </span>
                          <span className="mini-chip shrink-0 uppercase">{conn.network}</span>
                          <span className="chip shrink-0" style={badgeStyle}>
                            {routeLabel}
                          </span>
                        </div>
                        <div
                          className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10.5px]"
                          style={{ color: "var(--text-muted)" }}
                        >
                          {conn.process ? (
                            <span className="truncate max-w-[160px]" title={conn.process}>
                              {conn.process}
                            </span>
                          ) : null}
                          <span className="truncate max-w-[240px]" title={ruleText}>
                            {ruleText}
                          </span>
                          <span className="tabular-nums">
                            ↓ {formatBytes(conn.download_bytes)} · ↑ {formatBytes(conn.upload_bytes)}
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          className="btn btn-glass min-h-[26px] px-2 text-[10.5px] font-mono"
                          title="Добавить правило DIRECT"
                          onClick={() => addQuickRule(conn, "DIRECT")}
                        >
                          DIRECT
                        </button>
                        <button
                          type="button"
                          className="btn btn-glass min-h-[26px] px-2 text-[10.5px] font-mono"
                          title="Добавить правило PROXY"
                          onClick={() => addQuickRule(conn, "PROXY")}
                        >
                          PROXY
                        </button>
                        <button
                          type="button"
                          className="btn btn-glass min-h-[26px] px-2 text-[10.5px] font-mono"
                          style={{ color: "var(--danger)" }}
                          title="Добавить правило REJECT"
                          onClick={() => addQuickRule(conn, "REJECT")}
                        >
                          REJECT
                        </button>
                        <button
                          type="button"
                          className="grid h-[26px] w-[26px] place-items-center rounded-[8px] hover:bg-[var(--close-hover)]"
                          style={{ color: "var(--text-muted)" }}
                          aria-label={`Закрыть соединение ${dest}`}
                          title="Закрыть соединение"
                          onClick={() => act({ CloseConnection: conn.id })}
                        >
                          <Icon name="x" size={13} />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </GlassCard>
      </div>
    </div>
  );
}
