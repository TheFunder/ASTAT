import { useEffect, useMemo, useRef, useState } from "react";
import type { CSSProperties } from "react";

import { CountryFlag, Icon } from "../components/Icons";
import {
  GlassCard,
  Nested,
  PageTitle,
  PillSwitch,
  ProgressBar,
  SectionLabel,
  StateCard,
  Tooltip,
} from "../components/ui";
import {
  cleanNodeName,
  formatBytes,
  humanizeError,
  protoBadge,
  protocolChip,
  brandLabel,
} from "../lib/format";
import type { ServerNode } from "../types";
import type { PageProps } from "./types";

function pingColor(ms: number): string {
  if (ms < 130) return "var(--ping-ok)";
  if (ms < 260) return "var(--warn)";
  return "var(--danger)";
}

const headerBtnStyle: CSSProperties = { minHeight: 32, padding: "4px 12px", fontSize: 11.5 };
const actionBtnStyle: CSSProperties = { minHeight: 30, padding: "4px 12px", fontSize: 11.5 };
const resetBtnStyle: CSSProperties = { minHeight: 28, padding: "4px 12px", fontSize: 11 };
const rowChipStyle: CSSProperties = { minHeight: 18, padding: "2px 6px", fontSize: 9.5, lineHeight: 1.2 };
const smallChipStyle: CSSProperties = { minHeight: 17, padding: "2px 6px", fontSize: 9, lineHeight: 1.2 };

export function ServersPage({ snapshot, act }: PageProps) {
  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [rawImport, setRawImport] = useState("");
  const [search, setSearch] = useState("");
  const [groupIdx, setGroupIdx] = useState(0);
  const [inspectedId, setInspectedId] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const copyTimer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
    };
  }, []);

  const copyText = (key: string, text: string) => {
    if (!text) return;
    const clipboard = navigator.clipboard;
    if (!clipboard) return;
    void clipboard
      .writeText(text)
      .then(() => {
        setCopied(key);
        if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
        copyTimer.current = window.setTimeout(() => setCopied(null), 1600);
      })
      .catch(() => undefined);
  };

  const favoriteIds = useMemo(
    () => new Set(snapshot.settings.favorite_server_ids),
    [snapshot.settings.favorite_server_ids],
  );

  const groups = useMemo(() => {
    const result: string[] = ["Все"];
    if (snapshot.settings.favorite_server_ids.length > 0) result.push("Избранное");
    const seen = new Set<string>();
    for (const node of snapshot.nodes) {
      if (node.group && !seen.has(node.group)) {
        seen.add(node.group);
        result.push(node.group);
      }
    }
    return result;
  }, [snapshot.nodes, snapshot.settings.favorite_server_ids.length]);

  const safeGroupIdx = groupIdx < groups.length ? groupIdx : 0;
  const activeGroup = groups[safeGroupIdx];
  const query = search.trim().toLowerCase();

  const filtered = useMemo(() => {
    return snapshot.nodes.filter((node) => {
      const groupOk =
        activeGroup === "Все"
          ? true
          : activeGroup === "Избранное"
            ? favoriteIds.has(node.id)
            : node.group === activeGroup;
      if (!groupOk) return false;
      if (!query) return true;
      const clean = cleanNodeName(node.name, node.country_code).toLowerCase();
      return (
        clean.includes(query) ||
        node.name.toLowerCase().includes(query) ||
        node.server.toLowerCase().includes(query) ||
        protoBadge(node.protocol).toLowerCase().includes(query) ||
        node.transport.network.toLowerCase().includes(query) ||
        node.group.toLowerCase().includes(query)
      );
    });
  }, [snapshot.nodes, activeGroup, query, favoriteIds]);

  const inspected = useMemo<ServerNode | undefined>(() => {
    if (inspectedId) {
      const found = snapshot.nodes.find((node) => node.id === inspectedId);
      if (found) return found;
    }
    const selectedId = snapshot.settings.selected_server_id;
    if (selectedId) {
      const found = snapshot.nodes.find((node) => node.id === selectedId);
      if (found) return found;
    }
    return snapshot.nodes[0];
  }, [inspectedId, snapshot.nodes, snapshot.settings.selected_server_id]);

  const live =
    snapshot.connection === "Connected" || snapshot.connection === "Connecting";
  const inspectedFav = inspected ? favoriteIds.has(inspected.id) : false;
  const inspectedName = inspected
    ? cleanNodeName(inspected.name, inspected.country_code)
    : "";

  let inspectedMeta = "";
  if (inspected) {
    const security = inspected.reality
      ? "REALITY"
      : inspected.obfs
        ? `Obfs: ${inspected.obfs.kind}`
        : inspected.cipher
          ? inspected.cipher
          : inspected.tls
            ? "TLS"
            : "Plain";
    const endpoint = inspected.mport
      ? `${inspected.server}:${inspected.port} (mport ${inspected.mport})`
      : `${inspected.server}:${inspected.port}`;
    const ping = inspected.delay_ms !== null ? `${inspected.delay_ms} ms` : "—";
    inspectedMeta = `${protoBadge(inspected.protocol)} • ${inspected.transport.network || "—"} • ${security} • ${endpoint} • SNI: ${inspected.sni ?? "—"} • ${inspected.group || "—"} • ${ping}`;
  }

  const addSubscription = () => {
    const url = subUrl.trim();
    if (!url) return;
    act({ AddSubscription: { name: subName, url } });
    setSubName("");
    setSubUrl("");
  };

  const importText = () => {
    if (!rawImport.trim()) return;
    act({ ImportTextOrUri: rawImport });
    setRawImport("");
  };

  const selectNode = (id: string) => {
    setInspectedId(id);
    act({ SelectServer: id });
  };

  const deleteNode = (id: string) => {
    if (inspectedId === id) setInspectedId(null);
    act({ DeleteServer: id });
  };

  const toggleInspectedFavorite = () => {
    if (inspected) act({ ToggleFavoriteServer: inspected.id });
  };

  const toggleConnection = () => {
    if (!inspected) return;
    if (live) {
      act("Disconnect");
      return;
    }
    act({ SelectServer: inspected.id });
    act("ConnectSelected");
  };

  const resetFilters = () => {
    setSearch("");
    setGroupIdx(0);
  };

  return (
    <div className="page">
      <PageTitle
        right={
          <div className="hide-narrow flex items-center gap-1.5 tabular-nums">
            <span className="mini-chip">серверов: {snapshot.nodes.length}</span>
            <span className="mini-chip">подписок: {snapshot.subscriptions.length}</span>
          </div>
        }
      >
        Серверы и подписки
      </PageTitle>

      <div className="page-scroll scroll-thin mt-3 flex flex-col gap-2.5 pb-1">
        <GlassCard radius={24} className="shrink-0">
          <div className="flex items-center justify-between gap-3">
            <SectionLabel>Подписки и импорт</SectionLabel>
            {snapshot.subscriptions.length > 0 ? (
              <div className="flex flex-wrap items-center justify-end gap-1.5">
                <Tooltip tip="Обновить все подписки">
                  <button
                    type="button"
                    className="btn btn-glass"
                    style={headerBtnStyle}
                    disabled={snapshot.updating_subs}
                    onClick={() => act("RefreshAllSubscriptions")}
                  >
                    <Icon
                      name="refresh"
                      size={14}
                      className={snapshot.updating_subs ? "animate-spin" : undefined}
                    />
                    {snapshot.updating_subs ? "Обновление..." : "Обновить все"}
                  </button>
                </Tooltip>
                <Tooltip tip="Замерить задержку всех серверов">
                  <button
                    type="button"
                    className="btn btn-glass"
                    style={headerBtnStyle}
                    disabled={snapshot.testing_delays}
                    onClick={() => act("TestAllDelays")}
                  >
                    <Icon
                      name="gauge"
                      size={14}
                      className={snapshot.testing_delays ? "animate-pulse" : undefined}
                    />
                    {snapshot.testing_delays ? "Замер пинга..." : "Замерить пинг"}
                  </button>
                </Tooltip>
              </div>
            ) : null}
          </div>

          <div className="mt-2 flex flex-wrap items-center gap-2">
            <input
              value={subName}
              onChange={(event) => setSubName(event.target.value)}
              className="input w-[152px] shrink-0"
              placeholder="Название (опц.)"
              aria-label="Название подписки"
              spellCheck={false}
            />
            <input
              value={subUrl}
              onChange={(event) => setSubUrl(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  event.preventDefault();
                  addSubscription();
                }
              }}
              className="input min-w-[140px] flex-1"
              placeholder="https://... (ссылка подписки)"
              aria-label="Ссылка подписки"
              spellCheck={false}
            />
            <button
              type="button"
              className="btn btn-accent w-[116px] shrink-0"
              disabled={!subUrl.trim()}
              onClick={addSubscription}
            >
              Добавить
            </button>
          </div>

          <div className="mt-2 flex items-center gap-2">
            <input
              value={rawImport}
              onChange={(event) => setRawImport(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  event.preventDefault();
                  importText();
                }
              }}
              className="input min-w-[140px] flex-1"
              placeholder="vless://  hysteria2://  trojan://  ss://  или Base64 / https://"
              aria-label="Ссылка или текст для импорта"
              spellCheck={false}
            />
            <button
              type="button"
              className="btn btn-glass w-[116px] shrink-0"
              disabled={!rawImport.trim()}
              onClick={importText}
            >
              Импорт
            </button>
          </div>

          {snapshot.subscriptions.length > 0 ? (
            <div className="scroll-thin mt-2.5 max-h-[112px] space-y-[5px] overflow-y-auto pr-1">
              {snapshot.subscriptions.map((sub) => {
                const copyKey = `sub:${sub.id}`;
                const copiedThis = copied === copyKey;
                const title = brandLabel(sub.name) || "Без названия";
                const trafficMeta =
                  sub.used_bytes !== null && sub.total_bytes !== null
                    ? `  •  ${formatBytes(sub.used_bytes)} / ${formatBytes(sub.total_bytes)}`
                    : sub.used_bytes !== null
                      ? `  •  ${formatBytes(sub.used_bytes)}`
                      : "";
                const meta =
                  sub.last_error ??
                  `Серверов: ${sub.node_count}${trafficMeta}  •  Обновлено: ${sub.updated_at ?? "—"}`;
                const ratio =
                  sub.used_bytes !== null && sub.total_bytes !== null && sub.total_bytes > 0
                    ? sub.used_bytes / sub.total_bytes
                    : null;
                const trafficTitle =
                  sub.used_bytes !== null && sub.total_bytes !== null
                    ? `${formatBytes(sub.used_bytes)} из ${formatBytes(sub.total_bytes)}`
                    : undefined;

                return (
                  <Nested key={sub.id} radius={8} className="px-2.5 py-2">
                    <div className="flex items-center gap-3">
                      <div className="min-w-0 flex-1">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <span
                            className="truncate text-[13.5px] font-semibold"
                            style={{ color: "var(--text-1)" }}
                            title={sub.url || title}
                          >
                            {title}
                          </span>
                          {sub.is_mikan_panel ? (
                            <span
                              className="chip shrink-0"
                              style={{
                                ...smallChipStyle,
                                background: "var(--accent-soft)",
                                color: "var(--accent)",
                              }}
                            >
                              Mikan
                            </span>
                          ) : null}
                        </div>
                        <div className="mt-0.5 flex min-w-0 items-center gap-2">
                          <div
                            className="min-w-0 flex-1 truncate font-mono text-[10.5px] tabular-nums"
                            style={{
                              color: sub.last_error ? "var(--danger)" : "var(--text-muted)",
                            }}
                            title={sub.last_error ? humanizeError(sub.last_error).description : meta}
                          >
                            {sub.last_error ? humanizeError(sub.last_error).title : meta}
                          </div>
                          {sub.last_error ? (
                            <button
                              type="button"
                              className="text-[10.5px] font-semibold shrink-0 hover:underline"
                              style={{ color: "var(--accent)" }}
                              onClick={() => act({ RefreshSubscription: sub.id })}
                            >
                              Повторить
                            </button>
                          ) : null}
                          {ratio !== null ? (
                            <div className="w-[64px] shrink-0" title={trafficTitle}>
                              <ProgressBar
                                value={ratio}
                                color={ratio >= 0.9 ? "var(--warn)" : undefined}
                              />
                            </div>
                          ) : null}
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-0.5">
                        <button
                          type="button"
                          title={copiedThis ? "Скопировано" : "Копировать ссылку подписки"}
                          aria-label="Копировать ссылку подписки"
                          disabled={!sub.url}
                          className="grid h-[26px] w-[26px] place-items-center rounded-[8px] transition-colors hover:bg-[var(--hover)] disabled:opacity-40"
                          style={{ color: copiedThis ? "var(--accent)" : "var(--text-muted)" }}
                          onClick={() => copyText(copyKey, sub.url)}
                        >
                          <Icon name={copiedThis ? "check" : "link"} size={14} />
                        </button>
                        <button
                          type="button"
                          title="Обновить подписку"
                          aria-label="Обновить подписку"
                          className="grid h-[26px] w-[26px] place-items-center rounded-[8px] transition-colors hover:bg-[var(--hover)]"
                          style={{ color: "var(--text-1)" }}
                          onClick={() => act({ RefreshSubscription: sub.id })}
                        >
                          <Icon
                            name="refresh"
                            size={14}
                            className={snapshot.updating_subs ? "animate-spin" : undefined}
                          />
                        </button>
                        <button
                          type="button"
                          title="Удалить подписку"
                          aria-label="Удалить подписку"
                          className="grid h-[26px] w-[26px] place-items-center rounded-[8px] transition-colors hover:bg-[var(--close-hover)]"
                          style={{ color: "var(--danger)" }}
                          onClick={() => act({ DeleteSubscription: sub.id })}
                        >
                          <Icon name="trash" size={14} />
                        </button>
                      </div>
                    </div>
                  </Nested>
                );
              })}
            </div>
          ) : (
            <div
              className="mt-2.5 flex items-center gap-2 rounded-[8px] border border-dashed px-3 py-2 text-[11.5px]"
              style={{
                borderColor: "var(--glass-border)",
                background: "var(--item)",
                color: "var(--text-muted)",
              }}
            >
              <Icon name="link" size={14} />
              <span className="truncate">
                Подписок пока нет — вставьте ссылку подписки или импортируйте сервер.
              </span>
            </div>
          )}
        </GlassCard>

        {inspected ? (
          <GlassCard radius={24} className="shrink-0">
            <div className="flex flex-wrap items-center gap-3">
              <CountryFlag code={inspected.country_code} size={28} />

              <div className="min-w-[160px] flex-1">
                <div className="flex min-w-0 items-center gap-2">
                  <span
                    className="truncate text-[14px] font-semibold"
                    style={{ color: "var(--text-1)" }}
                    title={inspected.name}
                  >
                    {inspectedName}
                  </span>
                  {snapshot.connection === "Connected" &&
                  snapshot.connected_server?.id === inspected.id ? (
                    <span
                      className="chip shrink-0"
                      style={{
                        ...smallChipStyle,
                        background: "var(--accent-soft)",
                        color: "var(--accent)",
                      }}
                    >
                      Активен
                    </span>
                  ) : null}
                </div>
                <div
                  className="mt-0.5 truncate font-mono text-[10.5px]"
                  style={{ color: "var(--text-muted)" }}
                  title={inspectedMeta}
                >
                  {inspectedMeta}
                </div>
              </div>

              <div className="flex flex-wrap shrink-0 items-center gap-1.5">
                <button
                  type="button"
                  className="btn btn-glass"
                  style={{ ...actionBtnStyle, color: "var(--danger)" }}
                  onClick={() => deleteNode(inspected.id)}
                >
                  Удалить
                </button>
                {inspected.raw_uri ? (
                  <button
                    type="button"
                    className="btn btn-glass"
                    style={actionBtnStyle}
                    title="Копировать ссылку сервера"
                    onClick={() => copyText(`node:${inspected.id}`, inspected.raw_uri ?? "")}
                  >
                    <Icon
                      name={copied === `node:${inspected.id}` ? "check" : "link"}
                      size={13}
                      style={{
                        color:
                          copied === `node:${inspected.id}`
                            ? "var(--accent)"
                            : "var(--text-muted)",
                      }}
                    />
                    {copied === `node:${inspected.id}` ? "Готово" : "URI"}
                  </button>
                ) : null}
                <button
                  type="button"
                  className="btn btn-glass"
                  style={actionBtnStyle}
                  aria-pressed={inspectedFav}
                  onClick={toggleInspectedFavorite}
                >
                  <Icon
                    name={inspectedFav ? "star-filled" : "star"}
                    size={13}
                    style={{ color: inspectedFav ? "var(--accent)" : "var(--text-muted)" }}
                  />
                  {inspectedFav ? "В избранном" : "Избранное"}
                </button>
                <button
                  type="button"
                  className={`btn ${live ? "btn-glass" : "btn-accent"}`}
                  style={live ? { ...actionBtnStyle, color: "var(--danger)" } : actionBtnStyle}
                  onClick={toggleConnection}
                >
                  <Icon name="power" size={14} />
                  {live ? "Отключить" : "Подключить"}
                </button>
              </div>
            </div>
          </GlassCard>
        ) : null}

        <GlassCard
          radius={24}
          className="flex min-h-[200px] flex-1 flex-col overflow-hidden"
        >
          <div className="flex shrink-0 items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-2.5">
              <SectionLabel>Серверы ({snapshot.nodes.length})</SectionLabel>
              {snapshot.testing_delays ? (
                <span
                  className="flex shrink-0 items-center gap-1.5 font-mono text-[10px]"
                  style={{ color: "var(--accent)" }}
                >
                  <Icon name="gauge" size={12} className="animate-pulse" />
                  Замер пинга...
                </span>
              ) : null}
            </div>

            {groups.length > 1 ? (
              <div className="scroll-thin min-w-0 max-w-[65%] overflow-x-auto">
                <PillSwitch
                  options={groups.map((group, index) => ({
                    value: index,
                    label: group,
                  }))}
                  value={safeGroupIdx}
                  onChange={setGroupIdx}
                  style={{ maxWidth: "none" }}
                />
              </div>
            ) : null}
          </div>

          <div className="relative mt-2 shrink-0">
            <Icon
              name="search"
              size={15}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2"
              style={{ color: "var(--text-muted)" }}
            />
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              className="input w-full"
              style={{ paddingLeft: 36, paddingRight: 34 }}
              placeholder="Поиск по имени, хосту, протоколу..."
              aria-label="Поиск по серверам"
              spellCheck={false}
            />
            {search ? (
              <button
                type="button"
                aria-label="Очистить поиск"
                className="absolute right-2 top-1/2 grid h-6 w-6 -translate-y-1/2 place-items-center rounded-full transition-colors hover:bg-[var(--hover)]"
                style={{ color: "var(--text-muted)" }}
                onClick={() => setSearch("")}
              >
                <Icon name="x" size={13} />
              </button>
            ) : null}
          </div>

          <div className="scroll-thin mt-2 min-h-0 flex-1 overflow-y-auto pr-1">
            {filtered.length === 0 ? (
              <StateCard
                className="min-h-[168px] justify-center"
                icon={snapshot.nodes.length === 0 ? "servers" : "search"}
                tone={snapshot.nodes.length === 0 ? "accent" : "neutral"}
                title={snapshot.nodes.length === 0 ? "Серверов пока нет" : "Ничего не найдено"}
                description={
                  snapshot.nodes.length === 0
                    ? "Вставьте ссылку подписки или ключ доступа выше — список сразу появится здесь."
                    : "По вашему фильтру или запросу серверы не найдены."
                }
                actions={
                  snapshot.nodes.length > 0 ? (
                    <button
                      type="button"
                      className="btn btn-glass"
                      style={resetBtnStyle}
                      onClick={resetFilters}
                    >
                      Сбросить фильтры
                    </button>
                  ) : snapshot.subscriptions.length > 0 ? (
                    <button
                      type="button"
                      className="btn btn-glass"
                      style={resetBtnStyle}
                      disabled={snapshot.updating_subs}
                      onClick={() => act("RefreshAllSubscriptions")}
                    >
                      Обновить подписки
                    </button>
                  ) : undefined
                }
              />
            ) : (
              <div className="space-y-1">
                {filtered.map((node) => {
                  const isSelected =
                    snapshot.settings.selected_server_id === node.id;
                  const isFav = favoriteIds.has(node.id);
                  const nodeName = cleanNodeName(node.name, node.country_code);
                  const chip = protocolChip(node);

                  return (
                    <div
                      key={node.id}
                      role="button"
                      tabIndex={0}
                      aria-current={isSelected ? "true" : undefined}
                      className={`relative flex min-h-[50px] cursor-pointer items-center gap-2.5 rounded-[8px] border px-3 py-1.5 outline-none transition-colors duration-150 focus-visible:ring-2 ${
                        isSelected ? "" : "row-hover bg-[var(--card-2)]"
                      }`}
                      style={
                        isSelected
                          ? {
                              background: "var(--row-selected)",
                              borderColor:
                                "color-mix(in srgb, var(--accent) 42%, transparent)",
                            }
                          : { borderColor: "var(--glass-border)" }
                      }
                      onClick={() => selectNode(node.id)}
                      onKeyDown={(event) => {
                        if (event.target !== event.currentTarget) return;
                        if (event.key === "Enter" || event.key === " ") {
                          event.preventDefault();
                          selectNode(node.id);
                        }
                      }}
                    >
                      {isSelected ? (
                        <span
                          aria-hidden="true"
                          className="absolute left-0 top-1/2 h-7 w-[3.5px] -translate-y-1/2 rounded-r-full"
                          style={{ background: "var(--accent)" }}
                        />
                      ) : null}

                      <CountryFlag code={node.country_code} size={26} />

                      <div className="min-w-0 flex-1">
                        <div
                          className="truncate text-[13.5px] font-semibold leading-snug"
                          style={{ color: "var(--text-1)" }}
                          title={node.name}
                        >
                          {nodeName}
                        </div>
                        <div className="mt-0.5 flex min-w-0 items-center gap-1.5">
                          <span className="chip shrink-0" style={rowChipStyle}>
                            {chip}
                          </span>
                          <span
                            className="truncate font-mono text-[10.5px] tabular-nums"
                            style={{ color: "var(--text-muted)" }}
                          >
                            {node.server}:{node.port} · {brandLabel(node.group) || "—"}
                          </span>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-0.5">
                        <button
                          type="button"
                          title={isFav ? "Убрать из избранного" : "В избранное"}
                          aria-label={
                            isFav ? "Убрать из избранного" : "Добавить в избранное"
                          }
                          aria-pressed={isFav}
                          className="grid h-7 w-7 place-items-center rounded-[9px] transition-colors hover:bg-[var(--hover)]"
                          style={{
                            color: isFav ? "var(--accent)" : "var(--text-muted)",
                          }}
                          onClick={(event) => {
                            event.stopPropagation();
                            act({ ToggleFavoriteServer: node.id });
                          }}
                        >
                          <Icon name={isFav ? "star-filled" : "star"} size={15} />
                        </button>
                        <button
                          type="button"
                          title="Удалить сервер"
                          aria-label="Удалить сервер"
                          className="grid h-7 w-7 place-items-center rounded-[9px] transition-colors hover:bg-[var(--close-hover)]"
                          style={{ color: "var(--text-muted)" }}
                          onClick={(event) => {
                            event.stopPropagation();
                            deleteNode(node.id);
                          }}
                        >
                          <Icon name="trash" size={15} />
                        </button>

                        <div className="ml-1.5 w-[58px] shrink-0 text-right tabular-nums">
                          {node.delay_ms !== null ? (
                            <span
                              className={`font-mono text-[11.5px] ${
                                snapshot.testing_delays ? "animate-pulse" : ""
                              }`}
                              style={{ color: pingColor(node.delay_ms) }}
                            >
                              {node.delay_ms} ms
                            </span>
                          ) : (
                            <span
                              className="font-mono text-[11.5px]"
                              style={{ color: "var(--text-muted)" }}
                            >
                              {snapshot.testing_delays ? "…" : "—"}
                            </span>
                          )}
                        </div>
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
