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
  brandLabel,
  cleanNodeName,
  formatBytes,
  formatExpiry,
  humanizeError,
  isValidImportPayload,
  isValidSubscriptionUrl,
  protoBadge,
  protocolChip,
} from "../lib/format";
import { UA_PRESETS, type ProxyChain, type ServerNode, type Subscription } from "../types";
import type { PageProps } from "./types";

type SortMode = "default" | "ping" | "name" | "protocol";

const SORT_OPTIONS: Array<{ value: SortMode; label: string }> = [
  { value: "default", label: "Обычный" },
  { value: "ping", label: "Пинг" },
  { value: "name", label: "Имя" },
  { value: "protocol", label: "Протокол" },
];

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

function isInsecureNode(node: ServerNode): boolean {
  return Boolean(node.insecure || node.skip_cert_verify);
}

export function ServersPage({ snapshot, act }: PageProps) {
  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [subError, setSubError] = useState<string | null>(null);
  const [subNotice, setSubNotice] = useState<string | null>(null);
  const [rawImport, setRawImport] = useState("");
  const [importError, setImportError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [groupIdx, setGroupIdx] = useState(0);
  const [sortMode, setSortMode] = useState<SortMode>("default");
  const [inspectedId, setInspectedId] = useState<string | null>(null);
  const [uaEditSubId, setUaEditSubId] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const [switchAttemptedId, setSwitchAttemptedId] = useState<string | null>(null);
  const copyTimer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimer.current !== null) window.clearTimeout(copyTimer.current);
    };
  }, []);

  useEffect(() => {
    if (snapshot.connection === "Connected") {
      setSwitchAttemptedId(null);
    }
  }, [snapshot.connection]);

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
    const list = snapshot.nodes.filter((node) => {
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

    if (sortMode === "default") return list;

    return [...list].sort((a, b) => {
      if (sortMode === "ping") {
        const pa = a.delay_ms !== null && a.delay_ms > 0 ? a.delay_ms : Number.POSITIVE_INFINITY;
        const pb = b.delay_ms !== null && b.delay_ms > 0 ? b.delay_ms : Number.POSITIVE_INFINITY;
        if (pa !== pb) return pa - pb;
        return cleanNodeName(a.name, a.country_code).localeCompare(
          cleanNodeName(b.name, b.country_code),
          "ru",
        );
      }
      if (sortMode === "name") {
        return cleanNodeName(a.name, a.country_code).localeCompare(
          cleanNodeName(b.name, b.country_code),
          "ru",
        );
      }
      const pCmp = protoBadge(a.protocol).localeCompare(protoBadge(b.protocol));
      if (pCmp !== 0) return pCmp;
      const pa = a.delay_ms !== null && a.delay_ms > 0 ? a.delay_ms : Number.POSITIVE_INFINITY;
      const pb = b.delay_ms !== null && b.delay_ms > 0 ? b.delay_ms : Number.POSITIVE_INFINITY;
      return pa - pb;
    });
  }, [snapshot.nodes, activeGroup, query, favoriteIds, sortMode]);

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
  const connectionError =
    typeof snapshot.connection === "object" && "Error" in snapshot.connection
      ? snapshot.connection.Error
      : null;
  const inspectedIsActive = Boolean(
    inspected &&
      snapshot.connection === "Connected" &&
      snapshot.connected_server?.id === inspected.id,
  );
  const inspectedFav = inspected ? favoriteIds.has(inspected.id) : false;
  const inspectedInsecure = inspected ? isInsecureNode(inspected) : false;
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
    const check = isValidSubscriptionUrl(url);
    if (!check.ok) {
      setSubError(check.error ?? "Некорректная ссылка подписки");
      setSubNotice(null);
      return;
    }
    setSubError(null);
    setSubNotice(
      check.insecureHttp
        ? "Добавлено без шифрования (HTTP): ID устройства не передаётся."
        : null,
    );
    act({ AddSubscription: { name: subName.trim(), url } });
    setSubName("");
    setSubUrl("");
  };

  const importText = () => {
    const trimmed = rawImport.trim();
    if (!isValidImportPayload(trimmed)) {
      setImportError(
        "Не удалось распознать ссылку или конфиг. Поддерживаются vless://, hy2://, trojan://, ss://, tuic://, wg://, https://, YAML или Base64.",
      );
      return;
    }
    setImportError(null);
    act({ ImportTextOrUri: trimmed });
    setRawImport("");
  };

  const selectNode = (id: string) => {
    setInspectedId(id);
    setSwitchAttemptedId(live ? id : null);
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
    if (inspectedIsActive) {
      setSwitchAttemptedId(null);
      act("Disconnect");
      return;
    }
    if (live) {
      setSwitchAttemptedId(inspected.id);
      act({ SelectServer: inspected.id });
      return;
    }
    setSwitchAttemptedId(inspected.id);
    act({ SelectServer: inspected.id });
    act("ConnectSelected");
  };

  const resetFilters = () => {
    setSearch("");
    setGroupIdx(0);
    setSortMode("default");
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
        {connectionError && (switchAttemptedId || inspected) ? (
          <StateCard
            compact
            tone="danger"
            icon="alert-circle"
            title={
              switchAttemptedId
                ? "Не удалось переключиться на сервер"
                : humanizeError(connectionError).title
            }
            description={humanizeError(connectionError).description}
            actions={
              <button
                type="button"
                className="btn btn-glass min-h-[28px] px-3 text-[11.5px]"
                onClick={() => {
                  setSwitchAttemptedId(null);
                  act("ConnectSelected");
                }}
              >
                Повторить
              </button>
            }
          />
        ) : null}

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
              onChange={(event) => {
                setSubUrl(event.target.value);
                if (subError) setSubError(null);
              }}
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
          {subError ? (
            <div className="mt-1.5 text-[11px]" style={{ color: "var(--danger)" }}>
              {subError}
            </div>
          ) : subNotice ? (
            <div className="mt-1.5 text-[11px]" style={{ color: "var(--warn)" }}>
              {subNotice}
            </div>
          ) : null}

          <div className="mt-2 flex items-center gap-2">
            <input
              value={rawImport}
              onChange={(event) => {
                setRawImport(event.target.value);
                if (importError) setImportError(null);
              }}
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
          {importError ? (
            <div className="mt-1.5 text-[11px]" style={{ color: "var(--danger)" }}>
              {importError}
            </div>
          ) : null}

          {snapshot.subscriptions.length > 0 ? (
            <div className="scroll-thin mt-2.5 max-h-[220px] space-y-1.5 overflow-y-auto pr-1">
              {snapshot.subscriptions.map((sub) => (
                <SubscriptionRow
                  key={sub.id}
                  sub={sub}
                  dark={snapshot.settings.dark_mode}
                  updating={snapshot.updating_subs}
                  copied={copied === `sub:${sub.id}`}
                  uaExpanded={uaEditSubId === sub.id}
                  onToggleUa={() =>
                    setUaEditSubId((prev) => (prev === sub.id ? null : sub.id))
                  }
                  onCopy={() => copyText(`sub:${sub.id}`, sub.url)}
                  onRefresh={() => act({ RefreshSubscription: sub.id })}
                  onDelete={() => act({ DeleteSubscription: sub.id })}
                  onSetUa={(preset, custom) =>
                    act({ SetSubscriptionUa: { id: sub.id, preset, custom } })
                  }
                />
              ))}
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
                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                  <span
                    className="truncate text-[14px] font-semibold"
                    style={{ color: "var(--text-1)" }}
                    title={inspected.name}
                  >
                    {inspectedName}
                  </span>
                  {inspectedIsActive ? (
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
                  {inspectedInsecure ? (
                    <span
                      className="badge-warn shrink-0"
                      title="Проверка TLS-сертификата отключена (skip-cert-verify / allowInsecure)"
                    >
                      <Icon name="alert-triangle" size={10} />
                      Небезопасный TLS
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
                  className={`btn ${inspectedIsActive ? "btn-glass" : "btn-accent"}`}
                  style={inspectedIsActive ? { ...actionBtnStyle, color: "var(--danger)" } : actionBtnStyle}
                  onClick={toggleConnection}
                >
                  <Icon name="power" size={14} />
                  {inspectedIsActive ? "Отключить" : live ? "Переключить" : "Подключить"}
                </button>
              </div>
            </div>
          </GlassCard>
        ) : null}

        <GlassCard
          radius={24}
          className="glass-reactive flex min-h-[220px] flex-1 flex-col overflow-hidden"
        >
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2.5">
            <div className="flex min-w-0 items-center gap-2.5">
              <SectionLabel>Серверы ({filtered.length})</SectionLabel>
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
              <div className="scroll-thin min-w-0 max-w-full overflow-x-auto">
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

          <div className="mt-2 flex shrink-0 flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[180px]">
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

            <PillSwitch
              options={SORT_OPTIONS}
              value={sortMode}
              onChange={setSortMode}
            />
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
                  const insecure = isInsecureNode(node);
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
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span
                            className="truncate text-[13.5px] font-semibold leading-snug"
                            style={{ color: "var(--text-1)" }}
                            title={node.name}
                          >
                            {nodeName}
                          </span>
                          {insecure ? (
                            <span
                              className="badge-warn shrink-0"
                              title="Отключена проверка TLS-сертификата"
                            >
                              <Icon name="alert-triangle" size={9.5} />
                              TLS
                            </span>
                          ) : null}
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

        <ChainBuilderCard
          nodes={snapshot.nodes}
          chains={snapshot.settings.proxy_chains ?? []}
          dark={snapshot.settings.dark_mode}
          onAdd={(name, entry_node_id, exit_node_id) =>
            act({ AddProxyChain: { name, entry_node_id, exit_node_id } })
          }
          onDelete={(id) => act({ DeleteProxyChain: id })}
        />
      </div>
    </div>
  );
}

function ChainBuilderCard({
  nodes,
  chains,
  dark,
  onAdd,
  onDelete,
}: {
  nodes: ServerNode[];
  chains: ProxyChain[];
  dark: boolean;
  onAdd: (name: string, entryId: string, exitId: string) => void;
  onDelete: (id: string) => void;
}) {
  const [name, setName] = useState("");
  const [entryId, setEntryId] = useState("");
  const [exitId, setExitId] = useState("");
  const [error, setError] = useState<string | null>(null);

  const safeEntry = nodes.some((n) => n.id === entryId) ? entryId : (nodes[0]?.id ?? "");
  const safeExit =
    nodes.some((n) => n.id === exitId) && exitId !== safeEntry
      ? exitId
      : (nodes.find((n) => n.id !== safeEntry)?.id ?? "");

  const labelOf = (id: string) => {
    const n = nodes.find((x) => x.id === id);
    return n ? cleanNodeName(n.name, n.country_code) : "Удалён";
  };

  const handleAdd = () => {
    if (nodes.length < 2) {
      setError("Для цепочки нужны минимум 2 сервера");
      return;
    }
    if (!safeEntry || !safeExit || safeEntry === safeExit) {
      setError("Входной и выходной серверы должны отличаться");
      return;
    }
    // Simple 2-hop cycle guard against existing inverse chains
    const hasCycle = chains.some(
      (c) => c.entry_node_id === safeExit && c.exit_node_id === safeEntry,
    );
    if (hasCycle) {
      setError("Обнаружен цикл: обратная цепочка уже существует");
      return;
    }
    const cleanName = name.trim() || `${labelOf(safeEntry)} → ${labelOf(safeExit)}`;
    setError(null);
    onAdd(cleanName, safeEntry, safeExit);
    setName("");
  };

  return (
    <GlassCard radius={24} className="glass-reactive shrink-0">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Icon name="git-branch" size={14} style={{ color: "var(--accent)" }} />
          <SectionLabel>Цепочки Multi-hop ({chains.length})</SectionLabel>
        </div>
        <span className="font-mono text-[10.5px]" style={{ color: "var(--text-muted)" }}>
          Вход → Выход (dialer-proxy)
        </span>
      </div>

      {nodes.length < 2 ? (
        <div
          className="mt-2.5 rounded-[10px] border border-dashed px-3 py-2 text-[11.5px]"
          style={{
            borderColor: "var(--glass-border)",
            background: "var(--item)",
            color: "var(--text-muted)",
          }}
        >
          Добавьте минимум 2 сервера, чтобы создавать многопереходные цепочки.
        </div>
      ) : (
        <div className="mt-2.5 flex flex-wrap items-center gap-2">
          <input
            value={name}
            onChange={(e) => {
              setName(e.target.value);
              if (error) setError(null);
            }}
            className="input w-[150px] shrink-0"
            placeholder="Название (опц.)"
            spellCheck={false}
          />
          <div className="relative flex-1 min-w-[140px]">
            <select
              aria-label="Входной сервер"
              className="input w-full appearance-none cursor-pointer"
              style={{ colorScheme: dark ? "dark" : "light", paddingRight: 28 }}
              value={safeEntry}
              onChange={(e) => {
                setEntryId(e.target.value);
                if (error) setError(null);
              }}
            >
              {nodes.map((n) => (
                <option key={n.id} value={n.id}>
                  Вход: {cleanNodeName(n.name, n.country_code)}
                </option>
              ))}
            </select>
            <Icon
              name="chevron-down"
              size={12}
              className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2"
              style={{ color: "var(--text-muted)" }}
            />
          </div>
          <Icon name="chevron-right" size={14} style={{ color: "var(--text-muted)" }} />
          <div className="relative flex-1 min-w-[140px]">
            <select
              aria-label="Выходной сервер"
              className="input w-full appearance-none cursor-pointer"
              style={{ colorScheme: dark ? "dark" : "light", paddingRight: 28 }}
              value={safeExit}
              onChange={(e) => {
                setExitId(e.target.value);
                if (error) setError(null);
              }}
            >
              {nodes
                .filter((n) => n.id !== safeEntry)
                .map((n) => (
                  <option key={n.id} value={n.id}>
                    Выход: {cleanNodeName(n.name, n.country_code)}
                  </option>
                ))}
            </select>
            <Icon
              name="chevron-down"
              size={12}
              className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2"
              style={{ color: "var(--text-muted)" }}
            />
          </div>
          <button
            type="button"
            className="btn btn-accent shrink-0 px-4"
            onClick={handleAdd}
          >
            <Icon name="plus" size={13} />
            Создать
          </button>
        </div>
      )}

      {error ? (
        <div className="mt-1.5 text-[11px]" style={{ color: "var(--danger)" }}>
          {error}
        </div>
      ) : null}

      {chains.length > 0 ? (
        <div className="mt-2.5 flex flex-col gap-1.5">
          {chains.map((chain) => (
            <Nested key={chain.id} radius={10} className="px-3 py-2 flex items-center gap-2.5">
              <Icon name="git-branch" size={13} style={{ color: "var(--accent)" }} />
              <div className="min-w-0 flex-1">
                <div className="text-[12.5px] font-semibold truncate" style={{ color: "var(--text-1)" }}>
                  {chain.name}
                </div>
                <div className="text-[10.5px] font-mono truncate" style={{ color: "var(--text-muted)" }}>
                  {labelOf(chain.entry_node_id)} → {labelOf(chain.exit_node_id)}
                </div>
              </div>
              <button
                type="button"
                aria-label={`Удалить цепочку ${chain.name}`}
                className="grid h-7 w-7 place-items-center rounded-[8px] hover:bg-[var(--close-hover)]"
                style={{ color: "var(--text-muted)" }}
                onClick={() => onDelete(chain.id)}
              >
                <Icon name="trash" size={13} />
              </button>
            </Nested>
          ))}
        </div>
      ) : null}
    </GlassCard>
  );
}

function SubscriptionRow({
  sub,
  dark,
  updating,
  copied,
  uaExpanded,
  onToggleUa,
  onCopy,
  onRefresh,
  onDelete,
  onSetUa,
}: {
  sub: Subscription;
  dark: boolean;
  updating: boolean;
  copied: boolean;
  uaExpanded: boolean;
  onToggleUa: () => void;
  onCopy: () => void;
  onRefresh: () => void;
  onDelete: () => void;
  onSetUa: (preset: string | null, custom: string) => void;
}) {
  const [customUaDraft, setCustomUaDraft] = useState(sub.ua_custom ?? "");
  const [uaError, setUaError] = useState<string | null>(null);

  useEffect(() => {
    setCustomUaDraft(sub.ua_custom ?? "");
  }, [sub.ua_custom]);

  const title = brandLabel(sub.name) || "Без названия";
  const expiry = formatExpiry(sub.expire_ts);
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

  const uaPreset = sub.ua_preset ?? "";
  const uaBadge = uaPreset
    ? UA_PRESETS.find((p) => p.id === uaPreset)?.label ?? uaPreset
    : null;
  const safeWebUrl =
    sub.web_page_url && /^https:\/\//i.test(sub.web_page_url.trim())
      ? sub.web_page_url.trim()
      : null;

  const handleUaPresetChange = (val: string) => {
    setUaError(null);
    if (!val) {
      onSetUa(null, "");
      return;
    }
    if (val === "custom") {
      onSetUa("custom", customUaDraft.trim());
      return;
    }
    onSetUa(val, "");
  };

  const applyCustomUa = () => {
    const trimmed = customUaDraft.trim();
    if (!trimmed) {
      setUaError("Введите User-Agent");
      return;
    }
    if (trimmed.length > 200 || !/^[\x20-\x7e]+$/.test(trimmed)) {
      setUaError("Только печатные ASCII-символы (до 200)");
      return;
    }
    setUaError(null);
    onSetUa("custom", trimmed);
  };

  return (
    <Nested radius={10} className="px-2.5 py-2">
      <div className="flex items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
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
            {expiry ? (
              <span
                className={
                  expiry.tone === "danger"
                    ? "badge-danger shrink-0"
                    : expiry.tone === "warn"
                      ? "badge-warn shrink-0"
                      : "chip shrink-0"
                }
                style={expiry.tone === "muted" ? smallChipStyle : undefined}
              >
                {expiry.label}
              </span>
            ) : null}
            {uaBadge ? (
              <span
                className="chip shrink-0"
                style={{ ...smallChipStyle, color: "var(--accent)" }}
                title="Переопределённый User-Agent для этой подписки"
              >
                UA: {uaBadge}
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
                onClick={onRefresh}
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
            title="Переопределить User-Agent для подписки"
            aria-label="User-Agent подписки"
            aria-expanded={uaExpanded}
            className="grid h-[26px] w-[26px] place-items-center rounded-[8px] transition-colors hover:bg-[var(--hover)]"
            style={{ color: uaExpanded || uaBadge ? "var(--accent)" : "var(--text-muted)" }}
            onClick={onToggleUa}
          >
            <Icon name="sliders" size={13} />
          </button>
          {safeWebUrl ? (
            <a
              href={safeWebUrl}
              target="_blank"
              rel="noopener noreferrer"
              title="Открыть кабинет подписки"
              aria-label="Открыть кабинет подписки"
              className="grid h-[26px] w-[26px] place-items-center rounded-[8px] transition-colors hover:bg-[var(--hover)]"
              style={{ color: "var(--text-muted)" }}
            >
              <Icon name="globe" size={13} />
            </a>
          ) : null}
          <button
            type="button"
            title={copied ? "Скопировано" : "Копировать ссылку подписки"}
            aria-label="Копировать ссылку подписки"
            disabled={!sub.url}
            className="grid h-[26px] w-[26px] place-items-center rounded-[8px] transition-colors hover:bg-[var(--hover)] disabled:opacity-40"
            style={{ color: copied ? "var(--accent)" : "var(--text-muted)" }}
            onClick={onCopy}
          >
            <Icon name={copied ? "check" : "link"} size={14} />
          </button>
          <button
            type="button"
            title="Обновить подписку"
            aria-label="Обновить подписку"
            className="grid h-[26px] w-[26px] place-items-center rounded-[8px] transition-colors hover:bg-[var(--hover)]"
            style={{ color: "var(--text-1)" }}
            onClick={onRefresh}
          >
            <Icon
              name="refresh"
              size={14}
              className={updating ? "animate-spin" : undefined}
            />
          </button>
          <button
            type="button"
            title="Удалить подписку"
            aria-label="Удалить подписку"
            className="grid h-[26px] w-[26px] place-items-center rounded-[8px] transition-colors hover:bg-[var(--close-hover)]"
            style={{ color: "var(--danger)" }}
            onClick={onDelete}
          >
            <Icon name="trash" size={14} />
          </button>
        </div>
      </div>

      {uaExpanded ? (
        <div
          className="mt-2 flex flex-wrap items-center gap-2 border-t pt-2"
          style={{ borderColor: "var(--glass-border)" }}
        >
          <span className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
            User-Agent:
          </span>
          <div className="relative w-[170px] shrink-0">
            <select
              aria-label={`User-Agent для ${title}`}
              className="input h-[28px] w-full cursor-pointer appearance-none text-[11.5px]"
              value={uaPreset}
              style={{ colorScheme: dark ? "dark" : "light", paddingRight: 28 }}
              onChange={(e) => handleUaPresetChange(e.target.value)}
            >
              <option value="">Глобальный</option>
              {UA_PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
            <Icon
              name="chevron-down"
              size={12}
              className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2"
              style={{ color: "var(--text-muted)" }}
            />
          </div>

          {uaPreset === "custom" ? (
            <>
              <input
                value={customUaDraft}
                onChange={(e) => {
                  setCustomUaDraft(e.target.value);
                  if (uaError) setUaError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    applyCustomUa();
                  }
                }}
                className="input h-[28px] min-w-[160px] flex-1 text-[11.5px]"
                placeholder="Например: MyClient/1.0"
                spellCheck={false}
              />
              <button
                type="button"
                className="btn btn-glass min-h-[28px] px-2.5 text-[11px]"
                onClick={applyCustomUa}
              >
                Сохранить
              </button>
            </>
          ) : null}

          {uaError ? (
            <span className="w-full text-[10.5px]" style={{ color: "var(--danger)" }}>
              {uaError}
            </span>
          ) : null}
        </div>
      ) : null}
    </Nested>
  );
}
