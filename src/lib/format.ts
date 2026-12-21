import type { AppSettings, ConnectionState } from "../types";

export const APP_VERSION = "5.0.0";

export function isPrivateOrLoopbackHost(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (host === "localhost" || host.endsWith(".localhost") || host === "metadata.google.internal") {
    return true;
  }
  // Unwrap IPv4-mapped IPv6
  const mapped = host.startsWith("::ffff:") ? host.slice(7) : host;
  if (/^(127\.|10\.|0\.|169\.254\.|192\.168\.)/.test(mapped)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(mapped)) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./.test(mapped)) return true;
  if (host === "::1" || host === "::" || host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd")) {
    return true;
  }
  return false;
}

export function validateCustomDnsUrl(raw: string): { ok: boolean; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, error: "Введите DoH URL" };
  if (/\s/.test(trimmed)) return { ok: false, error: "URL не должен содержать пробелы" };
  if (!/^https:\/\//i.test(trimmed)) {
    return { ok: false, error: "Требуется защищённый адрес https://..." };
  }
  try {
    const parsed = new URL(trimmed);
    if (!parsed.hostname) return { ok: false, error: "Не указан домен в URL" };
    if (parsed.username || parsed.password) {
      return { ok: false, error: "Логин/пароль в DoH URL запрещены" };
    }
    if (isPrivateOrLoopbackHost(parsed.hostname)) {
      return { ok: false, error: "Локальные и служебные адреса запрещены" };
    }
    return { ok: true };
  } catch {
    return { ok: false, error: "Некорректный формат URL" };
  }
}

export function validateCustomRuleInput(
  kind: "DOMAIN-SUFFIX" | "DOMAIN" | "IP-CIDR" | "PROCESS-NAME",
  rawValue: string,
): { ok: boolean; error?: string } {
  const target = rawValue.trim();
  if (!target) return { ok: false, error: "Укажите домен, IP-CIDR или имя процесса" };
  if (/[,\r\n\t\s]/.test(target) || target.length > 160) {
    return { ok: false, error: "Значение содержит пробелы или недопустимые символы" };
  }
  if (kind === "IP-CIDR") {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(target);
    if (m) {
      const octets = [m[1], m[2], m[3], m[4]].map(Number);
      const mask = Number(m[5]);
      if (octets.some((o) => o > 255) || mask > 32) {
        return { ok: false, error: "Некорректный IPv4 CIDR (октеты 0–255, маска 0–32)" };
      }
      return { ok: true };
    }
    const v6 = /^([0-9a-fA-F:]+)\/(\d{1,3})$/.exec(target);
    if (v6 && v6[1].includes(":") && Number(v6[2]) <= 128) {
      return { ok: true };
    }
    return { ok: false, error: "Формат IP-CIDR, например: 192.168.10.0/24 или 2001:db8::/32" };
  }
  if (kind === "PROCESS-NAME") {
    if (target.includes("..") || target.includes("/") || target.includes("\\")) {
      return { ok: false, error: "Укажите только имя файла процесса (без пути)" };
    }
    return { ok: true };
  }
  // DOMAIN / DOMAIN-SUFFIX
  if (target.includes("..") || target.includes("/") || target.includes("\\") || !target.includes(".")) {
    return { ok: false, error: "Укажите корректный домен (например: example.com)" };
  }
  return { ok: true };
}

export function formatExpiry(expireTs: number | null): {
  label: string;
  tone: "muted" | "warn" | "danger";
} | null {
  if (!expireTs || expireTs <= 0) return null;
  const nowSec = Math.floor(Date.now() / 1000);
  const diffSec = expireTs - nowSec;
  const dateStr = new Date(expireTs * 1000).toLocaleDateString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
  });
  if (diffSec <= 0) {
    return { label: `Истекла ${dateStr}`, tone: "danger" };
  }
  const days = Math.ceil(diffSec / 86400);
  if (days <= 7) {
    return { label: `До ${dateStr} (${days} дн.)`, tone: "warn" };
  }
  return { label: `До ${dateStr}`, tone: "muted" };
}

export function isValidSubscriptionUrl(raw: string): { ok: boolean; insecureHttp: boolean; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, insecureHttp: false, error: "Введите ссылку подписки" };
  if (/\s/.test(trimmed)) return { ok: false, insecureHttp: false, error: "Ссылка не должна содержать пробелы" };
  if (!/^https?:\/\//i.test(trimmed)) {
    return { ok: false, insecureHttp: false, error: "Укажите корректный URL (https://...)" };
  }
  try {
    const parsed = new URL(trimmed);
    if (!parsed.hostname) {
      return { ok: false, insecureHttp: false, error: "Не указан домен в ссылке" };
    }
    return { ok: true, insecureHttp: parsed.protocol === "http:" };
  } catch {
    return { ok: false, insecureHttp: false, error: "Некорректный формат ссылки" };
  }
}

const PROXY_URI_RE =
  /^(vless|vmess|hysteria2|hy2|trojan|ss|tuic|wireguard|wg|anytls|socks5|socks|http|https):\/\//i;

export function isValidImportPayload(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  if (PROXY_URI_RE.test(trimmed)) return true;
  if (trimmed.includes("proxies:")) return true;
  const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.some((l) => PROXY_URI_RE.test(l))) return true;
  // Base64-encoded subscription blob
  const compact = trimmed.replace(/\s+/g, "");
  return compact.length >= 16 && /^[A-Za-z0-9+/=_-]+$/.test(compact);
}

export function sanitizeLogsText(text: string): string {
  return text
    .replace(/\b(vless|vmess|hysteria2|hy2|trojan|ss|tuic|wireguard|wg|anytls|socks5|socks|https?):\/\/[^\s"'<>]+/gi, (match) => {
      const schemeEnd = match.indexOf("://") + 3;
      const scheme = match.slice(0, schemeEnd);
      const rest = match.slice(schemeEnd);
      if (rest.includes("@")) {
        return `${scheme}[redacted]`;
      }
      if (/^(vless|vmess|hysteria2|hy2|trojan|ss|tuic|wireguard|wg|anytls|socks5|socks):\/\//i.test(scheme)) {
        return `${scheme}[redacted]`;
      }
      return match;
    })
    .replace(/((?:password|passwd|pwd|uuid|token|secret|auth|psk|pre-shared-key|short-id|sid|public-key|x-hwid)\s*[:=]\s*["']?)[^\s"',;&}]+/gi, "$1[redacted]")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, (ip) => {
      if (ip === "127.0.0.1" || ip === "0.0.0.0") return ip;
      return "[ip]";
    })
    .replace(/\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/gi, "[ipv6]")
    .replace(/[A-Za-z]:\\Users\\[^\\\s]+/g, "<user_home>")
    .replace(/\/(?:Users|home)\/[^/\s]+/g, "<user_home>");
}

export function formatBytes(bytes: number): string {
  const value = Math.max(0, Number(bytes) || 0);
  if (value < 1024) return `${Math.round(value)} Б`;
  const units = ["КБ", "МБ", "ГБ", "ТБ"];
  let cur = value / 1024;
  let idx = 0;
  while (cur >= 1024 && idx < units.length - 1) {
    cur /= 1024;
    idx += 1;
  }
  const digits = cur >= 100 ? 0 : cur >= 10 ? 1 : 2;
  return `${cur.toFixed(digits)} ${units[idx]}`;
}

export function formatRate(bps: number): string {
  return `${formatBytes(bps)}/с`;
}

export function formatDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
}

export function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

export function connectionLabel(
  connection: ConnectionState,
  settings: AppSettings,
): string {
  if (connection === "Disconnected") return "Отключено";
  if (connection === "Connecting") return "Подключение к серверу...";
  if (connection === "Connected") {
    const label =
      settings.connection_mode === "VpnTun"
        ? "TUN Mode"
        : settings.connection_mode === "SystemProxy"
          ? "System proxy"
          : "Local";
    return `Подключено · ${label}`;
  }
  return connection.Error;
}

export function protoBadge(protocol: string): string {
  switch (protocol) {
    case "Vless":
      return "VLESS";
    case "Hysteria2":
      return "HY2";
    case "Trojan":
      return "TROJAN";
    case "Shadowsocks":
      return "SS";
    case "Tuic":
      return "TUIC";
    case "WireGuard":
      return "WG";
    case "Anytls":
      return "ANYTLS";
    case "Socks5":
      return "SOCKS5";
    case "Http":
      return "HTTP";
    default:
      return protocol.toUpperCase();
  }
}

const COUNTRY_CODES = [
  "SE", "FI", "DE", "NL", "US", "GB", "UK", "FR", "RU", "TR", "PL", "EE", "LV", "LT",
  "CH", "AT", "CZ", "JP", "SG", "CA", "KZ", "UA", "TH", "HK", "TW", "KR", "AU", "BR", "IT",
  "ES", "PT", "NO", "DK", "IE", "BG", "RO", "MD", "AM", "GE",
];

export function brandLabel(raw: string): string {
  return (raw || "")
    .replace(/remontyash\s*vpn/gi, "ASTAT Cloud")
    .replace(/remontyash\s*relay/gi, "ASTAT")
    .replace(/remontyash/gi, "ASTAT");
}

export function cleanNodeName(name: string, countryCode?: string | null): string {
  let cur = brandLabel(name).trim();
  const stripPrefix = (code: string) => {
    const up = cur.toUpperCase();
    const upper = code.toUpperCase();
    const attempts = [
      `${upper}-`, `${upper} `, `${upper}_`, `${upper}|`, `${upper}:`,
      `[${upper}] `, `[${upper}]`, `(${upper}) `, `${upper} •`,
    ];
    for (const attempt of attempts) {
      if (up.startsWith(attempt.toUpperCase())) {
        const rest = cur
          .slice(attempt.length)
          .replace(/^[\s|:_•\-]+/, "")
          .trim();
        if (rest) {
          cur = rest;
          return true;
        }
      }
    }
    return false;
  };
  if (countryCode && countryCode.length === 2) stripPrefix(countryCode);
  for (let pass = 0; pass < 2; pass += 1) {
    let changed = false;
    for (const code of COUNTRY_CODES) {
      if (stripPrefix(code)) {
        changed = true;
        break;
      }
    }
    if (!changed) break;
  }
  return cur.replace(/\s+/g, " ").trim() || brandLabel(name).trim();
}

export function protocolChip(node: {
  protocol: string;
  obfs: { kind: string } | null;
  reality: unknown;
}): string {
  if (node.obfs?.kind) {
    if (node.obfs.kind.toLowerCase() === "gecko") return "HY2 Gecko";
    return `${protoBadge(node.protocol)} ${node.obfs.kind}`;
  }
  if (node.reality) return `${protoBadge(node.protocol)} REALITY`;
  return protoBadge(node.protocol);
}

export function stripVersion(tag: string): string {
  return tag.replace(/^v/i, "");
}

export type HumanErrorKind = "offline" | "timeout" | "auth" | "dns" | "server" | "admin" | "generic";

export interface HumanizedError {
  title: string;
  description: string;
  kind: HumanErrorKind;
}

export function humanizeError(raw: string | null | undefined): HumanizedError {
  const src = (raw ?? "").trim();
  const low = src.toLowerCase();
  if (!src) {
    return {
      title: "Не удалось выполнить операцию",
      description: "Попробуйте повторить действие через несколько секунд.",
      kind: "generic",
    };
  }
  if (low.includes("права администратора") || low.includes("uac") || low.includes("elevat")) {
    return {
      title: "Нужны права администратора",
      description: "Перезапустите приложение от имени администратора для включения TUN-режима или фильтров.",
      kind: "admin",
    };
  }
  if (
    low.includes("401") ||
    low.includes("403") ||
    low.includes("404") ||
    low.includes("410") ||
    low.includes("подписк") && (low.includes("истек") || low.includes("не найден") || low.includes("доступ"))
  ) {
    return {
      title: "Проблема с подпиской",
      description: "Ссылка подписки устарела, недоступна или отклонила запрос. Проверьте ссылку или обновите подписку.",
      kind: "auth",
    };
  }
  if (low.includes("500") || low.includes("502") || low.includes("503") || low.includes("504") || low.includes("bad gateway")) {
    return {
      title: "Сервер временно недоступен",
      description: "Удалённый сервер сейчас не отвечает корректно. Попробуйте обновить чуть позже.",
      kind: "server",
    };
  }
  if (low.includes("timeout") || low.includes("timed out") || low.includes("тайм-аут") || low.includes("не отвечает")) {
    return {
      title: "Превышено время ожидания",
      description: "Сервер не ответил вовремя. Проверьте интернет или выберите другой сервер.",
      kind: "timeout",
    };
  }
  if (
    low.includes("dns") ||
    low.includes("no such host") ||
    low.includes("network") ||
    low.includes("connect") ||
    low.includes("connection refused") ||
    low.includes("сети") ||
    low.includes("интернет")
  ) {
    return {
      title: "Нет подключения к сети",
      description: "Проверьте интернет-соединение, системный прокси и доступность домена.",
      kind: "offline",
    };
  }
  return {
    title: "Возникла ошибка",
    description: src.length > 180 ? `${src.slice(0, 177)}...` : src,
    kind: "generic",
  };
}
