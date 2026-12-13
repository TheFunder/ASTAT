import type { AppSettings, ConnectionState } from "../types";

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
  if (connection === "Connecting") return "Подключение к узлу...";
  if (connection === "Connected") {
    const label =
      settings.connection_mode === "VpnTun"
        ? "TUN Mode"
        : settings.connection_mode === "SystemProxy"
          ? "System proxy"
          : "Local";
    return `Подключено (${label})`;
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
