import { useId, type CSSProperties, type ReactNode } from "react";

export type IconName =
  | "home"
  | "servers"
  | "zapret"
  | "traffic"
  | "logs"
  | "updates"
  | "settings"
  | "bell"
  | "sun"
  | "moon"
  | "minimize"
  | "maximize"
  | "restore"
  | "close"
  | "chevron-down"
  | "chevron-right"
  | "search"
  | "star"
  | "star-filled"
  | "trash"
  | "refresh"
  | "arrow-up"
  | "arrow-down"
  | "arrow-up-down"
  | "gauge"
  | "sliders"
  | "restart"
  | "shield"
  | "power"
  | "link"
  | "plus"
  | "x"
  | "gamepad"
  | "calculator"
  | "snake"
  | "bolt"
  | "folder"
  | "check"
  | "sparkles"
  | "wifi-off"
  | "alert-circle"
  | "alert-triangle"
  | "cloud-off"
  | "copy"
  | "pause"
  | "play"
  | "lock"
  | "globe"
  | "shield-off"
  | "activity"
  | "command"
  | "download"
  | "upload"
  | "layers"
  | "git-branch"
  | "trash-2";

interface IconProps {
  name: IconName;
  size?: number;
  className?: string;
  strokeWidth?: number;
  style?: CSSProperties;
}

export function Icon({ name, size = 18, className, strokeWidth = 1.7, style }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      style={style}
      aria-hidden="true"
    >
      {paths[name]}
    </svg>
  );
}

const paths: Record<IconName, ReactNode> = {
  home: (
    <>
      <path d="M3.5 10.5 12 3.5l8.5 7" />
      <path d="M5.5 9.2V20h13V9.2" />
      <path d="M9.6 20v-5.3h4.8V20" />
    </>
  ),
  servers: (
    <>
      <rect x="3.5" y="4" width="17" height="6" rx="2" />
      <rect x="3.5" y="14" width="17" height="6" rx="2" />
      <path d="M7 7h.01M7 17h.01" />
      <path d="M12 10v4" />
    </>
  ),
  zapret: (
    <>
      <path d="M12 3.2 19 6v5.5c0 4.4-3 7.5-7 9.3-4-1.8-7-4.9-7-9.3V6l7-2.8Z" />
      <path d="m12.8 8-4 5.1h3.1L11 16.3l4.1-5.2h-3.2L12.8 8Z" fill="currentColor" stroke="none" />
    </>
  ),
  traffic: (
    <>
      <path d="M4 19.5V13M9.3 19.5V9.2M14.7 19.5v-5.1M20 19.5V5.3" />
      <path d="m4 9.5 5.3-4 5.4 3.3L20 4.5" />
    </>
  ),
  logs: (
    <>
      <path d="M7 3.8h7.5L19 8.3v11.9H7z" />
      <path d="M14.2 3.9v4.6h4.5" />
      <path d="M9.7 12h6.6M9.7 15h6.6M9.7 18h4" />
    </>
  ),
  updates: (
    <>
      <path d="M12 17V3" />
      <path d="m6 11 6 6 6-6" />
      <path d="M19 21H5" />
    </>
  ),
  settings: (
    <>
      <circle cx="12" cy="12" r="3.1" />
      <path d="M19.2 13.7a7.8 7.8 0 0 0 0-3.4l2-1.5-2-3.4-2.3.9a7.8 7.8 0 0 0-2.9-1.7L13.7 2h-3.9l-.3 2.6A7.8 7.8 0 0 0 6.6 6.3l-2.3-.9-2 3.4 2 1.5a7.8 7.8 0 0 0 0 3.4l-2 1.5 2 3.4 2.3-.9a7.8 7.8 0 0 0 2.9 1.7l.3 2.6h3.9l.3-2.6a7.8 7.8 0 0 0 2.9-1.7l2.3.9 2-3.4-2-1.5Z" />
    </>
  ),
  bell: (
    <>
      <path d="M18 8.8a6 6 0 0 0-12 0c0 6-2.4 7.3-2.4 7.3h16.8S18 14.8 18 8.8Z" />
      <path d="M10 19.2a2.2 2.2 0 0 0 4 0" />
    </>
  ),
  sun: (
    <>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
    </>
  ),
  moon: <path d="M20 14.2A8.4 8.4 0 0 1 9.8 4 8.5 8.5 0 1 0 20 14.2Z" />,
  minimize: <path d="M5 12h14" />,
  maximize: <rect x="5" y="5" width="14" height="14" rx="1.4" />,
  restore: (
    <>
      <rect x="7.5" y="4.5" width="12" height="12" rx="1.4" />
      <path d="M16.5 16.5v1.5a1.4 1.4 0 0 1-1.4 1.4H5.9a1.4 1.4 0 0 1-1.4-1.4V8.8a1.4 1.4 0 0 1 1.4-1.4h1.6" />
    </>
  ),
  close: <path d="m6 6 12 12M18 6 6 18" />,
  "chevron-down": <path d="m6 9.5 6 6 6-6" />,
  "chevron-right": <path d="m9.5 6 6 6-6 6" />,
  search: (
    <>
      <circle cx="10.8" cy="10.8" r="6.3" />
      <path d="m15.5 15.5 4.2 4.2" />
    </>
  ),
  star: (
    <path d="M12 3.7l2.5 5.1 5.6.8-4 4 .9 5.6-5-2.7-5 2.7.9-5.6-4-4 5.6-.8L12 3.7Z" />
  ),
  "star-filled": (
    <path
      d="M12 3.7l2.5 5.1 5.6.8-4 4 .9 5.6-5-2.7-5 2.7.9-5.6-4-4 5.6-.8L12 3.7Z"
      fill="currentColor"
    />
  ),
  trash: (
    <>
      <path d="M4.5 7h15M9.5 7V4.6h5V7M6.8 7l.9 13h8.6l.9-13" />
      <path d="M10.4 10.8v5.4M13.6 10.8v5.4" />
    </>
  ),
  refresh: (
    <>
      <path d="M20 5.5v5h-5" />
      <path d="M19.3 10.5a7.5 7.5 0 1 0-1.9 7" />
    </>
  ),
  "arrow-up": <path d="M12 19V5m-6 6 6-6 6 6" />,
  "arrow-down": <path d="M12 5v14m-6-6 6 6 6-6" />,
  "arrow-up-down": <path d="M7 4v16m-4-4 4 4 4-4M17 20V4m-4 4 4-4 4 4" />,
  gauge: (
    <>
      <path d="M4.2 17.5a9 9 0 1 1 15.6 0" />
      <path d="m12 13 3.8-3.8" />
      <circle cx="12" cy="14" r="1.4" fill="currentColor" stroke="none" />
    </>
  ),
  sliders: (
    <>
      <path d="M4 7h16M4 12h16M4 17h16" />
      <circle cx="8" cy="7" r="2.2" fill="var(--card-2, #1e2128)" />
      <circle cx="16" cy="12" r="2.2" fill="var(--card-2, #1e2128)" />
      <circle cx="10" cy="17" r="2.2" fill="var(--card-2, #1e2128)" />
    </>
  ),
  restart: (
    <>
      <path d="M20 11a8 8 0 1 0-2.3 6.5" />
      <path d="M20 4.5V11h-6.5" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3.2 19 6v5.5c0 4.4-3 7.5-7 9.3-4-1.8-7-4.9-7-9.3V6l7-2.8Z" />
      <path d="m9 11.7 2.1 2.1 4.1-4.2" />
    </>
  ),
  power: (
    <>
      <path d="M12 3v8" />
      <path d="M6.6 6.2a8 8 0 1 0 10.8 0" />
    </>
  ),
  link: (
    <>
      <path d="M10.5 13.5a4.2 4.2 0 0 0 6 0l2.2-2.2a4.2 4.2 0 0 0-6-6l-1.2 1.2" />
      <path d="M13.5 10.5a4.2 4.2 0 0 0-6 0l-2.2 2.2a4.2 4.2 0 0 0 6 6l1.2-1.2" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" />,
  x: <path d="m6.5 6.5 11 11m0-11-11 11" />,
  gamepad: (
    <>
      <path d="M7.6 8.2h8.8a4.6 4.6 0 0 1 4.5 3.8l.7 4.2a2.7 2.7 0 0 1-4.7 2.2l-1.5-1.8H8.6l-1.5 1.8a2.7 2.7 0 0 1-4.7-2.2l.7-4.2a4.6 4.6 0 0 1 4.5-3.8Z" />
      <path d="M8 11v3M6.5 12.5h3M15.7 11.4h.01M17.8 13.1h.01" />
    </>
  ),
  calculator: (
    <>
      <rect x="5" y="3.5" width="14" height="17" rx="2.4" />
      <path d="M8.2 7.4h7.6M8.4 11.3h.01M12 11.3h.01M15.6 11.3h.01M8.4 14.6h.01M12 14.6h.01M15.6 14.6h.01M8.4 17.8h.01M12 17.8h.01M15.6 17.8h.01" />
    </>
  ),
  snake: (
    <>
      <path d="M4 7h9.5a3 3 0 0 1 0 6H8a3 3 0 0 0 0 6h11" />
      <circle cx="18.5" cy="6" r="2" />
    </>
  ),
  bolt: <path d="M13.2 2.8 5.7 13h5.2l-1 8.2 7.5-10.4h-5.2l1-8Z" />,
  folder: (
    <>
      <path d="M3.6 7.2a2 2 0 0 1 2-2h4l2 2.2h6.8a2 2 0 0 1 2 2v8.2a2 2 0 0 1-2 2H5.6a2 2 0 0 1-2-2V7.2Z" />
      <path d="M3.8 10h16.4" />
    </>
  ),
  check: <path d="m4.5 12.5 5 5 10-11" />,
  sparkles: (
    <>
      <path d="M12 3.5 13.7 9l5.5 1.7-5.5 1.7L12 18l-1.7-5.6L4.8 10.7 10.3 9 12 3.5Z" />
      <path d="M19 15.5l.7 2.3 2.3.7-2.3.7-.7 2.3-.7-2.3-2.3-.7 2.3-.7.7-2.3Z" />
    </>
  ),
  "wifi-off": (
    <>
      <path d="M2 2 22 22" />
      <path d="M8.5 16.5a5 5 0 0 1 7 0" />
      <path d="M5 12.859a10 10 0 0 1 5.17-2.69" />
      <path d="M16.71 11.49a10 10 0 0 1 2.29 1.369" />
      <path d="M2 8.82a15 15 0 0 1 4.17-2.65" />
      <path d="M10.66 5c4.01-.36 8.14.9 11.34 3.82" />
      <path d="M12 20h.01" />
    </>
  ),
  "alert-circle": (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 8v4.5M12 16h.01" />
    </>
  ),
  "cloud-off": (
    <>
      <path d="M2 2 22 22" />
      <path d="M20 16.2A4.5 4.5 0 0 0 17.5 8h-1.8A7 7 0 0 0 9.6 4.1" />
      <path d="M6.2 6.2A7 7 0 0 0 4 11.5v.5A4.5 4.5 0 0 0 6.5 20H17" />
    </>
  ),
  "alert-triangle": (
    <>
      <path d="m10.3 3.9-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3.1l-8-14a2 2 0 0 0-3.4 0Z" />
      <path d="M12 9v4M12 17h.01" />
    </>
  ),
  copy: (
    <>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </>
  ),
  pause: (
    <>
      <rect x="6" y="5" width="4" height="14" rx="1" />
      <rect x="14" y="5" width="4" height="14" rx="1" />
    </>
  ),
  play: <path d="M7 5.2v13.6a1 1 0 0 0 1.5.86l11-6.8a1 1 0 0 0 0-1.72l-11-6.8A1 1 0 0 0 7 5.2Z" />,
  lock: (
    <>
      <rect x="5" y="11" width="14" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </>
  ),
  globe: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
    </>
  ),
  "shield-off": (
    <>
      <path d="M2 2 22 22" />
      <path d="M5 5v6.5c0 4.4 3 7.5 7 9.3 1.9-.9 3.5-2.1 4.8-3.6" />
      <path d="M9.7 4.2 12 3.2l7 2.8v5.5c0 1.1-.2 2.2-.5 3.1" />
    </>
  ),
  activity: <path d="M2.5 12h4l2.8-7.5L14 19.5l3-7.5h4.5" />,
  command: (
    <>
      <path d="M15 6v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3V6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3Z" />
    </>
  ),
  download: (
    <>
      <path d="M12 3v12m-5-5 5 5 5-5" />
      <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
    </>
  ),
  upload: (
    <>
      <path d="M12 15V3m-5 5 5-5 5 5" />
      <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
    </>
  ),
  layers: (
    <>
      <path d="m12 3 9 5-9 5-9-5 9-5Z" />
      <path d="m3 12 9 5 9-5" />
      <path d="m3 16 9 5 9-5" />
    </>
  ),
  "git-branch": (
    <>
      <circle cx="6" cy="6" r="2.5" />
      <circle cx="18" cy="6" r="2.5" />
      <circle cx="6" cy="18" r="2.5" />
      <path d="M6 8.5v7M18 8.5c0 4.5-6 3.5-12 7" />
    </>
  ),
  "trash-2": (
    <>
      <path d="M4 7h16M9 7V4.5h6V7M6.5 7l.8 13h9.4l.8-13" />
    </>
  ),
};

export type StatusGlyphState = "off" | "connecting" | "connected" | "error";

/**
 * Clean alpha-silhouette status glyphs matching ASTAT tray indicators:
 * off / connecting / connected / error.
 */
export function StatusGlyph({
  state,
  size = 16,
  className,
}: {
  state: StatusGlyphState;
  size?: number;
  className?: string;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M12 2.5 20.5 7.4v9.2L12 21.5 3.5 16.6V7.4L12 2.5Z"
        fill="currentColor"
        fillOpacity={state === "off" ? 0.14 : state === "connecting" ? 0.24 : 0.28}
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
        strokeOpacity={state === "off" ? 0.55 : 1}
      />
      {state === "connected" ? (
        <path
          d="m8.2 12.2 2.6 2.6 5.2-5.4"
          stroke="currentColor"
          strokeWidth="2.1"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      ) : state === "connecting" ? (
        <circle cx="12" cy="12" r="3" stroke="currentColor" strokeWidth="2" strokeDasharray="10 6" />
      ) : state === "error" ? (
        <path
          d="M12 7.8v5.2M12 16.2h.01"
          stroke="currentColor"
          strokeWidth="2.2"
          strokeLinecap="round"
        />
      ) : (
        <circle cx="12" cy="12" r="2.2" fill="currentColor" fillOpacity="0.65" />
      )}
    </svg>
  );
}

interface FlagProps {
  code?: string | null;
  size?: number;
  className?: string;
}

export function CountryFlag({ code, size = 34, className }: FlagProps) {
  const c = (code ?? "").toUpperCase();
  const uid = useId().replace(/:/g, "");
  const id = `flag-${c || "xx"}-${uid}`;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 40 40"
      className={className}
      style={{ flex: "0 0 auto", filter: "drop-shadow(0 3px 6px rgba(0,0,0,.22))" }}
      aria-label={c || "unknown"}
    >
      <defs>
        <clipPath id={id}>
          <circle cx="20" cy="20" r="20" />
        </clipPath>
        <radialGradient id={`${id}-shine`} cx="30%" cy="20%" r="80%">
          <stop offset="0%" stopColor="#fff" stopOpacity="0.2" />
          <stop offset="55%" stopColor="#fff" stopOpacity="0" />
        </radialGradient>
      </defs>
      <g clipPath={`url(#${id})`}>
        <FlagArt code={c} />
        <circle cx="20" cy="20" r="20" fill={`url(#${id}-shine)`} />
        <circle cx="20" cy="20" r="19.4" fill="none" stroke="rgba(255,255,255,.22)" strokeWidth="1" />
      </g>
      <title>{c || "Сервер"}</title>
    </svg>
  );
}

function FlagArt({ code }: { code: string }) {
  switch (code) {
    case "RU":
      return (
        <>
          <rect width="40" height="13.4" fill="#fff" />
          <rect y="13.3" width="40" height="13.4" fill="#0039A6" />
          <rect y="26.6" width="40" height="13.4" fill="#D52B1E" />
        </>
      );
    case "DE":
      return (
        <>
          <rect width="40" height="13.4" fill="#121212" />
          <rect y="13.3" width="40" height="13.4" fill="#DD0000" />
          <rect y="26.6" width="40" height="13.4" fill="#FFCE00" />
        </>
      );
    case "NL":
      return (
        <>
          <rect width="40" height="13.4" fill="#AE1C28" />
          <rect y="13.3" width="40" height="13.4" fill="#fff" />
          <rect y="26.6" width="40" height="13.4" fill="#21468B" />
        </>
      );
    case "FR":
      return (
        <>
          <rect width="13.4" height="40" fill="#002395" />
          <rect x="13.3" width="13.4" height="40" fill="#fff" />
          <rect x="26.6" width="13.4" height="40" fill="#ED2939" />
        </>
      );
    case "IT":
      return (
        <>
          <rect width="13.4" height="40" fill="#009246" />
          <rect x="13.3" width="13.4" height="40" fill="#fff" />
          <rect x="26.6" width="13.4" height="40" fill="#CE2B37" />
        </>
      );
    case "IE":
      return (
        <>
          <rect width="13.4" height="40" fill="#169B62" />
          <rect x="13.3" width="13.4" height="40" fill="#fff" />
          <rect x="26.6" width="13.4" height="40" fill="#FF883E" />
        </>
      );
    case "BE":
      return (
        <>
          <rect width="13.4" height="40" fill="#000" />
          <rect x="13.3" width="13.4" height="40" fill="#FFD90C" />
          <rect x="26.6" width="13.4" height="40" fill="#F31830" />
        </>
      );
    case "RO":
    case "MD":
      return (
        <>
          <rect width="13.4" height="40" fill="#003DA5" />
          <rect x="13.3" width="13.4" height="40" fill="#FFD100" />
          <rect x="26.6" width="13.4" height="40" fill={code === "MD" ? "#B91616" : "#CE1126"} />
        </>
      );
    case "BG":
      return (
        <>
          <rect width="40" height="13.4" fill="#fff" />
          <rect y="13.3" width="40" height="13.4" fill="#00966E" />
          <rect y="26.6" width="40" height="13.4" fill="#D62612" />
        </>
      );
    case "SE":
      return (
        <>
          <rect width="40" height="40" fill="#006AA7" />
          <rect x="12" width="5" height="40" fill="#FECC02" />
          <rect y="17.5" width="40" height="5" fill="#FECC02" />
        </>
      );
    case "FI":
      return (
        <>
          <rect width="40" height="40" fill="#fff" />
          <rect x="11" width="6" height="40" fill="#003580" />
          <rect y="17" width="40" height="6" fill="#003580" />
        </>
      );
    case "NO":
      return (
        <>
          <rect width="40" height="40" fill="#BA0C2F" />
          <rect x="11" width="6" height="40" fill="#fff" />
          <rect x="13" width="2" height="40" fill="#00205B" />
          <rect y="17" width="40" height="6" fill="#fff" />
          <rect y="19" width="40" height="2" fill="#00205B" />
        </>
      );
    case "DK":
      return (
        <>
          <rect width="40" height="40" fill="#C8102E" />
          <rect x="12" width="5" height="40" fill="#fff" />
          <rect y="17.5" width="40" height="5" fill="#fff" />
        </>
      );
    case "CH":
      return (
        <>
          <rect width="40" height="40" fill="#DA291C" />
          <rect x="17" y="8" width="6" height="24" fill="#fff" />
          <rect x="8" y="17" width="24" height="6" fill="#fff" />
        </>
      );
    case "AT":
      return (
        <>
          <rect width="40" height="13.4" fill="#ED2939" />
          <rect y="13.3" width="40" height="13.4" fill="#fff" />
          <rect y="26.6" width="40" height="13.4" fill="#ED2939" />
        </>
      );
    case "PL":
      return (
        <>
          <rect width="40" height="20" fill="#fff" />
          <rect y="20" width="40" height="20" fill="#DC143C" />
        </>
      );
    case "CZ":
      return (
        <>
          <rect width="40" height="20" fill="#fff" />
          <rect y="20" width="40" height="20" fill="#D7141A" />
          <path d="M0 0 20 20 0 40Z" fill="#11457E" />
        </>
      );
    case "EE":
      return (
        <>
          <rect width="40" height="13.4" fill="#0072CE" />
          <rect y="13.3" width="40" height="13.4" fill="#000" />
          <rect y="26.6" width="40" height="13.4" fill="#fff" />
        </>
      );
    case "LV":
      return (
        <>
          <rect width="40" height="16" fill="#9E3039" />
          <rect y="16" width="40" height="8" fill="#fff" />
          <rect y="24" width="40" height="16" fill="#9E3039" />
        </>
      );
    case "LT":
      return (
        <>
          <rect width="40" height="13.4" fill="#FDB913" />
          <rect y="13.3" width="40" height="13.4" fill="#006A44" />
          <rect y="26.6" width="40" height="13.4" fill="#C1272D" />
        </>
      );
    case "UA":
      return (
        <>
          <rect width="40" height="20" fill="#0057B7" />
          <rect y="20" width="40" height="20" fill="#FFD700" />
        </>
      );
    case "TR":
      return (
        <>
          <rect width="40" height="40" fill="#E30A17" />
          <circle cx="16" cy="20" r="8" fill="#fff" />
          <circle cx="18.4" cy="20" r="6.4" fill="#E30A17" />
          <path d="m27 20 3 1.1-2.4 1.8.6-3-2.6 1.7Z" fill="#fff" />
        </>
      );
    case "JP":
      return (
        <>
          <rect width="40" height="40" fill="#fff" />
          <circle cx="20" cy="20" r="11" fill="#BC002D" />
        </>
      );
    case "TH":
      return (
        <>
          <rect width="40" height="40" fill="#A51931" />
          <rect y="6.7" width="40" height="26.6" fill="#F4F5F8" />
          <rect y="13.3" width="40" height="13.4" fill="#2D2A4A" />
        </>
      );
    case "KZ":
      return (
        <>
          <rect width="40" height="40" fill="#00AFCA" />
          <circle cx="20" cy="19" r="5.4" fill="#FEC50C" />
          <path d="m20 8 .7 2.5h2.6l-2.1 1.6.8 2.5-2-1.6-2 1.6.8-2.5-2.1-1.6h2.6Z" fill="#FEC50C" />
        </>
      );
    case "CA":
      return (
        <>
          <rect width="40" height="40" fill="#fff" />
          <rect width="10.5" height="40" fill="#FF0000" />
          <rect x="29.5" width="10.5" height="40" fill="#FF0000" />
          <path d="m20 10 1.5 5 4-1-2 4 3 1.2-4 1.3.5 3-3-1.5-3 1.5.5-3-4-1.3 3-1.2-2-4 4 1Z" fill="#FF0000" />
        </>
      );
    case "US":
      return (
        <>
          <rect width="40" height="40" fill="#fff" />
          {[0, 4.4, 8.8, 13.2, 17.6, 22, 26.4, 30.8, 35.2].map((y) => (
            <rect key={y} y={y} width="40" height="2.2" fill="#B22234" />
          ))}
          <rect width="18" height="21" fill="#3C3B6E" />
          {[3, 8, 13, 18].map((x) =>
            [3, 8, 13, 18].map((y) => (
              <circle key={`${x}-${y}`} cx={x} cy={y} r="0.8" fill="#fff" />
            )),
          )}
        </>
      );
    case "GB":
    case "UK":
      return (
        <>
          <rect width="40" height="40" fill="#012169" />
          <path d="M0 0 40 40M40 0 0 40" stroke="#fff" strokeWidth="7" />
          <path d="M0 0 40 40M40 0 0 40" stroke="#C8102E" strokeWidth="3.2" />
          <path d="M20 0v40M0 20h40" stroke="#fff" strokeWidth="10" />
          <path d="M20 0v40M0 20h40" stroke="#C8102E" strokeWidth="6" />
        </>
      );
    case "SG":
      return (
        <>
          <rect width="40" height="40" fill="#EF3340" />
          <rect y="20" width="40" height="20" fill="#fff" />
          <circle cx="14" cy="11" r="6" fill="#fff" />
          <circle cx="16.3" cy="11" r="5.3" fill="#EF3340" />
        </>
      );
    case "HK":
      return (
        <>
          <rect width="40" height="40" fill="#DE2910" />
          <path d="m20 9 2.5 6 6.3.5-4.8 4.1 1.5 6.1L20 22l-5.5 3.7 1.5-6.1-4.8-4.1 6.3-.5Z" fill="#fff" />
        </>
      );
    case "TW":
      return (
        <>
          <rect width="40" height="40" fill="#FE0000" />
          <rect width="20" height="20" fill="#000095" />
          <circle cx="10" cy="10" r="5.5" fill="#fff" />
        </>
      );
    case "KR":
      return (
        <>
          <rect width="40" height="40" fill="#fff" />
          <circle cx="20" cy="20" r="8.4" fill="#CD2E3A" />
          <path d="M11.6 20a8.4 8.4 0 0 1 16.8 0Z" fill="#0047A0" />
        </>
      );
    case "AU":
      return (
        <>
          <rect width="40" height="40" fill="#012169" />
          <path d="M0 0 20 20M20 0 0 20" stroke="#fff" strokeWidth="4" />
          <path d="M20 0v14M0 10h20" stroke="#fff" strokeWidth="5" />
          <path d="M20 0v14M0 10h20" stroke="#C8102E" strokeWidth="2.6" />
          {[30, 33, 36].map((x, i) => (
            <circle key={i} cx={x} cy={24 + i * 4} r="1.1" fill="#fff" />
          ))}
        </>
      );
    case "BR":
      return (
        <>
          <rect width="40" height="40" fill="#009C3B" />
          <path d="M20 7 36 20 20 33 4 20Z" fill="#FFDF00" />
          <circle cx="20" cy="20" r="7" fill="#002776" />
          <path d="M13.5 18.2c4-1.3 9.2-1 13.1 1.7" stroke="#fff" strokeWidth="1.1" fill="none" />
        </>
      );
    case "ES":
      return (
        <>
          <rect width="40" height="40" fill="#AA151B" />
          <rect y="10" width="40" height="20" fill="#F1BF00" />
        </>
      );
    case "PT":
      return (
        <>
          <rect width="40" height="40" fill="#046A38" />
          <rect x="16" width="24" height="40" fill="#DA291C" />
          <circle cx="16" cy="20" r="6" fill="#F1BF00" />
          <circle cx="16" cy="20" r="3.8" fill="#DA291C" />
        </>
      );
    case "GR":
      return (
        <>
          <rect width="40" height="40" fill="#0D5EAF" />
          {[4.4, 13.2, 22, 30.8].map((y) => (
            <rect key={y} y={y} width="40" height="4.4" fill="#fff" />
          ))}
          <rect width="17" height="17" fill="#0D5EAF" />
          <path d="M8.5 0v17M0 8.5h17" stroke="#fff" strokeWidth="3" />
        </>
      );
    case "AM":
      return (
        <>
          <rect width="40" height="13.4" fill="#D90012" />
          <rect y="13.3" width="40" height="13.4" fill="#0033A0" />
          <rect y="26.6" width="40" height="13.4" fill="#F2A800" />
        </>
      );
    case "GE":
      return (
        <>
          <rect width="40" height="40" fill="#fff" />
          <rect x="16" width="8" height="40" fill="#FF0000" />
          <rect y="16" width="40" height="8" fill="#FF0000" />
          <rect x="8" y="8" width="6" height="6" fill="#FF0000" />
          <rect x="26" y="8" width="6" height="6" fill="#FF0000" />
          <rect x="8" y="26" width="6" height="6" fill="#FF0000" />
          <rect x="26" y="26" width="6" height="6" fill="#FF0000" />
        </>
      );
    default:
      return (
        <>
          <rect width="40" height="40" fill="#262E3E" />
          <circle cx="20" cy="20" r="10.5" fill="none" stroke="#9CA3AF" strokeWidth="1.6" />
          <path d="M9.5 20h21M20 9.5c3.2 3.2 3.2 17.8 0 21M20 9.5c-3.2 3.2-3.2 17.8 0 21" fill="none" stroke="#9CA3AF" strokeWidth="1.6" />
        </>
      );
  }
}
