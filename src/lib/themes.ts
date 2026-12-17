import type { BackdropPreset } from "../types";

export type RgbVec = readonly [number, number, number];

export interface GlassThemeColors {
  readonly base: RgbVec;
  readonly core: RgbVec;
  readonly mid: RgbVec;
  readonly crown: RgbVec;
  readonly bloom: RgbVec;
  readonly accent: RgbVec;
  readonly mutedBtnFg: RgbVec;
  readonly onAccent: RgbVec;
}

export interface GlassPaletteDef {
  readonly preset: BackdropPreset;
  readonly id: string;
  readonly label: string;
  readonly swatchStart: string;
  readonly swatchEnd: string;
  readonly shapeSeed: number;
  readonly dark: GlassThemeColors;
  readonly light: GlassThemeColors;
}

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v));
}

function hexToRgb(hex: string): RgbVec {
  const clean = hex.replace("#", "");
  const n = Number.parseInt(clean, 16);
  return [
    ((n >> 16) & 255) / 255,
    ((n >> 8) & 255) / 255,
    (n & 255) / 255,
  ] as const;
}

function rgbToHex(rgb: RgbVec): string {
  const r = clamp(Math.round(rgb[0] * 255), 0, 255);
  const g = clamp(Math.round(rgb[1] * 255), 0, 255);
  const b = clamp(Math.round(rgb[2] * 255), 0, 255);
  return `#${r.toString(16).padStart(2, "0")}${g.toString(16).padStart(2, "0")}${b.toString(16).padStart(2, "0")}`;
}

function rgbToRgba(rgb: RgbVec, alpha: number): string {
  const r = clamp(Math.round(rgb[0] * 255), 0, 255);
  const g = clamp(Math.round(rgb[1] * 255), 0, 255);
  const b = clamp(Math.round(rgb[2] * 255), 0, 255);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function rgbToHsl(rgb: RgbVec): [number, number, number] {
  const [r, g, b] = rgb;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const l = (max + min) / 2;
  if (max === min) return [0, 0, l];
  const d = max - min;
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
  let h = 0;
  if (max === r) h = (g - b) / d + (g < b ? 6 : 0);
  else if (max === g) h = (b - r) / d + 2;
  else h = (r - g) / d + 4;
  return [h / 6, s, l];
}

function hslToRgb(h: number, s: number, l: number): RgbVec {
  if (s <= 0.0001) return [l, l, l];
  const hue2rgb = (p: number, q: number, tRaw: number) => {
    let t = tRaw;
    if (t < 0) t += 1;
    if (t > 1) t -= 1;
    if (t < 1 / 6) return p + (q - p) * 6 * t;
    if (t < 1 / 2) return q;
    if (t < 2 / 3) return p + (q - p) * (2 / 3 - t) * 6;
    return p;
  };
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s;
  const p = 2 * l - q;
  return [
    hue2rgb(p, q, h + 1 / 3),
    hue2rgb(p, q, h),
    hue2rgb(p, q, h - 1 / 3),
  ];
}

const PALETTE_DEFS: Record<BackdropPreset, GlassPaletteDef> = {
  SpotifyWrapped: {
    preset: "SpotifyWrapped",
    id: "wrapped",
    label: "Солнечный янтарь",
    swatchStart: "#D94C30",
    swatchEnd: "#FF9B42",
    shapeSeed: 0.4,
    dark: {
      base: hexToRgb("#0D0B12"),
      core: hexToRgb("#291018"),
      mid: hexToRgb("#C8412F"),
      crown: hexToRgb("#FF8E34"),
      bloom: hexToRgb("#FFC285"),
      accent: hexToRgb("#F59B56"),
      mutedBtnFg: hexToRgb("#FFE3CF"),
      onAccent: hexToRgb("#1D0C05"),
    },
    light: {
      base: hexToRgb("#FBF7F4"),
      core: hexToRgb("#FDE8DD"),
      mid: hexToRgb("#FFC7A6"),
      crown: hexToRgb("#FFAE78"),
      bloom: hexToRgb("#FFF2E8"),
      accent: hexToRgb("#C94A18"),
      mutedBtnFg: hexToRgb("#8F320D"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  SiliconFrost: {
    preset: "SiliconFrost",
    id: "silicon",
    label: "Ледяной астат",
    swatchStart: "#1E6CE0",
    swatchEnd: "#72DBFF",
    shapeSeed: 1.7,
    dark: {
      base: hexToRgb("#090D14"),
      core: hexToRgb("#0C1A3A"),
      mid: hexToRgb("#1E6CE0"),
      crown: hexToRgb("#6AD7FF"),
      bloom: hexToRgb("#C7EFFF"),
      accent: hexToRgb("#56CAFF"),
      mutedBtnFg: hexToRgb("#DAF4FF"),
      onAccent: hexToRgb("#041624"),
    },
    light: {
      base: hexToRgb("#F5F8FC"),
      core: hexToRgb("#DFEEFD"),
      mid: hexToRgb("#B5DAFD"),
      crown: hexToRgb("#96CEFC"),
      bloom: hexToRgb("#EDF6FF"),
      accent: hexToRgb("#0C6AB8"),
      mutedBtnFg: hexToRgb("#084982"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  BiosMidnight: {
    preset: "BiosMidnight",
    id: "bios",
    label: "Полночный сапфир",
    swatchStart: "#4F42D4",
    swatchEnd: "#A496FF",
    shapeSeed: 2.9,
    dark: {
      base: hexToRgb("#0B0B15"),
      core: hexToRgb("#151138"),
      mid: hexToRgb("#4E41CC"),
      crown: hexToRgb("#A093FF"),
      bloom: hexToRgb("#D4CDFF"),
      accent: hexToRgb("#9A8EFF"),
      mutedBtnFg: hexToRgb("#EBE7FF"),
      onAccent: hexToRgb("#0D0A24"),
    },
    light: {
      base: hexToRgb("#F7F6FC"),
      core: hexToRgb("#E6E3FB"),
      mid: hexToRgb("#C7C0F7"),
      crown: hexToRgb("#B6ACFA"),
      bloom: hexToRgb("#F0EEFE"),
      accent: hexToRgb("#4B40BA"),
      mutedBtnFg: hexToRgb("#352B91"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  KernelMatrix: {
    preset: "KernelMatrix",
    id: "matrix",
    label: "Изумрудный нефрит",
    swatchStart: "#0F9478",
    swatchEnd: "#52E8BD",
    shapeSeed: 4.1,
    dark: {
      base: hexToRgb("#090F0F"),
      core: hexToRgb("#09241F"),
      mid: hexToRgb("#109178"),
      crown: hexToRgb("#4CE6BA"),
      bloom: hexToRgb("#B2F9E3"),
      accent: hexToRgb("#3FDCA8"),
      mutedBtnFg: hexToRgb("#D6FFF0"),
      onAccent: hexToRgb("#041D15"),
    },
    light: {
      base: hexToRgb("#F4FAF8"),
      core: hexToRgb("#DCF4EC"),
      mid: hexToRgb("#B0E6D4"),
      crown: hexToRgb("#94DFC7"),
      bloom: hexToRgb("#ECFAF5"),
      accent: hexToRgb("#0B7D5C"),
      mutedBtnFg: hexToRgb("#075740"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  ThermalThrottling: {
    preset: "ThermalThrottling",
    id: "thermal",
    label: "Гранат и медь",
    swatchStart: "#C42A54",
    swatchEnd: "#FF8091",
    shapeSeed: 5.3,
    dark: {
      base: hexToRgb("#100B0F"),
      core: hexToRgb("#290B17"),
      mid: hexToRgb("#BE2A53"),
      crown: hexToRgb("#FF7E90"),
      bloom: hexToRgb("#FFC8D0"),
      accent: hexToRgb("#FF7D92"),
      mutedBtnFg: hexToRgb("#FFE0E5"),
      onAccent: hexToRgb("#22060C"),
    },
    light: {
      base: hexToRgb("#FCF6F7"),
      core: hexToRgb("#FAE1E6"),
      mid: hexToRgb("#F4BAC6"),
      crown: hexToRgb("#F1A3B4"),
      bloom: hexToRgb("#FFF0F3"),
      accent: hexToRgb("#B82C4F"),
      mutedBtnFg: hexToRgb("#851D38"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  CyberdeckCrt: {
    preset: "CyberdeckCrt",
    id: "cyberdeck",
    label: "Аметист и роза",
    swatchStart: "#A43ABA",
    swatchEnd: "#F492E2",
    shapeSeed: 6.6,
    dark: {
      base: hexToRgb("#0E0A14"),
      core: hexToRgb("#220C2D"),
      mid: hexToRgb("#A33ABB"),
      crown: hexToRgb("#F28FE0"),
      bloom: hexToRgb("#FACBF2"),
      accent: hexToRgb("#E08AF2"),
      mutedBtnFg: hexToRgb("#F9E3FF"),
      onAccent: hexToRgb("#1D0724"),
    },
    light: {
      base: hexToRgb("#FAF6FC"),
      core: hexToRgb("#F2E2F8"),
      mid: hexToRgb("#E1BCF0"),
      crown: hexToRgb("#D9A8ED"),
      bloom: hexToRgb("#FAF0FD"),
      accent: hexToRgb("#872EA6"),
      mutedBtnFg: hexToRgb("#5D1B73"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  GraphiteCore: {
    preset: "GraphiteCore",
    id: "graphite",
    label: "Титан и жемчуг",
    swatchStart: "#57647A",
    swatchEnd: "#D4DFED",
    shapeSeed: 7.9,
    dark: {
      base: hexToRgb("#0B0C11"),
      core: hexToRgb("#111620"),
      mid: hexToRgb("#525E74"),
      crown: hexToRgb("#CEDAE8"),
      bloom: hexToRgb("#EEF3FA"),
      accent: hexToRgb("#A9C5EB"),
      mutedBtnFg: hexToRgb("#E8F1FC"),
      onAccent: hexToRgb("#0D121C"),
    },
    light: {
      base: hexToRgb("#F7F8FA"),
      core: hexToRgb("#EAEFF5"),
      mid: hexToRgb("#D4DCE7"),
      crown: hexToRgb("#C3CFDE"),
      bloom: hexToRgb("#F3F6FA"),
      accent: hexToRgb("#334155"),
      mutedBtnFg: hexToRgb("#1E293B"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  AuroraTeal: {
    preset: "AuroraTeal",
    id: "aurora",
    label: "Северное сияние",
    swatchStart: "#0B919D",
    swatchEnd: "#5DF2CF",
    shapeSeed: 8.8,
    dark: {
      base: hexToRgb("#081014"),
      core: hexToRgb("#0A2530"),
      mid: hexToRgb("#0E8F9B"),
      crown: hexToRgb("#54EBC8"),
      bloom: hexToRgb("#C2FFF0"),
      accent: hexToRgb("#47E6C5"),
      mutedBtnFg: hexToRgb("#D8FFF5"),
      onAccent: hexToRgb("#041C1A"),
    },
    light: {
      base: hexToRgb("#F4FAFA"),
      core: hexToRgb("#DCF4F3"),
      mid: hexToRgb("#AFE4E1"),
      crown: hexToRgb("#93DBD7"),
      bloom: hexToRgb("#ECFAF9"),
      accent: hexToRgb("#0A7B85"),
      mutedBtnFg: hexToRgb("#06545B"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  VelvetSunset: {
    preset: "VelvetSunset",
    id: "sunset",
    label: "Бархатный закат",
    swatchStart: "#B93D82",
    swatchEnd: "#FF9F7A",
    shapeSeed: 9.7,
    dark: {
      base: hexToRgb("#110A11"),
      core: hexToRgb("#291026"),
      mid: hexToRgb("#B83B7F"),
      crown: hexToRgb("#FF9970"),
      bloom: hexToRgb("#FFD2BA"),
      accent: hexToRgb("#FF9575"),
      mutedBtnFg: hexToRgb("#FFE6DD"),
      onAccent: hexToRgb("#260C08"),
    },
    light: {
      base: hexToRgb("#FCF6F8"),
      core: hexToRgb("#FBE2EC"),
      mid: hexToRgb("#F7BED2"),
      crown: hexToRgb("#F7B19D"),
      bloom: hexToRgb("#FFF1EE"),
      accent: hexToRgb("#AD2E6A"),
      mutedBtnFg: hexToRgb("#7A1D49"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  OceanAbyss: {
    preset: "OceanAbyss",
    id: "ocean",
    label: "Глубокий океан",
    swatchStart: "#1258B8",
    swatchEnd: "#41C4EA",
    shapeSeed: 10.5,
    dark: {
      base: hexToRgb("#080D16"),
      core: hexToRgb("#0B1C3D"),
      mid: hexToRgb("#1458B8"),
      crown: hexToRgb("#44C4EC"),
      bloom: hexToRgb("#BEEFFF"),
      accent: hexToRgb("#4EB8F5"),
      mutedBtnFg: hexToRgb("#DCF2FF"),
      onAccent: hexToRgb("#061726"),
    },
    light: {
      base: hexToRgb("#F4F8FC"),
      core: hexToRgb("#DDEBFD"),
      mid: hexToRgb("#B6D4FA"),
      crown: hexToRgb("#9AC5F7"),
      bloom: hexToRgb("#EDF5FF"),
      accent: hexToRgb("#1358B5"),
      mutedBtnFg: hexToRgb("#0B3D80"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  MatchaMist: {
    preset: "MatchaMist",
    id: "matcha",
    label: "Нефритовый туман",
    swatchStart: "#4D8E45",
    swatchEnd: "#A9DF7E",
    shapeSeed: 11.4,
    dark: {
      base: hexToRgb("#0B100B"),
      core: hexToRgb("#142615"),
      mid: hexToRgb("#4F8E47"),
      crown: hexToRgb("#9EDB74"),
      bloom: hexToRgb("#D9F9BC"),
      accent: hexToRgb("#8ED668"),
      mutedBtnFg: hexToRgb("#E7FCD9"),
      onAccent: hexToRgb("#0F1D0A"),
    },
    light: {
      base: hexToRgb("#F6FAF4"),
      core: hexToRgb("#E3F2DC"),
      mid: hexToRgb("#C2E0B6"),
      crown: hexToRgb("#AFD6A1"),
      bloom: hexToRgb("#EFF8EB"),
      accent: hexToRgb("#3D7A36"),
      mutedBtnFg: hexToRgb("#295424"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
  ChampagneGold: {
    preset: "ChampagneGold",
    id: "champagne",
    label: "Тёплый шёлк",
    swatchStart: "#A8742A",
    swatchEnd: "#EFC87D",
    shapeSeed: 12.2,
    dark: {
      base: hexToRgb("#100E0A"),
      core: hexToRgb("#241C10"),
      mid: hexToRgb("#A87329"),
      crown: hexToRgb("#EFC678"),
      bloom: hexToRgb("#FCE9C0"),
      accent: hexToRgb("#E6BC6A"),
      mutedBtnFg: hexToRgb("#FFF0D4"),
      onAccent: hexToRgb("#211605"),
    },
    light: {
      base: hexToRgb("#FAF8F4"),
      core: hexToRgb("#F5ECD9"),
      mid: hexToRgb("#EBD7B2"),
      crown: hexToRgb("#E5CA9B"),
      bloom: hexToRgb("#FBF5EA"),
      accent: hexToRgb("#94621D"),
      mutedBtnFg: hexToRgb("#694411"),
      onAccent: hexToRgb("#FFFFFF"),
    },
  },
};

export const PALETTE_LIST: readonly GlassPaletteDef[] = [
  PALETTE_DEFS.SpotifyWrapped,
  PALETTE_DEFS.SiliconFrost,
  PALETTE_DEFS.BiosMidnight,
  PALETTE_DEFS.KernelMatrix,
  PALETTE_DEFS.ThermalThrottling,
  PALETTE_DEFS.CyberdeckCrt,
  PALETTE_DEFS.GraphiteCore,
  PALETTE_DEFS.AuroraTeal,
  PALETTE_DEFS.VelvetSunset,
  PALETTE_DEFS.OceanAbyss,
  PALETTE_DEFS.MatchaMist,
  PALETTE_DEFS.ChampagneGold,
];

export function getGlassPalette(preset: BackdropPreset | undefined): GlassPaletteDef {
  if (preset && preset in PALETTE_DEFS) {
    return PALETTE_DEFS[preset];
  }
  return PALETTE_DEFS.SpotifyWrapped;
}

type TuneRole = "base" | "core" | "mid" | "crown" | "bloom" | "accent" | "mutedFg";

/**
 * Applies user hue shift (-180..180 deg) and saturation (60..145%) with strict light-mode
 * luminance & chroma safety guards so the light theme stays airy, crisp, and readable.
 */
export function tuneRgbColor(
  rgb: RgbVec,
  hueShiftDeg: number,
  saturationPct: number,
  dark: boolean,
  role: TuneRole,
): RgbVec {
  let [h, s, l] = rgbToHsl(rgb);
  const origSat = s;
  h = (((h + hueShiftDeg / 360) % 1) + 1) % 1;
  s = clamp(s * (clamp(saturationPct, 60, 145) / 100), 0, 1);

  if (!dark) {
    switch (role) {
      case "base":
        l = clamp(l, 0.945, 0.985);
        s = Math.min(s, 0.14);
        break;
      case "core":
        l = clamp(l, 0.80, 0.93);
        s = Math.min(s, 0.54);
        break;
      case "mid":
        l = clamp(l, 0.68, 0.87);
        s = Math.min(s, 0.68);
        break;
      case "crown":
        l = clamp(l, 0.64, 0.84);
        s = Math.min(s, 0.72);
        break;
      case "bloom":
        l = clamp(l, 0.86, 0.97);
        s = Math.min(s, 0.52);
        break;
      case "accent":
        l = clamp(l, 0.33, 0.45);
        s = origSat > 0.25 ? clamp(s, 0.36, 0.88) : Math.min(s, 0.30);
        break;
      case "mutedFg":
        l = clamp(l, 0.22, 0.34);
        s = origSat > 0.25 ? clamp(s, 0.36, 0.85) : Math.min(s, 0.28);
        break;
    }
  } else {
    switch (role) {
      case "base":
        l = clamp(l, 0.03, 0.085);
        s = Math.min(s, 0.42);
        break;
      case "core":
        l = clamp(l, 0.06, 0.19);
        s = Math.min(s, 0.72);
        break;
      case "mid":
        l = clamp(l, 0.28, 0.58);
        s = Math.min(s, 0.90);
        break;
      case "crown":
        l = clamp(l, 0.48, 0.80);
        s = Math.min(s, 0.94);
        break;
      case "bloom":
        l = clamp(l, 0.72, 0.94);
        s = Math.min(s, 0.92);
        break;
      case "accent":
        l = clamp(l, 0.58, 0.78);
        break;
      case "mutedFg":
        l = clamp(l, 0.84, 0.95);
        break;
    }
  }

  return hslToRgb(h, s, l);
}

export function getTunedGlassColors(
  preset: BackdropPreset | undefined,
  dark: boolean,
  hueShift = 0,
  saturation = 105,
): GlassThemeColors {
  const pal = getGlassPalette(preset);
  const src = dark ? pal.dark : pal.light;
  return {
    base: tuneRgbColor(src.base, hueShift, saturation, dark, "base"),
    core: tuneRgbColor(src.core, hueShift, saturation, dark, "core"),
    mid: tuneRgbColor(src.mid, hueShift, saturation, dark, "mid"),
    crown: tuneRgbColor(src.crown, hueShift, saturation, dark, "crown"),
    bloom: tuneRgbColor(src.bloom, hueShift, saturation, dark, "bloom"),
    accent: tuneRgbColor(src.accent, hueShift, saturation, dark, "accent"),
    mutedBtnFg: tuneRgbColor(src.mutedBtnFg, hueShift, saturation, dark, "mutedFg"),
    onAccent: src.onAccent,
  };
}

export function computeThemeCssVars(
  preset: BackdropPreset | undefined,
  dark: boolean,
  hueShift = 0,
  saturation = 105,
): Record<string, string> {
  const tuned = getTunedGlassColors(preset, dark, hueShift, saturation);
  const softAlpha = dark ? 0.16 : 0.12;
  const hoverAlpha = dark ? 0.26 : 0.20;
  return {
    "--bg-base": rgbToHex(tuned.base),
    "--accent": rgbToHex(tuned.accent),
    "--accent-dot": rgbToHex(tuned.accent),
    "--accent-soft": rgbToRgba(tuned.accent, softAlpha),
    "--on-accent": rgbToHex(tuned.onAccent),
    "--row-selected": rgbToRgba(tuned.accent, softAlpha),
    "--muted-btn-bg": rgbToRgba(tuned.accent, softAlpha),
    "--muted-btn-fg": rgbToHex(tuned.mutedBtnFg),
    "--muted-btn-hover": rgbToRgba(tuned.accent, hoverAlpha),
    "--orb-core": rgbToHex(tuned.core),
    "--orb-mid": rgbToHex(tuned.mid),
    "--orb-crown": rgbToHex(tuned.crown),
  };
}
