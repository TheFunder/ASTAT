import type { BackdropPreset } from "../types";

export type RgbVec = readonly [number, number, number];

export interface GlassThemeColors {
  readonly base: RgbVec;
  readonly core: RgbVec;
  readonly mid: RgbVec;
  readonly crown: RgbVec;
  readonly bloom: RgbVec;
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

function hexToRgb(hex: string): RgbVec {
  const clean = hex.replace("#", "");
  const n = Number.parseInt(clean, 16);
  return [
    ((n >> 16) & 255) / 255,
    ((n >> 8) & 255) / 255,
    (n & 255) / 255,
  ] as const;
}

const PALETTE_DEFS: Record<BackdropPreset, GlassPaletteDef> = {
  SpotifyWrapped: {
    preset: "SpotifyWrapped",
    id: "wrapped",
    label: "Солнечный янтарь",
    swatchStart: "#C63A2B",
    swatchEnd: "#FF8A2B",
    shapeSeed: 0.4,
    dark: {
      base: hexToRgb("#0E0C12"),
      core: hexToRgb("#240A12"),
      mid: hexToRgb("#C63A2B"),
      crown: hexToRgb("#FF8A2B"),
      bloom: hexToRgb("#FFBA78"),
    },
    light: {
      base: hexToRgb("#C6C2CC"),
      core: hexToRgb("#240A12"),
      mid: hexToRgb("#C63A2B"),
      crown: hexToRgb("#FF8A2B"),
      bloom: hexToRgb("#FFBA78"),
    },
  },
  SiliconFrost: {
    preset: "SiliconFrost",
    id: "silicon",
    label: "Ледяной астат",
    swatchStart: "#1E63D6",
    swatchEnd: "#69D6FF",
    shapeSeed: 1.7,
    dark: {
      base: hexToRgb("#0A0D14"),
      core: hexToRgb("#0A1633"),
      mid: hexToRgb("#1E63D6"),
      crown: hexToRgb("#69D6FF"),
      bloom: hexToRgb("#C2EEFF"),
    },
    light: {
      base: hexToRgb("#CDD4DF"),
      core: hexToRgb("#0A1633"),
      mid: hexToRgb("#1E63D6"),
      crown: hexToRgb("#69D6FF"),
      bloom: hexToRgb("#C2EEFF"),
    },
  },
  BiosMidnight: {
    preset: "BiosMidnight",
    id: "bios",
    label: "Полночный сапфир",
    swatchStart: "#493CC4",
    swatchEnd: "#9D8FFF",
    shapeSeed: 2.9,
    dark: {
      base: hexToRgb("#0B0B14"),
      core: hexToRgb("#120E30"),
      mid: hexToRgb("#493CC4"),
      crown: hexToRgb("#9D8FFF"),
      bloom: hexToRgb("#CFC8FF"),
    },
    light: {
      base: hexToRgb("#CECEDE"),
      core: hexToRgb("#120E30"),
      mid: hexToRgb("#493CC4"),
      crown: hexToRgb("#9D8FFF"),
      bloom: hexToRgb("#CFC8FF"),
    },
  },
  KernelMatrix: {
    preset: "KernelMatrix",
    id: "matrix",
    label: "Изумрудный нефрит",
    swatchStart: "#0F8C73",
    swatchEnd: "#4BE6B8",
    shapeSeed: 4.1,
    dark: {
      base: hexToRgb("#090F0F"),
      core: hexToRgb("#071E1A"),
      mid: hexToRgb("#0F8C73"),
      crown: hexToRgb("#4BE6B8"),
      bloom: hexToRgb("#ABF7DF"),
    },
    light: {
      base: hexToRgb("#C8D4D1"),
      core: hexToRgb("#071E1A"),
      mid: hexToRgb("#0F8C73"),
      crown: hexToRgb("#4BE6B8"),
      bloom: hexToRgb("#ABF7DF"),
    },
  },
  ThermalThrottling: {
    preset: "ThermalThrottling",
    id: "thermal",
    label: "Гранат и медь",
    swatchStart: "#BA264F",
    swatchEnd: "#FF7A8C",
    shapeSeed: 5.3,
    dark: {
      base: hexToRgb("#100B0E"),
      core: hexToRgb("#210912"),
      mid: hexToRgb("#BA264F"),
      crown: hexToRgb("#FF7A8C"),
      bloom: hexToRgb("#FFC4CC"),
    },
    light: {
      base: hexToRgb("#D2C7CC"),
      core: hexToRgb("#210912"),
      mid: hexToRgb("#BA264F"),
      crown: hexToRgb("#FF7A8C"),
      bloom: hexToRgb("#FFC4CC"),
    },
  },
  CyberdeckCrt: {
    preset: "CyberdeckCrt",
    id: "cyberdeck",
    label: "Аметист и роза",
    swatchStart: "#9E36B5",
    swatchEnd: "#F28CE0",
    shapeSeed: 6.6,
    dark: {
      base: hexToRgb("#0E0A13"),
      core: hexToRgb("#1D0B26"),
      mid: hexToRgb("#9E36B5"),
      crown: hexToRgb("#F28CE0"),
      bloom: hexToRgb("#F9C6F0"),
    },
    light: {
      base: hexToRgb("#CFC5D4"),
      core: hexToRgb("#1D0B26"),
      mid: hexToRgb("#9E36B5"),
      crown: hexToRgb("#F28CE0"),
      bloom: hexToRgb("#F9C6F0"),
    },
  },
  GraphiteCore: {
    preset: "GraphiteCore",
    id: "graphite",
    label: "Титан и жемчуг",
    swatchStart: "#515C70",
    swatchEnd: "#D0DAE8",
    shapeSeed: 7.9,
    dark: {
      base: hexToRgb("#0B0C10"),
      core: hexToRgb("#0D1016"),
      mid: hexToRgb("#515C70"),
      crown: hexToRgb("#D0DAE8"),
      bloom: hexToRgb("#ECF1F8"),
    },
    light: {
      base: hexToRgb("#CECFD4"),
      core: hexToRgb("#0D1016"),
      mid: hexToRgb("#515C70"),
      crown: hexToRgb("#D0DAE8"),
      bloom: hexToRgb("#ECF1F8"),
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
];

export function getGlassPalette(preset: BackdropPreset | undefined): GlassPaletteDef {
  if (preset && preset in PALETTE_DEFS) {
    return PALETTE_DEFS[preset];
  }
  return PALETTE_DEFS.SpotifyWrapped;
}
