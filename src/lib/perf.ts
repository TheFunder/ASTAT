export type GraphicsQualitySetting = "auto" | "high" | "balanced" | "lite";
export type EffectiveQuality = "high" | "balanced" | "lite";

export const EFFECTIVE_QUALITY_LABELS: Record<EffectiveQuality, string> = {
  high: "Высокое",
  balanced: "Баланс",
  lite: "Лайт",
};

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function classifyGpuTier(): EffectiveQuality {
  try {
    const canvas = document.createElement("canvas");
    const gl =
      (canvas.getContext("webgl2") as WebGL2RenderingContext | null) ??
      (canvas.getContext("webgl") as WebGLRenderingContext | null);
    if (!gl) return "lite";

    const dbg = gl.getExtension("WEBGL_debug_renderer_info");
    const renderer = dbg
      ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) ?? "").toLowerCase()
      : "";

    // Explicitly lose temporary context so we don't hoard GPU slots
    gl.getExtension("WEBGL_lose_context")?.loseContext();

    if (
      /swiftshader|llvmpipe|software|warp|basic render|subzero|mesa offscreen/.test(
        renderer,
      )
    ) {
      return "lite";
    }
    if (
      /nvidia|geforce|\brtx\b|\bgtx\b|quadro|radeon\s+rx|radeon\s+pro|intel.*\barc\b|discrete/.test(
        renderer,
      )
    ) {
      return "high";
    }
    if (/intel|uhd|iris|vega|radeon.*graphics|adreno|mali/.test(renderer)) {
      return "balanced";
    }
    return "balanced";
  } catch {
    return "balanced";
  }
}

/**
 * Fast synchronous baseline tier estimate before the 12-frame probe completes.
 */
export function getInitialQualityEstimate(): EffectiveQuality {
  if (prefersReducedMotion()) return "lite";

  const cores = typeof navigator !== "undefined" ? (navigator.hardwareConcurrency ?? 4) : 4;
  const mem =
    typeof navigator !== "undefined"
      ? ((navigator as Navigator & { deviceMemory?: number }).deviceMemory ?? 8)
      : 8;

  if (cores <= 2 || mem <= 2) return "lite";

  const gpu = classifyGpuTier();
  if (gpu === "lite") return "lite";
  if (gpu === "high" && cores >= 6 && mem >= 8) return "high";
  if (cores >= 8 && mem >= 16) return "high";
  return "balanced";
}

function measureFrameTiming(frameCount = 12): Promise<number> {
  if (typeof window === "undefined" || typeof window.requestAnimationFrame !== "function") {
    return Promise.resolve(16.6);
  }
  return new Promise((resolve) => {
    const deltas: number[] = [];
    let last = performance.now();
    let count = 0;
    const step = (now: number) => {
      const dt = now - last;
      last = now;
      if (count > 0 && dt > 0 && dt < 200) {
        deltas.push(dt);
      }
      count += 1;
      if (count > frameCount) {
        if (deltas.length === 0) {
          resolve(16.6);
          return;
        }
        deltas.sort((a, b) => a - b);
        resolve(deltas[Math.floor(deltas.length / 2)]);
        return;
      }
      window.requestAnimationFrame(step);
    };
    window.requestAnimationFrame(step);
  });
}

let cachedAutoTier: EffectiveQuality | null = null;
let inflightProbe: Promise<EffectiveQuality> | null = null;

/**
 * Detects device graphics tier automatically using reduced-motion preference,
 * WebGL renderer class, CPU cores/memory, and a lightweight 12-frame timing probe.
 */
export function detectDeviceQuality(): Promise<EffectiveQuality> {
  if (cachedAutoTier) return Promise.resolve(cachedAutoTier);
  if (inflightProbe) return inflightProbe;

  const base = getInitialQualityEstimate();
  if (base === "lite") {
    cachedAutoTier = "lite";
    return Promise.resolve("lite");
  }

  inflightProbe = measureFrameTiming(12).then((medianMs) => {
    let resolved: EffectiveQuality = base;
    // Downgrade gently if frames are consistently sluggish (allow 144Hz/60Hz jitter)
    if (medianMs > 28) {
      resolved = "lite";
    } else if (medianMs > 19.5 && resolved === "high") {
      resolved = "balanced";
    }
    cachedAutoTier = resolved;
    inflightProbe = null;
    return resolved;
  });

  return inflightProbe;
}

export function resolveEffectiveQuality(
  setting: string | undefined,
  detected: EffectiveQuality,
): EffectiveQuality {
  if (setting === "high" || setting === "balanced" || setting === "lite") {
    return setting;
  }
  return detected;
}

/**
 * Runs a state update inside the View Transitions API when available and enabled.
 */
export function runViewTransition(update: () => void, enabled: boolean): void {
  if (!enabled || typeof document === "undefined") {
    update();
    return;
  }
  const doc = document as Document & {
    startViewTransition?: (cb: () => void) => { finished: Promise<void> };
  };
  if (typeof doc.startViewTransition !== "function") {
    update();
    return;
  }
  try {
    doc.startViewTransition(update);
  } catch {
    update();
  }
}
