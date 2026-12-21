import { useEffect } from "react";

const SELECTOR = ".glass-reactive";

/**
 * Single delegated rAF-throttled pointer tracker that updates `--mx` and `--my`
 * directly on the hovered `.glass-reactive` surface (zero React re-renders).
 */
export function useGlassPointer(enabled: boolean): void {
  useEffect(() => {
    if (!enabled || typeof window === "undefined") {
      return;
    }

    let rafId = 0;
    let activeEl: HTMLElement | null = null;
    let pendingX = 0;
    let pendingY = 0;
    let pendingTarget: HTMLElement | null = null;

    const flush = () => {
      rafId = 0;
      if (activeEl && activeEl !== pendingTarget) {
        activeEl.style.removeProperty("--lg-active");
      }
      activeEl = pendingTarget;
      if (!activeEl) return;

      const rect = activeEl.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const x = ((pendingX - rect.left) / rect.width) * 100;
      const y = ((pendingY - rect.top) / rect.height) * 100;
      activeEl.style.setProperty("--mx", `${x.toFixed(1)}%`);
      activeEl.style.setProperty("--my", `${y.toFixed(1)}%`);
      activeEl.style.setProperty("--lg-active", "1");
    };

    const onMove = (event: PointerEvent) => {
      const target = event.target as HTMLElement | null;
      const host = target ? (target.closest(SELECTOR) as HTMLElement | null) : null;
      pendingTarget = host;
      pendingX = event.clientX;
      pendingY = event.clientY;
      if (!rafId) {
        rafId = window.requestAnimationFrame(flush);
      }
    };

    const onLeave = () => {
      pendingTarget = null;
      if (activeEl) {
        activeEl.style.removeProperty("--lg-active");
        activeEl = null;
      }
    };

    document.addEventListener("pointermove", onMove, { passive: true });
    document.addEventListener("pointerleave", onLeave, { passive: true });

    return () => {
      document.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerleave", onLeave);
      if (rafId) window.cancelAnimationFrame(rafId);
      if (activeEl) activeEl.style.removeProperty("--lg-active");
    };
  }, [enabled]);
}
