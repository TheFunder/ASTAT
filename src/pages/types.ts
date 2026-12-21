import type { Action, AppMeta, Tab, UiSnapshot } from "../types";
import type { EffectiveQuality } from "../lib/perf";

export interface PageProps {
  snapshot: UiSnapshot;
  meta: AppMeta;
  act: (action: Action) => void;
  navigate: (tab: Tab) => void;
  onOpenPulse?: () => void;
  detectedQuality?: EffectiveQuality;
  effectiveQuality?: EffectiveQuality;
}
