import type { Action, AppMeta, Tab, UiSnapshot } from "../types";

export interface PageProps {
  snapshot: UiSnapshot;
  meta: AppMeta;
  act: (action: Action) => void;
  navigate: (tab: Tab) => void;
  onClearSnow?: () => void;
  onOpenPulse?: () => void;
}
