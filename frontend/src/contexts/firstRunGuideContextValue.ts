// Context value for the first-run guide (FirstRunGuideProvider).
// Kept in its own file so the provider module only exports React components.

import { createContext } from 'react';
import type { BootstrapStatus } from '../types';
import type { FirstRunProgress, FirstRunStep } from '../components/firstRunSteps';

export interface FirstRunGuideState {
  steps: FirstRunStep[];
  progress: FirstRunProgress;
  /** Null until the first load finished (or when it failed). */
  status: BootstrapStatus | null;
  /** The user chose "Don't show again" (the Dashboard card hides). */
  dismissed: boolean;
  /** Opens the guide dialog. */
  open: () => void;
  /** Hides the guide: no more automatic opening, no Dashboard card. */
  dismiss: () => void;
  /** Reloads the step data (switches, scans, schedules, channels). */
  refresh: () => void;
}

/** Null means "no provider": the Dashboard card and menu entry hide. */
export const FirstRunGuideContext = createContext<FirstRunGuideState | null>(null);
