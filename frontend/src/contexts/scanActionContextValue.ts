// Context value for the app-wide Start Scan action.
// App.tsx owns the one useStartScan() instance and provides it here, so an
// empty state on any page can offer "Start Scan" without its own scan hook.

import { createContext } from 'react';

export interface ScanAction {
  /** Starts a scan of all active switches (the same as the Start Scan button). */
  startScan: () => void;
  /** True while a scan runs. */
  scanning: boolean;
}

/** Null means "no provider" (components rendered on their own, unit tests). */
export const ScanActionContext = createContext<ScanAction | null>(null);
