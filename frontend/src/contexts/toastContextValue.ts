// Toast context value type and context object.
// Kept in a separate file so ToastProvider only exports React components.

import { createContext } from 'react';

type Severity = 'success' | 'info' | 'warning' | 'error';

export interface ToastContextValue {
  pushToast: (msg: string, severity?: Severity, durationMs?: number) => void;
}

export const ToastContext = createContext<ToastContextValue | undefined>(undefined);
