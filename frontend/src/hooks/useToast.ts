// Hook for consuming the ToastContext.
// Kept in its own file so ToastProvider only exports React components.

import { useContext } from 'react';
import { ToastContext } from '../contexts/toastContextValue';

export const useToast = (): ((msg: string, severity?: 'success' | 'info' | 'warning' | 'error', durationMs?: number) => void) => {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within ToastProvider');
  }
  return ctx.pushToast;
};
