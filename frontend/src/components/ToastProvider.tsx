// ToastProvider - lightweight toast queue.
//
// Renders toasts one at a time from a queue in a Snackbar at bottom-center
// (distinct from the scan snackbar at bottom-left and the permission-error
// snackbar at bottom-right).  Call useToast() (from hooks/useToast.ts) from
// any descendant.

import React, { useCallback, useState } from 'react';
import { Alert, Snackbar } from '@mui/material';
import { ToastContext } from '../contexts/toastContextValue';

type Severity = 'success' | 'info' | 'warning' | 'error';

interface Toast {
  id: number;
  msg: string;
  severity: Severity;
  durationMs: number;
}

let nextId = 0;

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [queue, setQueue] = useState<Toast[]>([]);

  const pushToast = useCallback((msg: string, severity: Severity = 'info', durationMs = 5000) => {
    setQueue((prev) => [...prev, { id: ++nextId, msg, severity, durationMs }]);
  }, []);

  const handleClose = useCallback(() => {
    setQueue((prev) => prev.slice(1));
  }, []);

  const current = queue[0];

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <Snackbar
        open={!!current}
        autoHideDuration={current?.durationMs ?? 5000}
        onClose={handleClose}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}
        key={current?.id}
      >
        {current ? (
          <Alert
            onClose={handleClose}
            severity={current.severity}
            sx={{ width: '100%' }}
          >
            {current.msg}
          </Alert>
        ) : undefined}
      </Snackbar>
    </ToastContext.Provider>
  );
};
