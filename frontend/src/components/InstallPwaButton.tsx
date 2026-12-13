// InstallPwaButton - shows an "Install app" button in the AppBar when
// the browser fires the beforeinstallprompt event.
// Progressive enhancement: renders nothing until the event fires.

import React, { useEffect, useState } from 'react';
import { Button, Tooltip } from '@mui/material';
import { InstallMobile as InstallIcon } from '@mui/icons-material';

// The beforeinstallprompt event is not in the standard TS lib; extend Window.
interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<{ outcome: 'accepted' | 'dismissed' }>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

export const InstallPwaButton: React.FC = () => {
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null);

  useEffect(() => {
    const handler = (e: Event) => {
      e.preventDefault();
      setDeferredPrompt(e as BeforeInstallPromptEvent);
    };
    window.addEventListener('beforeinstallprompt', handler);
    return () => window.removeEventListener('beforeinstallprompt', handler);
  }, []);

  if (!deferredPrompt) return null;

  const handleInstall = () => {
    const prompt = deferredPrompt;
    setDeferredPrompt(null);
    prompt.prompt().catch(() => {
      // Silently ignore - install prompt errors are non-fatal.
    });
  };

  return (
    <Tooltip title="Install NETMapper as a desktop app">
      <Button
        color="inherit"
        size="small"
        startIcon={<InstallIcon fontSize="small" />}
        onClick={handleInstall}
        sx={{ mr: 1, textTransform: 'none', fontSize: '0.75rem' }}
        aria-label="Install NETMapper app"
      >
        Install app
      </Button>
    </Tooltip>
  );
};
