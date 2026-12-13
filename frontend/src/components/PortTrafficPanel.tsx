// PortTrafficPanel
// Calls GET /switches/{id}/port-traffic on mount.
// The backend currently returns 501 for this endpoint (port_samples table not
// yet implemented). The component catches that 501 and renders a friendly
// "coming soon" placeholder so the UI degrades gracefully.

import React, { useEffect, useState } from 'react';
import { Alert, Box, CircularProgress, Paper, Typography } from '@mui/material';
import { BarChart as BarChartIcon } from '@mui/icons-material';
import { switchPortHistoryApi, ApiError } from '../services/api';

interface PortTrafficPanelProps {
  switchId: number;
}

type PanelState = 'loading' | 'coming-soon' | 'error';

export const PortTrafficPanel: React.FC<PortTrafficPanelProps> = ({ switchId }) => {
  const [state, setState] = useState<PanelState>('loading');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    switchPortHistoryApi.traffic(switchId).then(() => {
      // If the backend ever returns 200, we would render a chart here.
      // For now this branch is unreachable (backend returns 501).
      if (!cancelled) setState('coming-soon');
    }).catch((err: unknown) => {
      if (cancelled) return;
      if (err instanceof ApiError && err.status === 501) {
        setState('coming-soon');
      } else {
        setState('error');
        setErrorMessage(
          err instanceof Error ? err.message : 'Failed to load port traffic data.',
        );
      }
    });

    return () => {
      cancelled = true;
    };
  }, [switchId]);

  if (state === 'loading') {
    return (
      <Box
        data-testid="port-traffic-loading"
        sx={{
          display: "flex",
          justifyContent: "center",
          py: 4
        }}>
        <CircularProgress size={28} />
      </Box>
    );
  }

  if (state === 'error') {
    return (
      <Alert severity="error" data-testid="port-traffic-error">
        {errorMessage ?? 'An unexpected error occurred loading port traffic data.'}
      </Alert>
    );
  }

  // state === 'coming-soon'
  return (
    <Paper
      variant="outlined"
      sx={{
        p: 4,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        gap: 2,
        color: 'text.secondary',
      }}
      data-testid="port-traffic-coming-soon"
    >
      <BarChartIcon sx={{ fontSize: 48, opacity: 0.4 }} />
      <Typography variant="h6" align="center" sx={{
        color: "text.secondary"
      }}>
        Per-port traffic - coming soon
      </Typography>
      <Typography
        variant="body2"
        align="center"
        sx={{
          color: "text.secondary",
          maxWidth: 420
        }}>
        Per-port traffic graphs are coming in a future release. The{' '}
        <code>port_samples</code> table has not yet been added to the schema.
        Once it lands, this panel will display bandwidth usage and error rates
        per interface.
      </Typography>
    </Paper>
  );
};
