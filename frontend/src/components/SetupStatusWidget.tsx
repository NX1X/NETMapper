// SetupStatusWidget - the first-run guide's card on the Dashboard.
//
// It shows the guide's progress ("2 of 5 steps done", the next step) with a
// button that opens the guide dialog and a button that hides the guide. It
// reads the same state as the dialog (FirstRunGuideProvider), so the two
// never disagree. It hides itself when:
//   - there is no guide provider (component rendered on its own),
//   - the user chose "Don't show again" (Hide),
//   - every required step the user can do is done.
//
// A user who cannot add a switch (a viewer) sees a short notice instead
// while no switch exists, so an empty Dashboard is explained without being
// told to do something they cannot.

import React, { useEffect } from 'react';
import { Alert, Box, Button, Card, CardContent, LinearProgress, Typography } from '@mui/material';
import { useFirstRunGuide } from '../hooks/useFirstRunGuide';
import { usePermissions } from '../hooks/usePermissions';

export const SetupStatusWidget: React.FC = () => {
  const guide = useFirstRunGuide();
  const { can } = usePermissions();
  const refresh = guide?.refresh;

  // The Dashboard is where the user returns after a step: reload the data.
  useEffect(() => {
    refresh?.();
  }, [refresh]);

  if (!guide || !guide.status) return null;
  const { status, progress, dismissed } = guide;

  if (!can('switches:write') && !status.has_switch) {
    return (
      <Alert severity="info" sx={{ mb: 3 }} data-testid="setup-no-switch-notice">
        No switches have been added yet. Ask an administrator to add a switch.
      </Alert>
    );
  }

  if (dismissed || progress.complete || progress.total === 0) return null;

  const percent = Math.round((progress.done / progress.total) * 100);

  return (
    <Card variant="outlined" sx={{ mb: 3 }} data-testid="first-run-guide-card">
      <CardContent
        sx={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 2,
          '&:last-child': { pb: 2 },
        }}
      >
        <Box sx={{ minWidth: 220, flex: '1 1 320px' }}>
          <Typography
            component="h2"
            variant="h6"
            sx={{ fontFamily: (theme) => theme.typography.h4.fontFamily, mb: 0.5 }}
          >
            First-run guide
          </Typography>
          <Typography variant="body2" sx={{ color: 'text.secondary', mb: 1 }}>
            {progress.done} of {progress.total} steps done.
            {progress.next ? ` Next: ${progress.next.title}.` : ''}
          </Typography>
          <LinearProgress
            variant="determinate"
            value={percent}
            aria-label="First-run guide progress"
            sx={{ height: 6, borderRadius: 3, maxWidth: 360 }}
          />
        </Box>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button color="inherit" onClick={guide.dismiss} aria-label="Hide the first-run guide">
            Hide
          </Button>
          <Button variant="contained" onClick={guide.open}>
            {progress.done === 0 ? 'Start the guide' : 'Continue the guide'}
          </Button>
        </Box>
      </CardContent>
    </Card>
  );
};
