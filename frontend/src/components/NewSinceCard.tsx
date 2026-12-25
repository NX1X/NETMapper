// "New since your last visit" summary for the Dashboard.
//
// Counts come from POST /me/visit (see useLastVisit). A null count means the
// user may not read that kind of object, so it is not shown. Each count
// links to a filtered list. "Mark all as seen" moves the baseline to now.

import React, { useState } from 'react';
import { Box, Button, Link, Paper, Stack, Typography } from '@mui/material';
import { DoneAll as SeenIcon } from '@mui/icons-material';
import { useLastVisit } from '../hooks/useLastVisit';
import { RelativeDate } from './RelativeDate';

interface Item {
  key: string;
  count: number | null;
  one: string;
  many: string;
  href: string;
}

export const NewSinceCard: React.FC = () => {
  const { summary, previousVisitAt, markAllSeen } = useLastVisit();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  // Nothing to compare with yet (first visit, or no answer from the server).
  if (!summary || previousVisitAt === null || !summary.since) return null;

  const items: Item[] = [
    { key: 'devices', count: summary.devices_new, one: 'new device', many: 'new devices', href: '#/devices?new=1' },
    { key: 'alerts', count: summary.alerts_new, one: 'new alert', many: 'new alerts', href: '#/alerts?new=1' },
    { key: 'resolved', count: summary.alerts_resolved, one: 'resolved alert', many: 'resolved alerts', href: '#/alerts?resolved=1' },
    { key: 'switches', count: summary.switches_changed, one: 'switch changed state', many: 'switches changed state', href: '#/switches' },
    { key: 'scans', count: summary.scans_finished, one: 'finished scan', many: 'finished scans', href: '#/scan-diff' },
  ];
  const shown = items.filter((i) => i.count !== null && i.count > 0);

  const onMarkSeen = async () => {
    setBusy(true);
    setFailed(false);
    try {
      await markAllSeen();
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Paper
      variant="outlined"
      sx={{ p: 2, mb: 3 }}
      data-testid="new-since-card"
      aria-labelledby="new-since-title"
    >
      <Box
        sx={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 1,
        }}
      >
        <Typography variant="subtitle1" component="h2" id="new-since-title" sx={{ fontWeight: 600 }}>
          New since your last visit{' '}
          <Typography component="span" variant="body2" sx={{ color: 'text.secondary' }}>
            (<RelativeDate value={summary.since} />)
          </Typography>
        </Typography>
        {shown.length > 0 && (
          <Button
            size="small"
            variant="outlined"
            startIcon={<SeenIcon />}
            onClick={onMarkSeen}
            disabled={busy}
          >
            Mark all as seen
          </Button>
        )}
      </Box>
      {shown.length === 0 ? (
        <Typography variant="body2" sx={{ color: 'text.secondary', mt: 1 }}>
          Nothing new since your last visit.
        </Typography>
      ) : (
        <Stack direction="row" spacing={3} useFlexGap sx={{ mt: 1, flexWrap: 'wrap' }}>
          {shown.map((i) => (
            <Link key={i.key} href={i.href} underline="hover" data-testid={`new-since-${i.key}`}>
              <strong>{i.count}</strong> {i.count === 1 ? i.one : i.many}
            </Link>
          ))}
        </Stack>
      )}
      {failed && (
        <Typography variant="body2" color="error" sx={{ mt: 1 }} role="alert">
          Could not mark everything as seen. Try again.
        </Typography>
      )}
    </Paper>
  );
};
