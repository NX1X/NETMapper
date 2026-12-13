// Per-switch reachability health panel.
//
// Renders below the main switch detail body. Polls
// /switches/{id}/health every 30 s. Shows:
//   - status chip (uses the switch's persisted status)
//   - last-seen timestamp
//   - probes in the last hour
//   - packet-loss percentage
//   - average latency
//
// Zero-probes state shows a note pointing the operator at
// NETMAPPER_REACHABILITY_ENABLED.

import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Card,
  CardContent,
  LinearProgress,
  Stack,
  Typography,
} from '@mui/material';
import { switchApi, type SwitchHealth } from '../services/api';
import { StatusChip } from './StatusChip';
import type { EntityStatus } from '../types';
import { formatDistanceToNow } from 'date-fns';

const POLL_MS = 30_000;

interface SwitchHealthPanelProps {
  switchId: number;
  /** Status pulled from the parent Switch row (avoids a second fetch). */
  status?: EntityStatus | null;
  /** Optional error-tooltip source (e.g. Switch.last_scan_error). */
  errorTooltip?: string | null;
}

const StatCell: React.FC<{ label: string; value: React.ReactNode }> = ({
  label,
  value,
}) => (
  <Box sx={{ minWidth: 120 }}>
    <Typography
      variant="caption"
      sx={{
        color: "text.secondary",
        display: "block"
      }}>
      {label}
    </Typography>
    <Typography variant="h6" sx={{ fontVariantNumeric: 'tabular-nums' }}>
      {value}
    </Typography>
  </Box>
);

export const SwitchHealthPanel: React.FC<SwitchHealthPanelProps> = ({
  switchId,
  status,
  errorTooltip,
}) => {
  const [health, setHealth] = useState<SwitchHealth | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const h = await switchApi.getHealth(switchId, 60);
      setHealth(h);
      setError(null);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to load health.';
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, [switchId]);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  if (loading && health === null) {
    return (
      <Card variant="outlined" sx={{ mb: 2 }} data-testid="switch-health-loading">
        <CardContent>
          <LinearProgress />
        </CardContent>
      </Card>
    );
  }

  return (
    <Card variant="outlined" sx={{ mb: 2 }} data-testid="switch-health-panel">
      <CardContent>
        <Stack
          direction={{ xs: 'column', sm: 'row' }}
          spacing={2}
          sx={{
            alignItems: { xs: 'flex-start', sm: 'center' },
            justifyContent: "space-between",
            mb: 2
          }}>
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 2
            }}>
            <Typography variant="h6">Reachability</Typography>
            <StatusChip status={status} tooltip={errorTooltip ?? undefined} />
          </Box>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>
            Last hour - polled every 30 s
          </Typography>
        </Stack>

        {error && (
          <Alert severity="warning" sx={{ mb: 2 }}>
            {error}
          </Alert>
        )}

        {health && health.probes_count === 0 && !error && (
          <Alert severity="info" sx={{ mb: 2 }}>
            No probes recorded in the last hour. Enable the TCP-probe
            scheduler on this deployment by setting{' '}
            <code>NETMAPPER_REACHABILITY_ENABLED=true</code> and restarting
            the backend. Until then this panel shows the last known scan
            outcome only.
          </Alert>
        )}

        {health && (
          <Stack
            direction="row"
            spacing={4}
            useFlexGap
            data-testid="switch-health-stats"
            sx={{
              flexWrap: "wrap"
            }}
          >
            <StatCell
              label="Probes (last hour)"
              value={
                <span data-testid="health-probes-count">
                  {health.probes_count}
                </span>
              }
            />
            <StatCell
              label="Packet loss"
              value={
                <span data-testid="health-packet-loss">
                  {health.probes_count > 0
                    ? `${health.packet_loss_pct.toFixed(1)}%`
                    : '-'}
                </span>
              }
            />
            <StatCell
              label="Avg latency"
              value={
                <span data-testid="health-avg-latency">
                  {health.avg_latency_ms != null
                    ? `${health.avg_latency_ms.toFixed(1)} ms`
                    : '-'}
                </span>
              }
            />
            <StatCell
              label="Last probe"
              value={
                <span data-testid="health-last-probe">
                  {health.last_probe_at
                    ? formatDistanceToNow(new Date(health.last_probe_at), {
                        addSuffix: true,
                      })
                    : '-'}
                </span>
              }
            />
            <StatCell
              label="Last probe outcome"
              value={
                <span data-testid="health-last-probe-ok">
                  {health.last_probe_ok === null
                    ? '-'
                    : health.last_probe_ok
                    ? 'OK'
                    : 'Failed'}
                </span>
              }
            />
          </Stack>
        )}
      </CardContent>
    </Card>
  );
};
