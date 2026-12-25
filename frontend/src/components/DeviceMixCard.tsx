// Dashboard device-mix aggregate card.
//
// Reads /stats/inventory (already computed backend-side), renders the
// os_families breakdown as clickable chips. Clicking a chip navigates
// to '#/devices?os_family=X' which the Devices page consumes to
// pre-populate its search box (see parseOsFamilyFromHash in Devices.tsx).

import React, { useCallback, useEffect, useState } from 'react';
import {
  Box,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Skeleton,
  Stack,
  Typography,
} from '@mui/material';
import { statsApi } from '../services/api';
import { usePermissions } from '../hooks/usePermissions';
import type { StatsInventory } from '../types';

interface DeviceMixCardProps {
  /** Optional callback so the parent can navigate; defaults to hash mutation. */
  onNavigate?: (page: string, params?: Record<string, string>) => void;
}

// Colour + label lookup, mirrors the Devices grid OS_FAMILY_LABEL.
const FAMILY_META: Record<
  string,
  { label: string; color: 'primary' | 'secondary' | 'success' | 'info' | 'warning' | 'default' }
> = {
  windows: { label: 'Windows', color: 'info' },
  macos: { label: 'macOS', color: 'secondary' },
  linux: { label: 'Linux', color: 'success' },
  ios: { label: 'iOS', color: 'secondary' },
  android: { label: 'Android', color: 'warning' },
  embedded: { label: 'Embedded', color: 'default' },
  unknown: { label: 'Unknown', color: 'default' },
};

export const DeviceMixCard: React.FC<DeviceMixCardProps> = ({ onNavigate }) => {
  const [stats, setStats] = useState<StatsInventory | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const { can } = usePermissions();

  const load = useCallback(async () => {
    try {
      const inv = await statsApi.inventory(14);
      setStats(inv);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load device mix.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleFamilyClick = (family: string) => {
    // Prefer the parent's onNavigate (integrates with the SPA router).
    // Fallback: mutate the hash directly (works even outside App.tsx).
    if (onNavigate) {
      onNavigate('devices', { os_family: family });
    } else {
      window.location.hash = `#/devices?os_family=${encodeURIComponent(family)}`;
    }
  };

  const total = stats?.os_families.reduce((s, f) => s + f.count, 0) ?? 0;

  return (
    <Card variant="outlined" data-testid="device-mix-card">
      <CardContent>
        <Stack
          direction="row"
          sx={{
            alignItems: "center",
            justifyContent: "space-between",
            mb: 1.5
          }}>
          <Typography variant="h6">Device mix</Typography>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>
            {total > 0
              ? `Grouped by OS family, ${total} classified device${total === 1 ? '' : 's'}`
              : 'No classified devices yet'}
          </Typography>
        </Stack>

        {loading && !stats && (
          <Stack direction="row" spacing={1}>
            <Skeleton variant="rounded" width={90} height={28} />
            <Skeleton variant="rounded" width={90} height={28} />
            <Skeleton variant="rounded" width={90} height={28} />
          </Stack>
        )}

        {error && (
          <Typography variant="body2" color="error">
            {error}
          </Typography>
        )}

        {stats && stats.os_families.length === 0 && !loading && (
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            {can('scan:trigger')
              ? 'No device has been classified yet. Run a scan and the classifier will populate this card on the next refresh.'
              : 'No device has been classified yet. This card fills in after the next scan.'}
          </Typography>
        )}

        {stats && stats.os_families.length > 0 && (
          <Stack
            direction="row"
            spacing={1}
            useFlexGap
            data-testid="device-mix-chips"
            sx={{
              flexWrap: "wrap"
            }}
          >
            {stats.os_families.map((row) => {
              const meta = FAMILY_META[row.os_family.toLowerCase()] ?? {
                label: row.os_family,
                color: 'default' as const,
              };
              return (
                <Chip
                  key={row.os_family}
                  label={`${meta.label} - ${row.count}`}
                  color={meta.color}
                  onClick={() => handleFamilyClick(row.os_family.toLowerCase())}
                  clickable
                  data-testid={`device-mix-chip-${row.os_family.toLowerCase()}`}
                  sx={{ fontWeight: 500 }}
                />
              );
            })}
          </Stack>
        )}

        {loading && stats && (
          <Box sx={{ mt: 1, display: 'inline-flex', alignItems: 'center', gap: 1 }}>
            <CircularProgress size={12} />
            <Typography variant="caption" sx={{
              color: "text.secondary"
            }}>
              Refreshing...
            </Typography>
          </Box>
        )}
      </CardContent>
    </Card>
  );
};
