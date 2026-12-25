// AiCachePanel
//
// Admin-only Card that shows live stats from the AI provider response cache.
// Polls GET /admin/ai-cache/stats every 15 seconds via usePolling.
// Shows hits, misses, hit-rate percent, current size vs capacity, and TTL.
// Provides a manual Refresh button that calls refetch and shows a toast.

import React from 'react';
import {
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Grid,
  Tooltip,
  Typography,
} from '@mui/material';
import { Refresh as RefreshIcon } from '@mui/icons-material';
import { aiCacheApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { useToast } from '../hooks/useToast';
import type { AiCacheStats } from '../types';

// Format ttl_seconds into a human-readable window string.
function formatTtl(seconds: number): string {
  if (seconds < 60) return `${seconds} second window`;
  const minutes = Math.round(seconds / 60);
  return `${minutes} minute window`;
}

// Calculate hit-rate percent; returns null when no requests have been made.
function hitRate(hits: number, misses: number): number | null {
  const total = hits + misses;
  if (total === 0) return null;
  return Math.round((hits / total) * 100);
}

interface StatCellProps {
  label: string;
  value: React.ReactNode;
}

const StatCell: React.FC<StatCellProps> = ({ label, value }) => (
  <Card variant="outlined" sx={{ height: '100%' }}>
    <CardContent sx={{ pb: '16px !important' }}>
      <Typography
        variant="caption"
        gutterBottom
        sx={{
          color: "text.secondary",
          display: "block"
        }}>
        {label}
      </Typography>
      <Typography
        variant="h6"
        component="div"
        data-testid={`stat-${label.toLowerCase().replace(/\s+/g, '-')}`}
        sx={{ fontVariantNumeric: 'tabular-nums' }}
      >
        {value}
      </Typography>
    </CardContent>
  </Card>
);

export const AiCachePanel: React.FC = () => {
  const pushToast = useToast();

  const { data: stats, loading, error, refetch } = usePolling<AiCacheStats>(
    aiCacheApi.stats,
    { interval: 15000, enabled: true },
  );

  const handleRefresh = async () => {
    await refetch();
    pushToast('AI cache stats refreshed.', 'success');
  };

  const rate = stats ? hitRate(stats.hits, stats.misses) : null;
  const isDisabled = stats
    ? stats.size === 0 && stats.hits === 0 && stats.misses === 0
    : false;

  return (
    <Card variant="outlined" data-testid="ai-cache-panel">
      <CardContent>
        <Box
          sx={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            mb: 2
          }}>
          <Typography variant="subtitle2">
            AI provider response cache
          </Typography>
          <Tooltip title="Refresh cache stats">
            <span>
              <Button
                variant="outlined"
                size="small"
                startIcon={loading ? <CircularProgress size={14} /> : <RefreshIcon />}
                onClick={handleRefresh}
                disabled={loading}
                data-testid="ai-cache-refresh-btn"
                aria-label="refresh AI cache stats"
              >
                Refresh
              </Button>
            </span>
          </Tooltip>
        </Box>

        {error && (
          <Typography color="error" variant="body2" data-testid="ai-cache-error">
            Failed to load cache stats: {error.message}
          </Typography>
        )}

        {isDisabled && !error && (
          <Typography
            variant="body2"
            data-testid="ai-cache-disabled-note"
            sx={{
              color: "text.secondary",
              mb: 1
            }}>
            Cache appears to be disabled or no requests have been made yet.
          </Typography>
        )}

        <Grid container spacing={2}>
          <Grid size={{ xs: 12, sm: 6, md: 4 }}>
            <StatCell label="Hits" value={stats?.hits ?? (loading ? '...' : '-')} />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 4 }}>
            <StatCell label="Misses" value={stats?.misses ?? (loading ? '...' : '-')} />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 4 }}>
            <StatCell
              label="Hit rate"
              value={
                rate !== null
                  ? `${rate}%`
                  : loading
                  ? '...'
                  : '-'
              }
            />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 4 }}>
            <StatCell
              label="Size / capacity"
              value={
                stats
                  ? `${stats.size} / ${stats.capacity}`
                  : loading
                  ? '...'
                  : '-'
              }
            />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 4 }}>
            <StatCell
              label="TTL"
              value={
                stats
                  ? formatTtl(stats.ttl_seconds)
                  : loading
                  ? '...'
                  : '-'
              }
            />
          </Grid>
        </Grid>
      </CardContent>
    </Card>
  );
};
