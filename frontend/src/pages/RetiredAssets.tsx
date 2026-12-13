// RetiredAssets.tsx
//
// Admin-only page showing retired switches and devices.
// Each row has an Unretire button that calls the relevant POST endpoint
// and removes the row from local state on success.
//
// Endpoint contracts (read-only):
//   GET  /admin/retired-assets   -> RetiredAsset[]
//   POST /switches/{id}/unretire -> 200
//   POST /devices/{id}/unretire  -> 200

import React, { useCallback, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Paper,
  Snackbar,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Restore as RestoreIcon,
  ArchiveOutlined as ArchiveIcon,
} from '@mui/icons-material';
import { retiredAssetsApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import type { RetiredAsset } from '../types';

/** Format an ISO timestamp as a human-readable local date+time string. */
function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '-';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

interface SnackbarState {
  open: boolean;
  message: string;
  severity: 'success' | 'error';
}

const EMPTY_SNACKBAR: SnackbarState = {
  open: false,
  message: '',
  severity: 'success',
};

const RETIREMENT_TOOLTIP =
  'Retirement excludes the row from active counts on Statistics/Dashboard but preserves history. ' +
  'Unretiring restores the row to active state.';

const RetiredAssetsPage: React.FC = () => {
  const {
    data: assets,
    loading,
    error,
    refetch,
  } = usePolling<RetiredAsset[]>(() => retiredAssetsApi.list(), {
    interval: 0,
  });

  // Local override list - rows removed here are hidden immediately after
  // a successful unretire call without waiting for the next poll.
  const [removed, setRemoved] = useState<Set<string>>(new Set());
  const [actionLoading, setActionLoading] = useState<Set<string>>(new Set());
  const [snackbar, setSnackbar] = useState<SnackbarState>(EMPTY_SNACKBAR);

  const handleUnretire = useCallback(
    async (asset: RetiredAsset) => {
      const key = `${asset.kind}:${asset.id}`;
      setActionLoading((prev) => new Set(prev).add(key));
      try {
        if (asset.kind === 'switch') {
          await retiredAssetsApi.unretireSwitch(asset.id);
        } else {
          await retiredAssetsApi.unretireDevice(asset.id);
        }
        setRemoved((prev) => new Set(prev).add(key));
        setSnackbar({
          open: true,
          message: `${asset.kind === 'switch' ? 'Switch' : 'Device'} "${asset.name || asset.mac_address || asset.id}" restored to active.`,
          severity: 'success',
        });
      } catch (err) {
        const message =
          err instanceof Error ? err.message : 'Unretire failed. Please try again.';
        setSnackbar({ open: true, message, severity: 'error' });
      } finally {
        setActionLoading((prev) => {
          const next = new Set(prev);
          next.delete(key);
          return next;
        });
      }
    },
    []
  );

  const visibleAssets = (assets ?? []).filter(
    (a) => !removed.has(`${a.kind}:${a.id}`)
  );

  const switches = visibleAssets.filter((a) => a.kind === 'switch');
  const devices = visibleAssets.filter((a) => a.kind === 'device');
  const isEmpty = switches.length === 0 && devices.length === 0 && !loading;

  const renderTable = (
    rows: RetiredAsset[],
    title: string,
    labelCol: string
  ) => (
    <Box
      sx={{
        flex: 1,
        minWidth: 0
      }}>
      <Typography variant="h6" gutterBottom>
        {title}
        <Chip
          label={rows.length}
          size="small"
          sx={{ ml: 1, verticalAlign: 'middle' }}
        />
      </Typography>
      <TableContainer component={Paper} variant="outlined">
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>{labelCol}</TableCell>
              <TableCell>IP Address</TableCell>
              <TableCell>Retired At</TableCell>
              <TableCell>Last Seen</TableCell>
              <TableCell align="right">Action</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {rows.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} sx={{ textAlign: 'center', color: 'text.secondary', py: 3 }}>
                  No retired {title.toLowerCase()}.
                </TableCell>
              </TableRow>
            ) : (
              rows.map((asset) => {
                const key = `${asset.kind}:${asset.id}`;
                const busy = actionLoading.has(key);
                const label =
                  asset.kind === 'switch'
                    ? asset.name || asset.ip_address || String(asset.id)
                    : asset.mac_address || asset.ip_address || String(asset.id);
                return (
                  <TableRow key={key} hover>
                    <TableCell>
                      <Typography variant="body2" sx={{
                        fontWeight: 500
                      }}>
                        {label}
                      </Typography>
                      {asset.kind === 'device' && asset.name && (
                        <Typography variant="caption" sx={{
                          color: "text.secondary"
                        }}>
                          {asset.name}
                        </Typography>
                      )}
                    </TableCell>
                    <TableCell>{asset.ip_address ?? '-'}</TableCell>
                    <TableCell>{fmtDate(asset.retired_at)}</TableCell>
                    <TableCell>{fmtDate(asset.last_seen)}</TableCell>
                    <TableCell align="right">
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={busy ? <CircularProgress size={14} /> : <RestoreIcon />}
                        disabled={busy}
                        onClick={() => handleUnretire(asset)}
                        aria-label={`Unretire ${label}`}
                      >
                        Unretire
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
      </TableContainer>
    </Box>
  );

  return (
    <Box>
      {/* Page header */}
      <Stack
        direction="row"
        spacing={1}
        sx={{
          alignItems: "center",
          mb: 1
        }}>
        <ArchiveIcon color="action" />
        <Typography variant="h4" component="h1">
          Retired Assets
        </Typography>
        <Tooltip title={RETIREMENT_TOOLTIP} arrow>
          <Chip label="?" size="small" variant="outlined" sx={{ cursor: 'default' }} />
        </Tooltip>
      </Stack>
      <Typography
        variant="body2"
        sx={{
          color: "text.secondary",
          mb: 3
        }}>
        Retired rows are excluded from active counts on Statistics and Dashboard
        but their history is preserved. Unretiring a row restores it to active
        state immediately.
      </Typography>
      {/* Loading / error states */}
      {loading && (
        <Box
          sx={{
            display: "flex",
            justifyContent: "center",
            py: 6
          }}>
          <CircularProgress />
        </Box>
      )}
      {!loading && error && (
        <Alert
          severity="error"
          action={
            <Button size="small" onClick={refetch}>
              Retry
            </Button>
          }
          sx={{ mb: 3 }}
        >
          {error.message}
        </Alert>
      )}
      {/* Empty state */}
      {!loading && !error && isEmpty && (
        <Paper
          variant="outlined"
          sx={{ p: 4, textAlign: 'center', color: 'text.secondary' }}
          data-testid="empty-state"
        >
          <Typography>
            No retired assets. Use the Retire action on Switches / Devices pages
            to mark items as retired.
          </Typography>
        </Paper>
      )}
      {/* Tables side-by-side on desktop, stacked on mobile */}
      {!loading && !error && !isEmpty && (
        <Stack
          direction={{ xs: 'column', md: 'row' }}
          spacing={3}
          sx={{
            alignItems: "flex-start"
          }}
        >
          {renderTable(switches, 'Retired Switches', 'Name / IP')}
          {renderTable(devices, 'Retired Devices', 'MAC / Hostname')}
        </Stack>
      )}
      {/* Action feedback snackbar */}
      <Snackbar
        open={snackbar.open}
        autoHideDuration={5000}
        onClose={() => setSnackbar((s) => ({ ...s, open: false }))}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}
      >
        <Alert
          severity={snackbar.severity}
          onClose={() => setSnackbar((s) => ({ ...s, open: false }))}
          sx={{ width: '100%' }}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
};

export default RetiredAssetsPage;
