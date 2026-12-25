// DHCP Leases Page
//
// Displays DHCP lease snapshots fetched from Kea Control Agent via the backend.
// Endpoint: GET /dhcp/leases?mac=&ip=&source=kea
// Refresh:  POST /dhcp/leases/refresh (admin-only, CSRF)
//
// 503 path: when DHCP_KEA_URL is unset the backend returns 503. This page
// catches that and renders a configuration-needed Alert instead of crashing.

import React, { useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  Snackbar,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Refresh as RefreshIcon,
} from '@mui/icons-material';
import {
  DataGrid,
  type GridColDef,
} from '@mui/x-data-grid';
import { dhcpApi, ApiError } from '../services/api';
import { MONO_CLASS } from '../theme/tokens';
import { usePolling } from '../hooks/usePolling';
import type { DhcpLease } from '../types';

type SnackbarState = {
  open: boolean;
  message: string;
  severity: 'success' | 'error' | 'warning' | 'info';
};

const SNACKBAR_CLOSED: SnackbarState = {
  open: false,
  message: '',
  severity: 'info',
};

/** Map lease state value to MUI Chip color. */
function leaseStateColor(
  state: string
): 'success' | 'default' | 'warning' | 'info' {
  switch (state.toLowerCase()) {
    case 'active':
      return 'success';
    case 'expired':
      return 'default';
    case 'declined':
      return 'warning';
    case 'reserved':
      return 'info';
    default:
      return 'default';
  }
}

/** Format an ISO datetime string to a short locale string, or '-' if null. */
function formatDate(value: string | null): string {
  if (!value) return '-';
  try {
    return new Date(value).toLocaleString();
  } catch {
    return value;
  }
}

interface DhcpProps {
  /** Role of the current user - used to gate the Refresh button. */
  userRole?: string;
  /**
   * Optional pre-filter MAC address (set when navigating from Devices page
   * via the DHCP link icon on a device row).
   */
  initialMac?: string;
}

export const Dhcp: React.FC<DhcpProps> = ({ userRole, initialMac }) => {
  const [macFilter, setMacFilter] = useState(initialMac ?? '');
  const [ipFilter, setIpFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('kea');
  const [snackbar, setSnackbar] = useState<SnackbarState>(SNACKBAR_CLOSED);
  const [refreshing, setRefreshing] = useState(false);
  // When the backend returns 503, we surface a config-needed alert and stop.
  const [dhcpDisabled, setDhcpDisabled] = useState(false);

  const { data: leases, loading, error, refetch } = usePolling<DhcpLease[]>(
    () => dhcpApi.getLeases({
      mac: macFilter || undefined,
      ip: ipFilter || undefined,
      source: sourceFilter || undefined,
    }),
    { interval: 30000, enabled: true }
  );

  // Detect 503 from the polling error and set dhcpDisabled instead of
  // surfacing a generic error message.
  React.useEffect(() => {
    if (error instanceof ApiError && error.status === 503) {
      setDhcpDisabled(true);
    } else if (error) {
      setDhcpDisabled(false);
    }
  }, [error]);

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      const result = await dhcpApi.refresh();
      setSnackbar({
        open: true,
        message: `DHCP refresh complete: ${result.leases_fetched} leases fetched.`,
        severity: 'success',
      });
      refetch();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setSnackbar({
          open: true,
          message: 'You do not have permission to refresh DHCP leases (admin only).',
          severity: 'error',
        });
      } else if (err instanceof ApiError && err.status === 503) {
        setSnackbar({
          open: true,
          message: 'DHCP integration is not configured on this server.',
          severity: 'warning',
        });
      } else {
        setSnackbar({
          open: true,
          message: err instanceof Error ? err.message : 'DHCP refresh failed.',
          severity: 'error',
        });
      }
    } finally {
      setRefreshing(false);
    }
  };

  const columns: GridColDef<DhcpLease>[] = [
    { field: 'ip_address', headerName: 'IP Address', width: 140, filterable: true, cellClassName: MONO_CLASS },
    { field: 'mac_address', headerName: 'MAC Address', width: 160, filterable: true, cellClassName: MONO_CLASS },
    {
      field: 'hostname',
      headerName: 'Hostname',
      width: 180,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <span>{params.value as string}</span>
        ) : (
          <Typography color="textSecondary" variant="body2">-</Typography>
        ),
    },
    {
      field: 'state',
      headerName: 'State',
      width: 110,
      filterable: true,
      renderCell: (params) => (
        <Chip
          label={params.value as string}
          color={leaseStateColor(params.value as string)}
          size="small"
        />
      ),
    },
    {
      field: 'expires_at',
      headerName: 'Expires At',
      width: 180,
      renderCell: (params) => formatDate(params.value as string | null),
    },
    {
      field: 'fetched_at',
      headerName: 'Fetched At',
      width: 180,
      renderCell: (params) => formatDate(params.value as string | null),
    },
    { field: 'source', headerName: 'Source', width: 90 },
  ];

  // Apply client-side filter for immediate feedback while the polling
  // request is in-flight (server-side filter params are passed on refetch).
  const filteredLeases = useMemo(() => {
    if (!leases) return [];
    return leases;
  }, [leases]);

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 3
        }}>
        <Typography variant="h4" component="h1">
          DHCP Leases
        </Typography>
        <Tooltip
          title={
            userRole !== 'admin'
              ? 'Admin role required to refresh DHCP leases'
              : 'Fetch fresh leases from the Kea Control Agent'
          }
        >
          <span>
            <Button
              variant="contained"
              startIcon={<RefreshIcon />}
              onClick={handleRefresh}
              disabled={refreshing || userRole !== 'admin'}
              aria-label="Refresh from Kea"
            >
              {refreshing ? 'Refreshing...' : 'Refresh from Kea'}
            </Button>
          </span>
        </Tooltip>
      </Box>
      {/* 503 - DHCP not configured */}
      {dhcpDisabled && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          DHCP integration not configured. Set <code>DHCP_KEA_URL</code> in
          your <code>.env</code> (see docs/deployment.md).
        </Alert>
      )}
      {/* Generic fetch error (non-503) */}
      {error && !dhcpDisabled && (
        <Alert severity="error" sx={{ mb: 2 }}>
          Failed to load DHCP leases: {error.message}
        </Alert>
      )}
      {/* Filter controls */}
      <Box
        sx={{
          display: "flex",
          gap: 2,
          mb: 2,
          flexWrap: "wrap"
        }}>
        <TextField
          label="MAC filter (partial)"
          size="small"
          value={macFilter}
          onChange={(e) => setMacFilter(e.target.value)}
          onBlur={() => refetch()}
          onKeyDown={(e) => e.key === 'Enter' && refetch()}
          sx={{ minWidth: 200 }}
          placeholder="e.g. aa:bb:cc"
        />
        <TextField
          label="IP filter (partial)"
          size="small"
          value={ipFilter}
          onChange={(e) => setIpFilter(e.target.value)}
          onBlur={() => refetch()}
          onKeyDown={(e) => e.key === 'Enter' && refetch()}
          sx={{ minWidth: 180 }}
          placeholder="e.g. 10.0.0"
        />
        <FormControl size="small" sx={{ minWidth: 130 }}>
          <InputLabel id="dhcp-source-label">Source</InputLabel>
          <Select
            labelId="dhcp-source-label"
            value={sourceFilter}
            label="Source"
            onChange={(e) => {
              setSourceFilter(e.target.value);
            }}
            onClose={() => refetch()}
          >
            <MenuItem value="kea">kea</MenuItem>
            <MenuItem value="">All</MenuItem>
          </Select>
        </FormControl>
        <Button
          variant="outlined"
          size="small"
          onClick={() => refetch()}
          disabled={loading}
        >
          Apply filters
        </Button>
      </Box>
      {/* S10 followup: grid stretches to fill the viewport (capped to a sane
          minimum so the page still works on short windows). */}
      <Box sx={{ height: 'calc(100vh - 260px)', minHeight: 480, width: '100%' }}>
        <DataGrid
          rows={filteredLeases}
          columns={columns}
          loading={loading && !dhcpDisabled}
          initialState={{
            pagination: { paginationModel: { pageSize: 25 } },
            sorting: { sortModel: [{ field: 'ip_address', sort: 'asc' }] },
          }}
          pageSizeOptions={[10, 25, 50, 100]}
          disableRowSelectionOnClick
        />
      </Box>
      <Snackbar
        open={snackbar.open}
        autoHideDuration={6000}
        onClose={() => setSnackbar(SNACKBAR_CLOSED)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert
          onClose={() => setSnackbar(SNACKBAR_CLOSED)}
          severity={snackbar.severity}
          sx={{ width: '100%' }}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
};
