// Neighbors Page: LLDP/CDP topology discovered per switch
// Optional ?switch_id=N hash query param pre-filters results.

import React, { useCallback, useEffect, useState, useMemo } from 'react';
import {
  Box,
  Button,
  Chip,
  MenuItem,
  Paper,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import { Refresh as RefreshIcon, FilterList as FilterListIcon } from '@mui/icons-material';
import { DataGrid, type GridColDef, GridToolbar } from '@mui/x-data-grid';
import { neighborApi, switchApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { usePermissions } from '../hooks/usePermissions';
import { useStartScanAction } from '../hooks/useScanAction';
import type { Neighbor, Switch } from '../types';
import { formatDistanceToNow } from 'date-fns';
import { EmptyState } from '../components/EmptyState';
import { TruncatedCell } from '../components/TruncatedCell';
import { MONO_CLASS } from '../theme/tokens';

// Parse switch_id from hash query string e.g. '#/neighbors?switch_id=42'.
function parseSwitchIdFromHash(): number | null {
  const hash = window.location.hash;
  const qIndex = hash.indexOf('?');
  if (qIndex === -1) return null;
  const qs = hash.slice(qIndex + 1);
  const params = new URLSearchParams(qs);
  const raw = params.get('switch_id');
  if (!raw) return null;
  const parsed = parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

export const Neighbors: React.FC = () => {
  const { can } = usePermissions();
  // "Start Scan" for the empty state (undefined without scan:trigger).
  const scanAction = useStartScanAction();
  // Read switch_id from hash query string on mount and on hashchange.
  const [switchIdFromHash, setSwitchIdFromHash] = useState<number | null>(() =>
    parseSwitchIdFromHash()
  );

  useEffect(() => {
    const onHashChange = () => setSwitchIdFromHash(parseSwitchIdFromHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const clearHashFilter = useCallback(() => {
    window.location.hash = '#/neighbors';
    setSwitchIdFromHash(null);
  }, []);

  const [searchQuery, setSearchQuery] = useState('');
  // The dropdown filter state is separate; if switch_id came from the hash we
  // pre-select it in the dropdown so the user can see / change it easily.
  const [switchFilter, setSwitchFilter] = useState<number | 'all'>(() => {
    const fromHash = parseSwitchIdFromHash();
    return fromHash != null ? fromHash : 'all';
  });

  // Keep dropdown in sync when switchIdFromHash changes (e.g. hash updated externally).
  useEffect(() => {
    if (switchIdFromHash != null) {
      setSwitchFilter(switchIdFromHash);
    }
  }, [switchIdFromHash]);

  // Pass switch_id to API when set via hash param to pre-filter on the server side.
  const fetchNeighbors = useCallback(
    () => neighborApi.getAll(switchIdFromHash ?? undefined),
    [switchIdFromHash]
  );

  const {
    data: neighbors,
    loading,
    error,
    refetch,
  } = usePolling<Neighbor[]>(fetchNeighbors, {
    interval: 10000,
    enabled: true,
  });

  const { data: switches } = usePolling<Switch[]>(switchApi.getAll, {
    interval: 30000,
    enabled: true,
  });

  const switchName = (id: number): string => {
    const sw = switches?.find((s) => s.id === id);
    return sw ? sw.name : `Switch #${id}`;
  };

  // Derive the display name for the hash filter chip.
  const hashFilterName = useMemo(() => {
    if (switchIdFromHash == null) return null;
    return switches ? switchName(switchIdFromHash) : `Switch #${switchIdFromHash}`;
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [switches, switchIdFromHash]);

  const columns: GridColDef<Neighbor>[] = [
    {
      field: 'switch_id',
      headerName: 'Switch',
      width: 180,
      filterable: true,
      renderCell: (params) => (
        <Chip label={switchName(params.value)} size="small" />
      ),
    },
    {
      field: 'local_port',
      headerName: 'Local Port',
      width: 140,
      filterable: true,
      cellClassName: MONO_CLASS,
    },
    {
      field: 'neighbor_device',
      headerName: 'Neighbor Device',
      flex: 1.5,
      minWidth: 160,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      field: 'neighbor_port',
      headerName: 'Neighbor Port',
      width: 140,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} mono />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      field: 'neighbor_ip',
      headerName: 'Neighbor IP',
      width: 140,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} mono />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      field: 'neighbor_platform',
      headerName: 'Platform',
      flex: 1.5,
      minWidth: 160,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      // LLDP-MED software revision, else the version parsed from the LLDP
      // system description. Empty when the switch does not report it.
      field: 'neighbor_software_version',
      headerName: 'Software',
      width: 150,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      field: 'neighbor_capabilities',
      headerName: 'Capabilities',
      width: 150,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      field: 'last_seen',
      headerName: 'Last Seen',
      width: 180,
      renderCell: (params) => {
        try {
          return formatDistanceToNow(new Date(params.value), {
            addSuffix: true,
          });
        } catch {
          return params.value;
        }
      },
    },
    {
      field: 'discovered_at',
      headerName: 'Discovered',
      width: 180,
      renderCell: (params) => {
        try {
          return formatDistanceToNow(new Date(params.value), {
            addSuffix: true,
          });
        } catch {
          return params.value;
        }
      },
    },
  ];

  const filteredNeighbors = useMemo(() => {
    if (!neighbors) return [];
    let result = neighbors;

    if (switchFilter !== 'all') {
      result = result.filter((n) => n.switch_id === switchFilter);
    }

    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      result = result.filter(
        (n) =>
          n.local_port.toLowerCase().includes(query) ||
          n.neighbor_device?.toLowerCase().includes(query) ||
          n.neighbor_port?.toLowerCase().includes(query) ||
          n.neighbor_ip?.toLowerCase().includes(query) ||
          n.neighbor_platform?.toLowerCase().includes(query) ||
          n.neighbor_software_version?.toLowerCase().includes(query)
      );
    }

    return result;
  }, [neighbors, searchQuery, switchFilter]);

  if (error) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load neighbors"
        description={error.message}
        onRetry={() => refetch()}
      />
    );
  }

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
          Neighbors
        </Typography>
        <Tooltip title="Refresh the neighbors list">
          <span>
            <Button
              variant="contained"
              startIcon={<RefreshIcon />}
              onClick={() => refetch()}
              disabled={loading}
            >
              Refresh
            </Button>
          </span>
        </Tooltip>
      </Box>
      {/* Switch filter chip shown when navigated from SwitchDetail */}
      {switchIdFromHash != null && (
        <Box data-testid="switch-filter-banner" sx={{
          mb: 2
        }}>
          <Chip
            icon={<FilterListIcon />}
            label={
              hashFilterName
                ? `Filtered by switch: ${hashFilterName}`
                : `Filtered by switch: #${switchIdFromHash}`
            }
            onDelete={clearHashFilter}
            color="primary"
            variant="outlined"
            aria-label="Remove switch filter"
          />
        </Box>
      )}
      <Paper sx={{ mb: 2, p: 2 }}>
        <Box
          sx={{
            display: "flex",
            gap: 2,
            alignItems: "center",
            flexWrap: "wrap"
          }}>
          <TextField
            sx={{ flex: 1, minWidth: 240 }}
            variant="outlined"
            placeholder="Search by port, device, IP, or platform..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <TextField
            select
            label="Switch"
            sx={{ minWidth: 200 }}
            value={switchFilter}
            onChange={(e) =>
              setSwitchFilter(
                e.target.value === 'all' ? 'all' : Number(e.target.value)
              )
            }
          >
            <MenuItem value="all">All switches</MenuItem>
            {(switches || []).map((sw) => (
              <MenuItem key={sw.id} value={sw.id}>
                {sw.name}
              </MenuItem>
            ))}
          </TextField>
        </Box>
      </Paper>
      {/* When the list is empty and not loading, render the EmptyState in
          place of the grid: an empty role="grid" with only a no-rows overlay
          has no row children and fails the axe aria-required-children rule. */}
      {filteredNeighbors.length === 0 && !loading ? (
        <Paper sx={{ width: '100%' }}>
          {(neighbors?.length ?? 0) > 0 ? (
            <EmptyState
              drawing="search"
              title="No neighbors match your filters"
              description="Change the search or the switch filter to see more neighbors."
            />
          ) : (
            <EmptyState
              drawing="neighbors"
              title="No neighbors discovered"
              description={
                can('scan:trigger')
                  ? 'Run a scan to discover LLDP/CDP neighbors on your network.'
                  : 'LLDP/CDP neighbors appear here after the next scan.'
              }
              action={scanAction}
            />
          )}
        </Paper>
      ) : (
      <Paper sx={{ height: 600, width: '100%' }}>
        <DataGrid
          rows={filteredNeighbors}
          columns={columns}
          loading={loading}
          disableRowSelectionOnClick
          slots={{
            toolbar: GridToolbar,
          }}
          slotProps={{
            toolbar: {
              showQuickFilter: true,
              quickFilterProps: { debounceMs: 500 },
            },
          }}
          initialState={{
            pagination: {
              paginationModel: { pageSize: 25 },
            },
            sorting: {
              sortModel: [{ field: 'last_seen', sort: 'desc' }],
            },
          }}
          pageSizeOptions={[10, 25, 50, 100]}
        />
      </Paper>
      )}
    </Box>
  );
};
