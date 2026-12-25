// PortHistoryTable
// Displays the most recent port-change events for a switch.
// Polls GET /switches/{id}/port-history?limit=N every 30 seconds.

import React, { useCallback } from 'react';
import { Box, Paper, Typography } from '@mui/material';
import { DataGrid, type GridColDef } from '@mui/x-data-grid';
import { switchPortHistoryApi } from '../services/api';
import { MONO_CLASS } from '../theme/tokens';
import { usePolling } from '../hooks/usePolling';
import { RelativeDate } from './RelativeDate';
import { EmptyState } from './EmptyState';
import type { PortHistoryRow } from '../types';

interface PortHistoryTableProps {
  switchId: number;
  limit?: number;
}

const PORT_HISTORY_COLUMNS: GridColDef<PortHistoryRow>[] = [
  {
    field: 'occurred_at',
    headerName: 'When',
    width: 160,
    renderCell: (params) => <RelativeDate value={params.value as string} />,
  },
  {
    field: 'mac_address',
    headerName: 'MAC Address',
    flex: 1,
    minWidth: 150,
    renderCell: (params) => (
      <Typography variant="mono">
        {params.value as string}
      </Typography>
    ),
  },
  {
    field: 'port',
    headerName: 'Port',
    width: 130,
    cellClassName: MONO_CLASS,
    valueGetter: (_value: unknown, row: PortHistoryRow) => row.port ?? '-',
  },
  {
    field: 'change_kind',
    headerName: 'Change',
    width: 130,
  },
];

export const PortHistoryTable: React.FC<PortHistoryTableProps> = ({
  switchId,
  limit = 200,
}) => {
  const fetchHistory = useCallback(
    () => switchPortHistoryApi.list(switchId, limit),
    [switchId, limit],
  );

  const { data, loading, error } = usePolling<PortHistoryRow[]>(fetchHistory, {
    interval: 30000,
  });

  if (error) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load port history"
        description={error.message}
      />
    );
  }

  const rows = data ?? [];

  return (
    <Box data-testid="port-history-table">
      <Paper sx={{ height: 340, width: '100%' }}>
        <DataGrid
          rows={rows}
          columns={PORT_HISTORY_COLUMNS}
          loading={loading}
          // PortHistoryRow does not have a numeric id field; device_id + occurred_at
          // together form a unique key for the visible window.
          getRowId={(row: PortHistoryRow) => `${row.device_id}-${row.occurred_at}`}
          slots={{
            noRowsOverlay: () => (
              <EmptyState
                title="No port history"
                description="Port change events will appear here after the next scan."
              />
            ),
          }}
          initialState={{
            sorting: {
              sortModel: [{ field: 'occurred_at', sort: 'desc' }],
            },
            pagination: {
              paginationModel: { pageSize: 25 },
            },
          }}
          pageSizeOptions={[10, 25, 50]}
        />
      </Paper>
    </Box>
  );
};
