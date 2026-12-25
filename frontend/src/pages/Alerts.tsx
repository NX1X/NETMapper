// Alerts Page with Table, Severity Filtering, Acknowledge, Delete
// Delivery audit:
//   - "X deliveries" link per alert row -> side-drawer with delivery history

import React, { useState, useMemo, useCallback, useEffect } from 'react';
import {
  Box,
  Button,
  ButtonGroup,
  Chip,
  CircularProgress,
  Drawer,
  IconButton,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
  Alert,
  Tooltip,
  useMediaQuery,
  useTheme,
} from '@mui/material';
import {
  Refresh as RefreshIcon,
  Delete as DeleteIcon,
  CheckCircle as AckIcon,
  NotificationsActive as UnackIcon,
  Close as CloseIcon,
  History as HistoryIcon,
  HelpOutlined as WhyIcon,
  FilterList as FilterListIcon,
} from '@mui/icons-material';
import { DataGrid, type GridColDef, GridToolbar } from '@mui/x-data-grid';
import { alertApi, notificationChannelApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { usePermissions } from '../hooks/usePermissions';
import type { AppAlert, AlertDelivery, NotificationChannel } from '../types';
import { ALERT_SEVERITIES } from '../types';
import { format } from 'date-fns';
import { RelativeDate } from '../components/RelativeDate';
import { EmptyState } from '../components/EmptyState';
import { TruncatedCell } from '../components/TruncatedCell';
import { PageSettingsLink } from '../components/PageSettingsLink';
import { AlertWhyPanel } from '../components/AlertWhyPanel';
import { NewMark } from '../components/NewMark';
import { useLastVisit } from '../hooks/useLastVisit';
import { getHashParam } from '../utils/hashParams';
import { FeatureHint } from '../components/FeatureHint';
import { AlertCardList } from '../components/AlertCardList';
import { PrintButton } from '../components/print/PrintButton';
import { PrintTable } from '../components/print/PrintTable';
import { printDateTime, type PrintColumn } from '../components/print/printUtils';
import { alertObject, alertWhy, byNewest, severityLabel } from '../utils/alertText';
import { phoneTouchTarget } from '../theme/touch';

type SeverityFilter = 'all' | (typeof ALERT_SEVERITIES)[number];
type SinceFilter = 'new' | 'resolved' | null;

const parseSinceFilter = (): SinceFilter => {
  if (getHashParam('new')) return 'new';
  if (getHashParam('resolved')) return 'resolved';
  return null;
};

/** Maps known severity strings to MUI Chip color tokens (task 9). */
// eslint-disable-next-line react-refresh/only-export-components
export const SEVERITY_COLORS: Record<
  string,
  'info' | 'warning' | 'error' | 'default'
> = {
  info: 'info',
  warning: 'warning',
  critical: 'error',
  error: 'error',
};

const severityColor = (
  severity: string
): 'default' | 'info' | 'warning' | 'error' => {
  return SEVERITY_COLORS[severity] ?? 'default';
};

/** Maps delivery status strings to MUI Chip color tokens. */
const deliveryStatusColor = (
  status: string
): 'default' | 'success' | 'error' => {
  if (status === 'delivered') return 'success';
  if (status === 'failed') return 'error';
  return 'default';
};

// ---------------------------------------------------------------------------
// Delivery audit drawer
// ---------------------------------------------------------------------------

interface DeliveryDrawerProps {
  alertId: number | null;
  channels: NotificationChannel[];
  onClose: () => void;
}

const DeliveryDrawer: React.FC<DeliveryDrawerProps> = ({
  alertId,
  channels,
  onClose,
}) => {
  const [deliveries, setDeliveries] = useState<AlertDelivery[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fetchDeliveries = useCallback(async (id: number) => {
    setLoading(true);
    setError(null);
    try {
      const data = await alertApi.getDeliveries(id);
      setDeliveries(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load deliveries');
    } finally {
      setLoading(false);
    }
  }, []);

  // Fetch on alertId change
  React.useEffect(() => {
    if (alertId !== null) {
      fetchDeliveries(alertId);
    } else {
      setDeliveries([]);
      setError(null);
    }
  }, [alertId, fetchDeliveries]);

  const channelName = (id: number | null): string => {
    if (id === null) return '-';
    const ch = channels.find((c) => c.id === id);
    return ch ? ch.name : `Channel #${id}`;
  };

  return (
    <Drawer
      anchor="right"
      open={alertId !== null}
      onClose={onClose}
      slotProps={{
        paper: { sx: { width: { xs: '100%', sm: 560 }, p: 2 } }
      }}
    >
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h6">Delivery history</Typography>
        <Box
          sx={{
            display: "flex",
            gap: 1
          }}>
          <Tooltip title="Refresh deliveries">
            <span>
              <IconButton
                size="small"
                disabled={loading || alertId === null}
                onClick={() => alertId !== null && fetchDeliveries(alertId)}
              >
                <RefreshIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
          <IconButton size="small" onClick={onClose} aria-label="close drawer">
            <CloseIcon fontSize="small" />
          </IconButton>
        </Box>
      </Box>
      {loading && (
        <Box
          sx={{
            display: "flex",
            justifyContent: "center",
            py: 4
          }}>
          <CircularProgress size={32} />
        </Box>
      )}
      {!loading && error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}
      {!loading && !error && deliveries.length === 0 && (
        <Typography color="textSecondary" variant="body2">
          No delivery attempts recorded for this alert.
        </Typography>
      )}
      {!loading && !error && deliveries.length > 0 && (
        <Table size="small" aria-label="delivery history">
          <TableHead>
            <TableRow>
              <TableCell>Timestamp</TableCell>
              <TableCell>Channel</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Latency</TableCell>
              <TableCell>Error</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {deliveries.map((d) => (
              <TableRow key={d.id}>
                <TableCell sx={{ whiteSpace: 'nowrap' }}>
                  {format(new Date(d.attempted_at), 'yyyy-MM-dd HH:mm:ss')}
                </TableCell>
                <TableCell>{channelName(d.channel_id)}</TableCell>
                <TableCell>
                  <Chip
                    size="small"
                    label={d.status}
                    color={deliveryStatusColor(d.status)}
                  />
                </TableCell>
                <TableCell>
                  {d.latency_ms !== null ? `${d.latency_ms} ms` : '-'}
                </TableCell>
                <TableCell sx={{ maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  <Tooltip title={d.error_message || ''}>
                    <span>{d.error_message || '-'}</span>
                  </Tooltip>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Drawer>
  );
};

// ---------------------------------------------------------------------------
// Main component
// ---------------------------------------------------------------------------

export const Alerts: React.FC = () => {
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  // Delivery drawer state
  const [drawerAlertId, setDrawerAlertId] = useState<number | null>(null);
  // "Why" panel state
  const [whyAlert, setWhyAlert] = useState<AppAlert | null>(null);
  // "New since your last visit": ?new=1 or ?resolved=1 from the Dashboard.
  const { isNew } = useLastVisit();
  const [sinceFilter, setSinceFilter] = useState<SinceFilter>(parseSinceFilter);
  useEffect(() => {
    const onHashChange = () => setSinceFilter(parseSinceFilter());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);
  // Hide actions the user cannot run; the API still checks every request.
  const { can, isAdmin } = usePermissions();
  const canAck = can('alerts:acknowledge');
  const canDelete = can('alerts:write');

  const { data: alerts, loading, error, refetch } = usePolling<AppAlert[]>(
    alertApi.getAll,
    { interval: 10000, enabled: true }
  );

  const { data: channels } = usePolling<NotificationChannel[]>(
    notificationChannelApi.getAll,
    { interval: 60000, enabled: true }
  );

  const handleAcknowledge = async (id: number) => {
    try {
      await alertApi.acknowledge(id, 'web-ui');
      refetch();
    } catch (err) {
      alert(
        'Failed to acknowledge alert: ' +
          (err instanceof Error ? err.message : 'Unknown error')
      );
    }
  };

  const handleDelete = async (id: number) => {
    if (confirm('Are you sure you want to delete this alert?')) {
      try {
        await alertApi.delete(id);
        refetch();
      } catch (err) {
        alert(
          'Failed to delete alert: ' +
            (err instanceof Error ? err.message : 'Unknown error')
        );
      }
    }
  };

  const allColumns: GridColDef<AppAlert>[] = [
    {
      field: 'severity',
      headerName: 'Severity',
      width: 110,
      filterable: true,
      renderCell: (params) => (
        <Chip
          label={params.value}
          color={severityColor(params.value)}
          size="small"
        />
      ),
    },
    {
      field: 'is_acknowledged',
      headerName: 'Status',
      width: 130,
      renderCell: (params) => (
        <Chip
          icon={params.value ? <AckIcon /> : <UnackIcon />}
          label={params.value ? 'Acknowledged' : 'Open'}
          color={params.value ? 'success' : 'default'}
          size="small"
        />
      ),
    },
    {
      field: 'alert_type',
      headerName: 'Type',
      flex: 1,
      minWidth: 140,
      filterable: true,
      renderCell: (params) => <TruncatedCell value={params.value as string} />,
    },
    {
      field: 'title',
      headerName: 'Title',
      flex: 1.5,
      minWidth: 180,
      filterable: true,
      renderCell: (params) => (
        <Box sx={{ display: 'flex', alignItems: 'center', minWidth: 0, height: '100%' }}>
          <Box sx={{ minWidth: 0, flex: 1 }}>
            <TruncatedCell value={params.value as string} />
          </Box>
          {isNew(params.row.created_at) && <NewMark />}
        </Box>
      ),
    },
    {
      // Why the alert fired (AppAlert.why), in a side panel.
      field: 'why',
      headerName: 'Why',
      width: 90,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Tooltip
          title={params.row.why?.summary ?? 'No details recorded for this alert'}
        >
          <Button
            size="small"
            variant="text"
            startIcon={<WhyIcon fontSize="small" />}
            onClick={() => setWhyAlert(params.row)}
            aria-label={`Why did alert ${params.row.id} fire`}
          >
            Why
          </Button>
        </Tooltip>
      ),
    },
    {
      field: 'message',
      headerName: 'Message',
      flex: 2,
      minWidth: 220,
      filterable: true,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      field: 'acknowledged_by',
      headerName: 'Ack By',
      width: 130,
      renderCell: (params) =>
        params.value ? (
          <TruncatedCell value={params.value as string} />
        ) : (
          <Typography color="textSecondary">-</Typography>
        ),
    },
    {
      field: 'created_at',
      headerName: 'Created',
      width: 170,
      renderCell: (params) => <RelativeDate value={params.value} />,
    },
    {
      // Deliveries link
      field: 'deliveries',
      headerName: 'Deliveries',
      width: 120,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Tooltip title="View delivery attempts">
          <Button
            size="small"
            variant="text"
            startIcon={<HistoryIcon fontSize="small" />}
            onClick={() => setDrawerAlertId(params.row.id)}
          >
            View
          </Button>
        </Tooltip>
      ),
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 110,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Box>
          {canAck && !params.row.is_acknowledged && (
            <Tooltip title="Acknowledge alert">
              <IconButton
                color="success"
                size="small"
                onClick={() => handleAcknowledge(params.row.id)}
              >
                <AckIcon />
              </IconButton>
            </Tooltip>
          )}
          {canDelete && (
            <Tooltip title="Delete alert">
              <IconButton
                color="error"
                size="small"
                onClick={() => handleDelete(params.row.id)}
              >
                <DeleteIcon />
              </IconButton>
            </Tooltip>
          )}
        </Box>
      ),
    },
  ];
  const columns = allColumns.filter(
    (col) =>
      (col.field !== 'actions' || canAck || canDelete) &&
      // GET /alerts/{id}/deliveries is admin-only.
      (col.field !== 'deliveries' || isAdmin),
  );

  const filteredAlerts = useMemo(() => {
    if (!alerts) return [];
    let result = alerts;

    if (severityFilter !== 'all') {
      result = result.filter((a) => a.severity === severityFilter);
    }

    // Links from the Dashboard "New since your last visit" card.
    if (sinceFilter === 'new') {
      result = result.filter((a) => isNew(a.created_at));
    } else if (sinceFilter === 'resolved') {
      result = result.filter((a) => isNew(a.acknowledged_at));
    }

    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      result = result.filter(
        (a) =>
          a.title.toLowerCase().includes(query) ||
          a.message.toLowerCase().includes(query) ||
          a.alert_type.toLowerCase().includes(query) ||
          a.acknowledged_by?.toLowerCase().includes(query)
      );
    }

    return result;
  }, [alerts, searchQuery, severityFilter, sinceFilter, isNew]);

  const clearSinceFilter = useCallback(() => {
    window.location.hash = '#/alerts';
    setSinceFilter(null);
  }, []);

  // Phone width (below the sm breakpoint): cards in place of the DataGrid.
  const theme = useTheme();
  const isPhone = useMediaQuery(theme.breakpoints.down('sm'));

  // Paper: every alert of the current filter, newest first, in a plain table.
  const printRows = useMemo(() => [...filteredAlerts].sort(byNewest), [filteredAlerts]);
  const printColumns = useMemo<PrintColumn<AppAlert>[]>(() => {
    const cols: PrintColumn<AppAlert>[] = [
      { header: 'Severity', value: (a) => severityLabel(a.severity) },
      { header: 'Status', value: (a) => (a.is_acknowledged ? 'Acknowledged' : 'Open') },
      { header: 'Title', value: (a) => a.title },
      { header: 'Object', value: (a) => alertObject(a) },
    ];
    // The "why" column only when at least one alert has a reason.
    if (printRows.some((a) => alertWhy(a))) {
      cols.push({ header: 'Why', value: (a) => alertWhy(a) });
    }
    cols.push(
      { header: 'Message', value: (a) => a.message },
      { header: 'Created', value: (a) => printDateTime(a.created_at) },
      { header: 'Ack by', value: (a) => a.acknowledged_by },
    );
    return cols;
  }, [printRows]);
  const printFilter = [
    severityFilter !== 'all' ? `severity ${severityFilter}` : null,
    searchQuery ? `search "${searchQuery}"` : null,
  ]
    .filter(Boolean)
    .join(', ');
  const printCaption = printFilter ? `Alerts (filter: ${printFilter})` : 'Alerts (all)';

  if (error) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load alerts"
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
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
          <Typography variant="h4" component="h1">
            Alerts
          </Typography>
          <FeatureHint hint="alerts" />
        </Box>
        <Box
          data-no-print="true"
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1,
            // Phones: the buttons wrap under each other, no side scroll.
            flexWrap: "wrap",
            justifyContent: "flex-end"
          }}>
          <PageSettingsLink
            target="alerting-settings"
            label="Open Alerting Settings"
            size="small"
          />
          <PrintButton title="Print the alerts of the current filter, or save them as a PDF" />
          <Tooltip title="Refresh the alerts list">
            <Button
              variant="contained"
              startIcon={<RefreshIcon />}
              onClick={() => refetch()}
              disabled={loading}
              sx={phoneTouchTarget}
            >
              Refresh
            </Button>
          </Tooltip>
        </Box>
      </Box>
      <Paper sx={{ mb: 2, p: 2 }} data-no-print="true">
        <Box
          sx={{
            display: "flex",
            gap: 2,
            alignItems: "center",
            flexWrap: "wrap"
          }}>
          <TextField
            sx={{ flex: 1, minWidth: { xs: '100%', sm: 240 } }}
            variant="outlined"
            placeholder="Search by title, message, type, or acknowledger..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            slotProps={{ htmlInput: { 'aria-label': 'Search alerts' } }}
          />
          {/* Phones: the group takes the full width, each button 44 px high. */}
          <ButtonGroup
            variant="outlined"
            aria-label="Filter by severity"
            sx={(t) => ({
              [t.breakpoints.down('sm')]: {
                width: '100%',
                '& .MuiButton-root': { flex: 1, minHeight: 44 },
              },
            })}
          >
            <Button
              variant={severityFilter === 'all' ? 'contained' : 'outlined'}
              onClick={() => setSeverityFilter('all')}
              aria-pressed={severityFilter === 'all'}
            >
              All
            </Button>
            {ALERT_SEVERITIES.map((sev) => (
              <Button
                key={sev}
                variant={severityFilter === sev ? 'contained' : 'outlined'}
                onClick={() => setSeverityFilter(sev)}
                aria-pressed={severityFilter === sev}
              >
                {sev}
              </Button>
            ))}
          </ButtonGroup>
        </Box>
        {sinceFilter && (
          <Box sx={{ mt: 2 }} data-testid="since-filter-banner">
            <Chip
              icon={<FilterListIcon />}
              label={
                sinceFilter === 'new'
                  ? 'New since your last visit'
                  : 'Resolved since your last visit'
              }
              onDelete={clearSinceFilter}
              color="primary"
              variant="outlined"
              aria-label="Remove last visit filter"
            />
          </Box>
        )}
      </Paper>
      {/* aria-live so screen readers announce when the alert
          list updates (new alerts appear after a refresh). */}
      {/* When the list is empty and not loading, render the EmptyState in
          place of the grid: an empty role="grid" with only a no-rows overlay
          has no row children and fails the axe aria-required-children rule. */}
      {/* Phones get one card per alert in place of the DataGrid. On paper
          both give way to the plain table below. The empty state below
          serves phones and desktops alike. */}
      {isPhone && filteredAlerts.length > 0 ? (
        <Box aria-live="polite" aria-label="Alerts list" data-no-print="true">
          <AlertCardList
            alerts={printRows}
            canAck={canAck}
            canDelete={canDelete}
            showDeliveries={isAdmin}
            onAcknowledge={handleAcknowledge}
            onDelete={handleDelete}
            onDeliveries={setDrawerAlertId}
          />
        </Box>
      ) : filteredAlerts.length === 0 && !loading ? (
        <Paper sx={{ width: '100%' }} aria-live="polite" aria-label="Alerts list" data-no-print="true">
          {(alerts?.length ?? 0) === 0 ? (
            <EmptyState
              drawing="alerts"
              title="No alerts"
              description="Your network is quiet. Alert rules decide what NETMapper reports here."
              action={
                can('alert_rules:write')
                  ? { label: 'Review alert rules', href: '#/alerting-settings' }
                  : undefined
              }
            />
          ) : (
            <EmptyState
              drawing="search"
              title="No alerts match your filters"
              description="Adjust the search or severity filter to see more alerts."
            />
          )}
        </Paper>
      ) : (
      <Paper sx={{ height: 600, width: '100%' }} aria-live="polite" aria-label="Alerts list" data-no-print="true">
        <DataGrid
          rows={filteredAlerts}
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
              sortModel: [{ field: 'created_at', sort: 'desc' }],
            },
          }}
          pageSizeOptions={[10, 25, 50, 100]}
        />
      </Paper>
      )}
      {/* Paper and PDF: all alerts of the current filter. */}
      <PrintTable
        caption={printCaption}
        columns={printColumns}
        rows={printRows}
        rowKey={(a) => a.id}
        emptyText="No alerts match the filter."
        data-testid="alerts-print-table"
      />
      {/* Delivery audit drawer */}
      <DeliveryDrawer
        alertId={drawerAlertId}
        channels={channels || []}
        onClose={() => setDrawerAlertId(null)}
      />
      {/* Why the alert fired */}
      <AlertWhyPanel alert={whyAlert} onClose={() => setWhyAlert(null)} />
    </Box>
  );
};
