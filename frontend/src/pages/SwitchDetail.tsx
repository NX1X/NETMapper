// SwitchDetail - Per-switch detail page
// Route: hash 'switch-detail' + switchDetailId prop from App.tsx
// Shows metadata card, ports DataGrid, and tab links to MAC table + LLDP neighbors.

import React, { useCallback, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Divider,
  Grid,
  IconButton,
  Paper,
  Stack,
  Tab,
  Tabs,
  Tooltip,
  Typography,
  useMediaQuery,
  useTheme,
} from '@mui/material';
import {
  ArrowBack as ArrowBackIcon,
  ArrowDownward as PortDownIcon,
  ArrowUpward as PortUpIcon,
  Edit as EditIcon,
  RemoveCircleOutlineOutlined as PortOtherIcon,
  PlayArrow as ScanIcon,
  Terminal as TerminalIcon,
} from '@mui/icons-material';
import { DataGrid, type GridColDef } from '@mui/x-data-grid';
import { switchesApi, switchApi, neighborApi, ApiError } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { usePermissions } from '../hooks/usePermissions';
import { RelativeDate } from '../components/RelativeDate';
import { EmptyState } from '../components/EmptyState';
import { TruncatedCell } from '../components/TruncatedCell';
import { PortHistoryTable } from '../components/PortHistoryTable';
import { PortTrafficPanel } from '../components/PortTrafficPanel';
import { SwitchHealthPanel } from '../components/SwitchHealthPanel';
import { HostKeyErrorAlert } from '../components/HostKeyErrorAlert';
import { SshHostKeyPanel } from '../components/SshHostKeyPanel';
import { FeatureHint } from '../components/FeatureHint';
import { SSH_HOST_KEY_PANEL_ID } from '../utils/sshHostKey';
import type { Switch, PortEntry, Neighbor } from '../types';
import type { StartScanOptions } from '../hooks/useStartScan';
import { PrintButton } from '../components/print/PrintButton';
import { PrintTable } from '../components/print/PrintTable';
import { NEIGHBOR_PRINT_COLUMNS, PORT_PRINT_COLUMNS } from '../components/print/printColumns';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function formatSpeed(mbps: number | null): string {
  if (mbps === null || mbps === 0) return '-';
  if (mbps >= 1000) return `${mbps / 1000} Gbps`;
  return `${mbps} Mbps`;
}

// The word is the label; an arrow icon is the second cue, because up and
// down have about the same luminance in the status colours.
function operStatusChip(status: string) {
  const lower = status.toLowerCase();
  if (lower === 'up') {
    return <Chip icon={<PortUpIcon />} label={status} color="success" size="small" data-testid="oper-status-up" />;
  }
  if (lower === 'down') {
    return <Chip icon={<PortDownIcon />} label={status} color="error" size="small" data-testid="oper-status-down" />;
  }
  // lower_layer_down, testing, dormant, not_present etc.
  return <Chip icon={<PortOtherIcon />} label={status} color="warning" size="small" data-testid="oper-status-other" />;
}

// ---------------------------------------------------------------------------
// Props
// ---------------------------------------------------------------------------

interface SwitchDetailProps {
  switchId: number;
  /** Navigate back to the switches list. */
  onBack: () => void;
  /** Navigate to the devices page (filtered to this switch). */
  onNavigate: (page: string) => void;
  /** Open the edit-switch dialog for this switch. */
  onEdit: (sw: Switch) => void;
  /** Trigger a scan (provided by App.tsx's useStartScan). */
  handleScan: (options?: StartScanOptions) => Promise<void>;
  scanning: boolean;
  /** Shows trust / forget / fetch on the SSH host key panel. */
  canManageSshHostKeys?: boolean;
}

// ---------------------------------------------------------------------------
// Metadata card
// ---------------------------------------------------------------------------

interface MetadataCardProps {
  sw: Switch;
}

const MetadataCard: React.FC<MetadataCardProps> = ({ sw }) => (
  <Card variant="outlined" sx={{ mb: 3 }} data-testid="switch-metadata-card">
    <CardContent>
      <Grid container spacing={2}>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Hostname</Typography>
          <Typography variant="body1" sx={{
            fontWeight: "medium"
          }}>{sw.name}</Typography>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>IP Address</Typography>
          <Typography variant="mono" component="div" sx={{ fontSize: '0.9375rem' }}>{sw.ip_address}</Typography>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Vendor / Type</Typography>
          <Typography variant="body1">{sw.device_type ?? 'Unknown'}</Typography>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Last Scan</Typography>
          <Typography variant="body1">
            {sw.last_scan ? (
              <RelativeDate value={sw.last_scan} />
            ) : (
              'Never'
            )}
          </Typography>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Status</Typography>
          <Box>
            <Chip
              label={sw.is_active ? 'Active' : 'Inactive'}
              color={sw.is_active ? 'success' : 'default'}
              size="small"
            />
          </Box>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>SSH Port</Typography>
          <Typography variant="body1">{sw.port}</Typography>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Model</Typography>
          <Typography variant="body1" data-testid="switch-model">
            {sw.model ?? 'Not read yet'}
          </Typography>
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>Firmware</Typography>
          <Typography variant="body1" data-testid="switch-firmware">
            {sw.version ?? 'Not read yet'}
          </Typography>
        </Grid>
        {sw.hostname && sw.hostname !== sw.name && (
          <Grid size={{ xs: 12, sm: 6, md: 3 }}>
            <Typography variant="caption" sx={{
              color: "text.secondary"
            }}>Reported hostname</Typography>
            <Typography variant="body1">{sw.hostname}</Typography>
          </Grid>
        )}
        {sw.sys_descr && (
          <Grid size={{ xs: 12 }}>
            <Typography variant="caption" sx={{
              color: "text.secondary"
            }}>SNMP system description</Typography>
            <Typography
              variant="body2"
              data-testid="switch-sys-descr"
              sx={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
            >
              {sw.sys_descr}
            </Typography>
          </Grid>
        )}
      </Grid>
    </CardContent>
  </Card>
);

// ---------------------------------------------------------------------------
// Ports DataGrid
// ---------------------------------------------------------------------------

const PORT_COLUMNS: GridColDef<PortEntry>[] = [
  { field: 'if_index', headerName: 'If Index', width: 90 },
  {
    field: 'name',
    headerName: 'Name',
    flex: 1,
    minWidth: 120,
    renderCell: (params) => <TruncatedCell value={params.value as string} mono />,
  },
  {
    field: 'oper_status',
    headerName: 'Oper Status',
    width: 130,
    renderCell: (params) => operStatusChip(String(params.value ?? '')),
  },
  {
    field: 'admin_status',
    headerName: 'Admin Status',
    width: 120,
    renderCell: (params) => <TruncatedCell value={params.value as string} />,
  },
  {
    field: 'speed_mbps',
    headerName: 'Speed',
    width: 100,
    valueGetter: (_value: unknown, row: PortEntry) => formatSpeed(row.speed_mbps),
  },
  {
    field: 'mac',
    headerName: 'MAC',
    width: 160,
    valueGetter: (_value: unknown, row: PortEntry) => row.mac ?? '-',
    renderCell: (params) => <TruncatedCell value={params.value as string} mono />,
  },
  {
    field: 'alias',
    headerName: 'Alias',
    flex: 1,
    minWidth: 120,
    valueGetter: (_value: unknown, row: PortEntry) => row.alias ?? '-',
    renderCell: (params) => <TruncatedCell value={params.value as string} />,
  },
  { field: 'in_octets', headerName: 'In Octets', width: 110, type: 'number' },
  { field: 'out_octets', headerName: 'Out Octets', width: 110, type: 'number' },
  { field: 'in_errors', headerName: 'In Errors', width: 100, type: 'number' },
  { field: 'out_errors', headerName: 'Out Errors', width: 100, type: 'number' },
];

// ---------------------------------------------------------------------------
// Mobile card stack for ports
// ---------------------------------------------------------------------------

interface PortCardsProps {
  ports: PortEntry[];
}

const PortCards: React.FC<PortCardsProps> = ({ ports }) => {
  if (ports.length === 0) {
    return (
      <Typography
        align="center"
        sx={{
          color: "text.secondary",
          py: 4
        }}>No port data available.
              </Typography>
    );
  }
  return (
    <Stack spacing={1} data-testid="port-card-list">
      {ports.map((p) => (
        <Card key={p.if_index} variant="outlined">
          <CardContent sx={{ pb: '12px !important' }}>
            <Box
              sx={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "flex-start"
              }}>
              <Typography variant="mono" component="div" sx={{ fontWeight: 600 }}>{p.name}</Typography>
              {operStatusChip(p.oper_status)}
            </Box>
            <Divider sx={{ my: 0.5 }} />
            <Typography variant="body2">
              <strong>Index:</strong> {p.if_index} &nbsp;
              <strong>Speed:</strong> {formatSpeed(p.speed_mbps)}
            </Typography>
            {p.alias && (
              <Typography variant="body2">
                <strong>Alias:</strong> {p.alias}
              </Typography>
            )}
          </CardContent>
        </Card>
      ))}
    </Stack>
  );
};

// ---------------------------------------------------------------------------
// Main page component
// ---------------------------------------------------------------------------

export const SwitchDetail: React.FC<SwitchDetailProps> = ({
  switchId,
  onBack,
  onNavigate,
  onEdit,
  handleScan,
  scanning,
  canManageSshHostKeys = false,
}) => {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('sm'));
  const [activeTab, setActiveTab] = useState(0);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanBusy, setScanBusy] = useState(false);
  // Edit and scan show only with the permission; the API checks on its own.
  const { can } = usePermissions();
  const canWrite = can('switches:write');
  const canScan = can('scan:trigger');

  const {
    data: switches,
    loading: switchLoading,
    error: switchError,
    refetch: switchRefetch,
  } = usePolling<Switch[]>(switchApi.getAll, { interval: 30000 });

  const sw = switches?.find((s) => s.id === switchId) ?? null;

  const fetchPorts = useCallback(
    () => switchesApi.getPorts(switchId),
    [switchId]
  );

  const {
    data: ports,
    loading: portsLoading,
    error: portsError,
  } = usePolling<PortEntry[]>(fetchPorts, { interval: 60000 });

  // LLDP/CDP neighbors, for the printed page only (the screen links to the
  // Neighbors page). Fetched once, so the data is there when the user prints.
  const fetchNeighbors = useCallback(
    () => neighborApi.getBySwitch(switchId),
    [switchId]
  );
  const { data: neighbors } = usePolling<Neighbor[]>(fetchNeighbors, { interval: 0 });

  const handlePortScan = async () => {
    setScanBusy(true);
    setScanError(null);
    try {
      // Scans only this switch, as the tooltip says. handleScan is the
      // App-level hook that shows the progress chip.
      await handleScan({ switchIds: [switchId] });
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setScanError('A scan is already in progress. Wait for it to finish.');
      } else {
        setScanError(err instanceof Error ? err.message : 'Scan failed.');
      }
    } finally {
      setScanBusy(false);
    }
  };

  // "Scan now" in the SSH host key panel scans only this switch, through
  // the same App-level scan flow (progress chip, 409 handling).
  const handleHostKeyScan = () => handleScan({ switchIds: [switchId] });

  if (switchLoading && !sw) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          py: 6
        }}>
        <CircularProgress />
      </Box>
    );
  }

  if (switchError) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load switch"
        description={switchError.message}
        onRetry={() => switchRefetch()}
      />
    );
  }

  if (!sw) {
    return (
      <EmptyState
        variant="error"
        title="Switch not found"
        description={`Switch with id ${switchId} was not found.`}
        action={{ label: 'Back to Switches', onClick: onBack }}
      />
    );
  }

  return (
    <Box>
      {/* Header */}
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 1,
          mb: 2
        }}>
        <Tooltip title="Back to Switches list">
          <IconButton onClick={onBack} aria-label="back to switches list" size="small">
            <ArrowBackIcon />
          </IconButton>
        </Tooltip>
        <Box sx={{ flexGrow: 1, display: 'flex', alignItems: 'center', gap: 0.5, minWidth: 0 }}>
          <Typography variant="h4" component="h1">
            {sw.name}
          </Typography>
          <FeatureHint hint="switch-detail" />
        </Box>
        <Box
          sx={{
            display: "flex",
            gap: 1,
            flexWrap: "wrap"
          }}>
          <Tooltip
            title={
              sw.device_type?.toLowerCase().includes('snmp')
                ? `Open SSH to ${sw.ip_address} (use your SSH client)`
                : 'SSH not available for non-SNMP switch types'
            }
          >
            <span>
              <Button
                variant="outlined"
                startIcon={<TerminalIcon />}
                disabled={!sw.device_type?.toLowerCase().includes('snmp')}
                aria-label="open ssh"
              >
                Open SSH
              </Button>
            </span>
          </Tooltip>
          <PrintButton title="Print this switch (details, host key, ports, neighbors) or save it as a PDF" />
          {canWrite && (
            <Tooltip title="Edit switch credentials and settings">
              <Button
                variant="outlined"
                startIcon={<EditIcon />}
                onClick={() => onEdit(sw)}
                aria-label="edit credentials"
              >
                Edit credentials
              </Button>
            </Tooltip>
          )}
          {canScan && (
            <Tooltip title="Run a port scan against this switch">
              <span>
                <Button
                  variant="contained"
                  startIcon={
                    scanBusy || scanning ? (
                      <CircularProgress size={16} color="inherit" />
                    ) : (
                      <ScanIcon />
                    )
                  }
                  onClick={handlePortScan}
                  disabled={scanBusy || scanning}
                  aria-label="run port scan"
                >
                  Run port scan
                </Button>
              </span>
            </Tooltip>
          )}
        </Box>
      </Box>
      {scanError && (
        <Alert severity="warning" sx={{ mb: 2 }} onClose={() => setScanError(null)}>
          {scanError}
        </Alert>
      )}
      {/* Reachability health panel. Renders even when
          the probe scheduler is off (shows a hint pointing at
          NETMAPPER_REACHABILITY_ENABLED). Placed above the metadata
          card because "is this switch reachable RIGHT NOW" is what
          the operator opened this page to find out. */}
      {/* A scan refused by the SSH host key check links to the key panel. */}
      <HostKeyErrorAlert
        code={sw.last_scan_error_code}
        message={sw.last_scan_error}
        sx={{ mb: 2 }}
        onReview={() =>
          document
            .getElementById(SSH_HOST_KEY_PANEL_ID)
            ?.scrollIntoView({ behavior: 'smooth', block: 'start' })
        }
      />
      <SwitchHealthPanel
        switchId={sw.id}
        status={sw.status}
        errorTooltip={sw.last_scan_error ?? undefined}
      />
      {/* Metadata card */}
      <MetadataCard sw={sw} />
      {/* SSH host key of the switch's endpoint. Not shown for SNMP and mock
          switches (the panel also hides itself on not_applicable). */}
      {sw.ssh_host_key_status !== 'not_applicable' && (
        <SshHostKeyPanel
          key={sw.id}
          target={{ kind: 'switch', id: sw.id }}
          canManage={canManageSshHostKeys}
          onChanged={() => void switchRefetch()}
          onScanNow={canScan ? handleHostKeyScan : undefined}
          scanning={scanBusy || scanning}
        />
      )}
      {/* Ports section */}
      <Typography variant="h6" gutterBottom>
        Ports
      </Typography>
      {portsError && (
        <EmptyState
          variant="error"
          title="Couldn't load ports"
          description={portsError.message}
        />
      )}
      {isMobile ? (
        portsLoading ? (
          <Box
            sx={{
              display: "flex",
              justifyContent: "center",
              py: 4
            }}>
            <CircularProgress size={28} />
          </Box>
        ) : (
          <Box data-no-print="true">
            <PortCards ports={ports ?? []} />
          </Box>
        )
      ) : (
        <Paper sx={{ height: 400, width: '100%', mb: 3 }} data-testid="ports-datagrid" data-no-print="true">
          <DataGrid
            rows={ports ?? []}
            columns={PORT_COLUMNS}
            getRowId={(row) => row.if_index}
            loading={portsLoading}
            slots={{
              noRowsOverlay: () => (
                <EmptyState
                  title="No port data"
                  description={
                    canScan
                      ? 'Run a scan to populate port information for this switch.'
                      : 'Port information appears here after the next scan.'
                  }
                />
              ),
            }}
            initialState={{
              sorting: {
                sortModel: [{ field: 'if_index', sort: 'asc' }],
              },
              pagination: {
                paginationModel: { pageSize: 25 },
              },
            }}
            pageSizeOptions={[10, 25, 50]}
          />
        </Paper>
      )}
      {/* Paper and PDF: every port, then the LLDP/CDP neighbors. */}
      <PrintTable
        caption={`Ports of ${sw.name}`}
        columns={PORT_PRINT_COLUMNS}
        rows={[...(ports ?? [])].sort((a, b) => a.if_index - b.if_index)}
        rowKey={(p) => p.if_index}
        emptyText="No port data."
        data-testid="ports-print-table"
      />
      <PrintTable
        caption={`LLDP/CDP neighbors of ${sw.name}`}
        columns={NEIGHBOR_PRINT_COLUMNS}
        rows={Array.isArray(neighbors) ? neighbors : []}
        rowKey={(n) => n.id}
        emptyText="No neighbors found."
        data-testid="neighbors-print-table"
      />
      {/* Port History */}
      <Typography variant="h6" gutterBottom sx={{ mt: 3 }}>
        Port History
      </Typography>
      <PortHistoryTable switchId={switchId} />
      {/* Per-port traffic */}
      <Typography variant="h6" gutterBottom sx={{ mt: 3 }}>
        Per-port traffic
      </Typography>
      <Box sx={{ mb: 3 }}>
        <PortTrafficPanel switchId={switchId} />
      </Box>
      {/* Related views */}
      <Typography variant="h6" gutterBottom sx={{ mt: 2 }} data-no-print="true">
        Related views
      </Typography>
      <Paper sx={{ mb: 3 }} data-no-print="true">
        <Tabs
          value={activeTab}
          onChange={(_e, v: number) => setActiveTab(v)}
          aria-label="switch detail related views tabs"
        >
          <Tab label="MAC table" />
          <Tab label="LLDP neighbors" />
        </Tabs>
        <Box sx={{
          p: 2
        }}>
          {activeTab === 0 && (
            <Box>
              <Typography variant="body2" gutterBottom sx={{
                color: "text.secondary"
              }}>
                Shows devices seen on this switch. Opens the Devices page
                pre-filtered to this switch only.
              </Typography>
              <Button
                variant="outlined"
                size="small"
                onClick={() => {
                  // Navigate to #/devices?switch_id=N so the Devices page
                  // pre-filters to this switch. We write the hash directly (with
                  // the query string) before calling onNavigate so the Devices
                  // page reads the param from window.location.hash on mount.
                  window.location.hash = `#/devices?switch_id=${sw.id}`;
                  onNavigate('devices');
                }}
                aria-label={`Open MAC table filtered to ${sw.name}`}
              >
                Open MAC table for {sw.name}
              </Button>
            </Box>
          )}
          {activeTab === 1 && (
            <Box>
              <Typography variant="body2" gutterBottom sx={{
                color: "text.secondary"
              }}>
                Shows LLDP/CDP neighbors discovered on this switch. Opens the
                Neighbors page pre-filtered to this switch only.
              </Typography>
              <Button
                variant="outlined"
                size="small"
                onClick={() => {
                  // Navigate to #/neighbors?switch_id=N pre-filtered.
                  window.location.hash = `#/neighbors?switch_id=${sw.id}`;
                  onNavigate('neighbors');
                }}
                aria-label={`Open LLDP neighbors filtered to ${sw.name}`}
              >
                Open LLDP neighbors for {sw.name}
              </Button>
            </Box>
          )}
        </Box>
      </Paper>
    </Box>
  );
};

export default SwitchDetail;
