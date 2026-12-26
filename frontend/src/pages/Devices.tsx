// Devices Page with Advanced Table, Search, Filtering, and Export
// Features:
//   - vendor_label/os_label classification column + Re-classify button.
//   - Mobile card view below sm breakpoint, per-device tag chips, tag filter.
//   - Tag map read from server preference (usePreference), not localStorage.
//   - Optional ?switch_id=N hash query param pre-filters results to one switch.
//   - Bulk-tag dialog (Tag selected button in BulkActionBar).
//   - device_kind column + DeviceKindChip + DeviceKindOverrideMenu + Re-classify all unclassified button.
//   - Column definitions live in Devices.columns.ts.

import React, { useCallback, useEffect, useState, useMemo } from 'react';
import {
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  IconButton,
  MenuItem,
  Paper,
  Stack,
  TextField,
  Typography,
  Alert,
  Snackbar,
  Tooltip,
  useTheme,
} from '@mui/material';
import useMediaQuery from '@mui/material/useMediaQuery';
import {
  Refresh as RefreshIcon,
  Download as DownloadIcon,
  Delete as DeleteIcon,
  CheckCircle as ActiveIcon,
  Cancel as InactiveIcon,
  History as HistoryIcon,
  AutoFixHigh as ClassifyIcon,
  LocalOffer as TagIcon,
  // Book icon for the help panel; the "?" next to the title is the hint.
  MenuBookOutlined as HelpIcon,
  FilterList as FilterListIcon,
  DeviceHub as ClassifyUnclassifiedIcon,
} from '@mui/icons-material';
import { ContextHelpDrawer } from '../components/ContextHelpDrawer';
import { FeatureHint } from '../components/FeatureHint';
import { PageTour } from '../components/PageTour';
import { getTourForPage, isTourSeen } from '../hooks/usePageTours';
import { PageSettingsLink } from '../components/PageSettingsLink';
import {
  DataGrid,
  type GridRowSelectionModel,
  GridToolbar,
} from '@mui/x-data-grid';
import { deviceApi, switchApi, deviceKindApi, ApiError } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { usePermissions } from '../hooks/usePermissions';
import { useStartScanAction } from '../hooks/useScanAction';
import type { Device, DevicesBulkTagResponse, Switch, EntityStatus } from '../types';
import { STATUS_FILTER_OPTIONS } from '../components/statusChipOptions';
import { DeviceTimelineDrawer } from '../components/DeviceTimelineDrawer';
import { BulkActionBar, type BulkAction } from '../components/BulkActionBar';
import { BulkTagDialog } from '../components/BulkTagDialog';
import { DeviceTagsChip } from '../components/DeviceTagsChip';
import { DeviceKindOverrideMenu } from '../components/DeviceKindOverrideMenu';
import { usePreference } from '../hooks/usePreference';
import { EmptyState } from '../components/EmptyState';
import {
  DEVICE_HIDDEN_COLUMNS,
  makeDeviceColumns,
  OS_FAMILY_LABEL,
  type TagMap,
} from './Devices.columns';
import { NewMark } from '../components/NewMark';
import { useLastVisit } from '../hooks/useLastVisit';
import { getHashParam } from '../utils/hashParams';
import { PrintButton } from '../components/print/PrintButton';
import { PrintTable } from '../components/print/PrintTable';
import { DEVICE_PRINT_COLUMNS } from '../components/print/printColumns';

const EMPTY_TAG_MAP: TagMap = {};

// ---------------------------------------------------------------------------
// Parse switch_id from the hash query string.
// The hash router writes "#/devices?switch_id=N". useHashRoute strips the
// query part when determining the page, so we read the raw hash here to
// recover the switch_id that SwitchDetail injected.
// ---------------------------------------------------------------------------
function parseSwitchIdFromHash(): number | null {
  const hash = window.location.hash; // e.g. '#/devices?switch_id=42'
  const qIndex = hash.indexOf('?');
  if (qIndex === -1) return null;
  const qs = hash.slice(qIndex + 1);
  const params = new URLSearchParams(qs);
  const raw = params.get('switch_id');
  if (!raw) return null;
  const parsed = parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

// Dashboard DeviceMixCard chips navigate to
// '#/devices?os_family=windows' etc. Parse the family and feed it into
// the search box so the existing search-string filter narrows the grid.
function parseOsFamilyFromHash(): string | null {
  const hash = window.location.hash;
  const qIndex = hash.indexOf('?');
  if (qIndex === -1) return null;
  const params = new URLSearchParams(hash.slice(qIndex + 1));
  const raw = params.get('os_family');
  return raw && raw.trim() ? raw.trim() : null;
}

// Extract numeric IDs from the v8 GridRowSelectionModel.
// In x-data-grid v8 the model has two shapes:
//   - {type: 'include', ids: Set<GridRowId>}  - explicit checkbox ticks
//   - {type: 'exclude', ids: Set<GridRowId>}  - "select all" / header
//                                                checkbox - ids holds the
//                                                row IDs that should be
//                                                EXCLUDED from the visible
//                                                set; an empty ids set
//                                                means "every visible row
//                                                is selected".
//
// The previous implementation only handled the 'include' branch and
// returned [] for 'exclude', which made the header "select all" checkbox
// silently break the bulk action bar (the user reported this on a
// 1000+ device cleanup). Now we expand 'exclude' against the rows the
// grid is actually showing.
const extractSelectedIds = (
  model: GridRowSelectionModel,
  visibleRows: Device[],
): number[] => {
  if (model.type === 'include') {
    return Array.from(model.ids).filter(
      (id): id is number => typeof id === 'number',
    );
  }
  // 'exclude' branch: every visible row except those in model.ids.
  const excluded = new Set<number>();
  for (const id of model.ids) {
    if (typeof id === 'number') excluded.add(id);
  }
  return visibleRows.map((r) => r.id).filter((id) => !excluded.has(id));
};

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

interface DevicesProps {
  /** Callback to navigate to another page (e.g. DHCP leases). */
  onNavigate?: (page: string, params?: Record<string, string>) => void;
}

export const Devices: React.FC<DevicesProps> = ({ onNavigate }) => {
  // Delete, bulk actions, tagging and re-classify need devices:write.
  const { can } = usePermissions();
  const canWrite = can('devices:write');
  // "Start Scan" for the empty state (undefined without scan:trigger).
  const scanAction = useStartScanAction();
  // Read switch_id from hash query string on mount and on hashchange.
  const [switchIdFilter, setSwitchIdFilter] = useState<number | null>(() =>
    parseSwitchIdFromHash()
  );

  // "New since your last visit": ?new=1 (Dashboard link) shows only devices
  // first seen after the previous visit; every such row gets a "New" mark.
  const { isNew } = useLastVisit();
  const [newOnly, setNewOnly] = useState<boolean>(() => getHashParam('new') !== null);

  // Keep switchIdFilter in sync if the hash changes while the page is mounted
  // (e.g. back/forward navigation changes ?switch_id).
  useEffect(() => {
    const onHashChange = () => {
      setSwitchIdFilter(parseSwitchIdFromHash());
      setNewOnly(getHashParam('new') !== null);
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Consume ?os_family=X from the hash on mount + on
  // hashchange. Populates the search box with the family label so the
  // existing search filter narrows results. Only fires when a value is
  // present so navigating back to plain /#/devices keeps the current
  // search intact.
  useEffect(() => {
    const applyFromHash = () => {
      const raw = parseOsFamilyFromHash();
      if (raw) {
        const family = raw.toLowerCase();
        // Map internal keys to the human labels the search matches. The
        // fallback ('unknown' etc.) uses title-case so search still
        // finds "Unknown".
        const labelMap: Record<string, string> = {
          windows: 'Windows',
          macos: 'macOS',
          linux: 'Linux',
          ios: 'iOS',
          android: 'Android',
          embedded: 'Embedded',
          unknown: 'Unknown',
        };
        setSearchQuery(labelMap[family] ?? family);
      }
      // ?search=X (for example from an alert's "Why" panel).
      const search = getHashParam('search');
      if (search) setSearchQuery(search);
    };
    applyFromHash();
    window.addEventListener('hashchange', applyFromHash);
    return () => window.removeEventListener('hashchange', applyFromHash);
  }, []);

  // Fetch the switches list so we can look up the name for the filter chip.
  const { data: switches } = usePolling<Switch[]>(switchApi.getAll, {
    interval: 60000,
    enabled: switchIdFilter != null,
  });

  const filteredBySwitchName = useMemo(() => {
    if (switchIdFilter == null || !switches) return null;
    return switches.find((s) => s.id === switchIdFilter)?.name ?? `Switch #${switchIdFilter}`;
  }, [switches, switchIdFilter]);

  const clearSwitchFilter = useCallback(() => {
    // Remove ?switch_id from the hash without navigating away.
    window.location.hash = '#/devices';
    setSwitchIdFilter(null);
  }, []);

  const [searchQuery, setSearchQuery] = useState('');
  // Status filter dropdown (independent of the quick-filter
  // chips below; those pre-date the status field and stay for backward
  // compat / keyword search "active/inactive/etc").
  const [statusFilter, setStatusFilter] = useState<'all' | EntityStatus>('all');
  // Quick-filter chip toggles (no URL persistence - component state only).
  type QuickFilter = 'active' | 'inactive' | 'untagged' | 'unknown-vendor';
  const [quickFilters, setQuickFilters] = useState<Set<QuickFilter>>(new Set());
  const toggleQuickFilter = (f: QuickFilter) =>
    setQuickFilters((prev) => {
      const next = new Set(prev);
      if (next.has(f)) next.delete(f);
      else next.add(f);
      return next;
    });
  // Tag filter - multi-value; only show devices that have ALL selected tags.
  const [tagFilter, setTagFilter] = useState<string[]>([]);
  const [tagFilterInput, setTagFilterInput] = useState('');
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [historyDevice, setHistoryDevice] = useState<Device | null>(null);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [snackbar, setSnackbar] = useState<SnackbarState>(SNACKBAR_CLOSED);
  const [bulkActing, setBulkActing] = useState(false);
  // Re-classify
  const [classifyConfirmOpen, setClassifyConfirmOpen] = useState(false);
  const [classifying, setClassifying] = useState(false);
  // Bulk tag dialog
  const [bulkTagOpen, setBulkTagOpen] = useState(false);
  // Device kind override menu
  const [kindMenuAnchor, setKindMenuAnchor] = useState<HTMLElement | null>(null);
  const [kindMenuDevice, setKindMenuDevice] = useState<Device | null>(null);
  const [classifyingUnclassified, setClassifyingUnclassified] = useState(false);
  // Mobile responsive (card view below sm)
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('sm'));

  const [helpOpen, setHelpOpen] = useState(false);
  const [tourActive, setTourActive] = useState(false);
  const devicesTourSteps = getTourForPage('devices', can) ?? [];

  // Auto-fire the tour on first visit.
  useEffect(() => {
    if (devicesTourSteps.length > 0 && !isTourSeen('devices')) {
      setTourActive(true);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Tag map from server preference (not per-device localStorage reads).
  const { value: tagMap } = usePreference<TagMap>('device_tags', EMPTY_TAG_MAP);

  // Pass optional switch_id filter to the API. The callback is memoized
  // so usePolling doesn't re-subscribe on every render.
  const fetchDevices = useCallback(
    () => deviceApi.getAll(switchIdFilter != null ? { switchId: switchIdFilter } : undefined),
    [switchIdFilter]
  );

  const { data: devices, loading, error, refetch } = usePolling<Device[]>(
    fetchDevices,
    { interval: 10000, enabled: true }
  );

  const handleDelete = async (id: number) => {
    if (confirm('Are you sure you want to delete this device?')) {
      try {
        await deviceApi.delete(id);
        refetch();
      } catch (err) {
        alert('Failed to delete device: ' + (err instanceof Error ? err.message : 'Unknown error'));
      }
    }
  };

  // --- CSV export via backend GET /devices.csv ---
  const handleExportCsv = () => {
    deviceApi.downloadCsv();
  };

  const handleViewHistory = (device: Device) => {
    setHistoryDevice(device);
    setHistoryOpen(true);
  };

  // --- Bulk action handler (POST /devices/bulk-action) ---
  const handleBulkAction = async (action: BulkAction): Promise<void> => {
    if (selectedIds.length === 0) return;

    setBulkActing(true);
    try {
      const result = await deviceApi.bulkAction({
        action,
        device_ids: selectedIds,
      });

      const notFoundNote =
        result.not_found.length > 0
          ? ` ${result.not_found.length} not found.`
          : '';

      const successMsg =
        action === 'delete'
          ? `Deleted ${result.affected} device${result.affected !== 1 ? 's' : ''}.${notFoundNote}`
          : `Rescan triggered for ${result.affected} switch${result.affected !== 1 ? 'es' : ''}.${notFoundNote}`;

      setSnackbar({ open: true, message: successMsg, severity: 'success' });
      setSelectedIds([]);
      refetch();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 501) {
          setSnackbar({
            open: true,
            message: 'Bulk rescan not yet supported on this server.',
            severity: 'warning',
          });
        } else {
          // 401 and 403 are already handled globally by the request wrapper.
          // Surface other errors (e.g. 422 validation, 500) here.
          setSnackbar({
            open: true,
            message: err.message,
            severity: 'error',
          });
        }
      } else {
        setSnackbar({
          open: true,
          message: err instanceof Error ? err.message : 'Bulk action failed.',
          severity: 'error',
        });
      }
    } finally {
      setBulkActing(false);
    }
  };

  // --- Re-classify all devices (POST /devices/classify) ---
  const handleReclassify = async () => {
    setClassifyConfirmOpen(false);
    setClassifying(true);
    try {
      const result = await deviceApi.classify();
      setSnackbar({ open: true, message: result.message, severity: 'success' });
      refetch();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        // 403 already surfaced by global interceptor; also show inline
        setSnackbar({
          open: true,
          message: 'You do not have permission to run classification.',
          severity: 'error',
        });
      } else {
        setSnackbar({
          open: true,
          message: err instanceof Error ? err.message : 'Classification failed.',
          severity: 'error',
        });
      }
    } finally {
      setClassifying(false);
    }
  };

  // --- Re-classify all devices that still have device_kind=null ---
  const handleClassifyUnclassified = async () => {
    setClassifyingUnclassified(true);
    try {
      const result = await deviceKindApi.classifyAll();
      setSnackbar({
        open: true,
        message: `Classified ${result.classified} device${result.classified !== 1 ? 's' : ''}.`,
        severity: 'success',
      });
      refetch();
    } catch (err) {
      setSnackbar({
        open: true,
        message: err instanceof Error ? err.message : 'Classification failed.',
        severity: 'error',
      });
    } finally {
      setClassifyingUnclassified(false);
    }
  };

  // --- Handle bulk-tag dialog success ---
  const handleBulkTagSuccess = (result: DevicesBulkTagResponse) => {
    if (result.not_found.length > 0) {
      setSnackbar({
        open: true,
        message: `${result.not_found.length} device${result.not_found.length !== 1 ? 's' : ''} not found.`,
        severity: 'warning',
      });
    }
    setBulkTagOpen(false);
    refetch();
  };

  // --- Handle device kind override from the override menu ---
  // Refetch the full list on any kind change so the DataGrid row is in sync.
  // The optimistic `updated` arg from DeviceKindOverrideMenu is intentionally
  // discarded - refetch is the source of truth, and the DataGrid relies on
  // the polled list. TS function-parameter bivariance lets a () => void
  // satisfy the menu's (device: Device) => void prop.
  const handleKindUpdated = useCallback(
    () => {
      refetch();
    },
    [refetch],
  );

  // Columns are defined in Devices.columns.ts; assembled here
  // with useMemo so the array reference is stable across re-renders that
  // don't change the callbacks or tagMap.
  const columns = useMemo(
    () =>
      makeDeviceColumns({
        onDelete: handleDelete,
        onViewHistory: handleViewHistory,
        onNavigate,
        onKindMenuOpen: (anchor, device) => {
          setKindMenuAnchor(anchor);
          setKindMenuDevice(device);
        },
        tagMap,
        canWrite,
        isNew,
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [onNavigate, tagMap, canWrite, isNew],
  );

  const filteredDevices = useMemo(() => {
    if (!devices) return [];
    let result = devices;

    if (newOnly) {
      result = result.filter((device) => isNew(device.first_seen));
    }

    // Text search filter
    if (searchQuery) {
      const query = searchQuery.toLowerCase();
      result = result.filter((device) => {
        // Q3: search across every user-visible field on the row, including
        // the classifier-derived vendor_label / os_family / os_label and
        // the rendered OS-family chip label ("Windows", "macOS", "Linux",
        // "Android", "iOS", "Embedded", "Unknown") so typing "windows"
        // finds every Windows-tagged device. Before this, the page-level
        // search only hit the raw OUI vendor string.
        const familyKey = (device.os_family || 'unknown').toLowerCase();
        const familyLabel = OS_FAMILY_LABEL[familyKey]?.label || 'Unknown';
        const fields: Array<string | null | undefined> = [
          device.mac_address,
          device.ip_address,
          device.vendor,
          device.vendor_label,
          device.os_family,
          device.os_label,
          device.os_version,
          familyLabel,
          device.hostname,
          device.port,
          device.vlan,
        ];
        return fields.some((f) => f && f.toLowerCase().includes(query));
      });
    }

    // Tag filter - only show devices that have ALL selected tag values.
    if (tagFilter.length > 0) {
      result = result.filter((device) => {
        const deviceTags = tagMap[String(device.id)] ?? [];
        return tagFilter.every((t) => deviceTags.includes(t));
      });
    }

    // Quick filter chips - each active chip narrows the set (intersection).
    if (quickFilters.size > 0) {
      const now = Date.now();
      const MS_24H = 24 * 60 * 60 * 1000;
      result = result.filter((device) => {
        for (const f of quickFilters) {
          if (f === 'active') {
            const lastSeen = device.last_seen ? new Date(device.last_seen).getTime() : 0;
            if (now - lastSeen > MS_24H) return false;
          }
          if (f === 'inactive') {
            const lastSeen = device.last_seen ? new Date(device.last_seen).getTime() : 0;
            if (now - lastSeen <= MS_24H) return false;
          }
          if (f === 'untagged') {
            if ((tagMap[String(device.id)] ?? []).length > 0) return false;
          }
          if (f === 'unknown-vendor') {
            const v = (device.vendor_label || device.vendor || '').trim();
            if (v && v.toLowerCase() !== 'unknown') return false;
          }
        }
        return true;
      });
    }

    // Filter by displayable status. Applied last so it
    // narrows AFTER search + tag + quick filters.
    if (statusFilter !== 'all') {
      result = result.filter((d) => (d.status ?? 'unknown') === statusFilter);
    }

    return result;
  }, [devices, searchQuery, tagFilter, quickFilters, tagMap, statusFilter, newOnly, isNew]);

  // Paper: the rows of the current filter, last seen first (the grid's
  // default order), and a caption that names the filter.
  const devicePrintRows = useMemo(
    () =>
      [...filteredDevices].sort(
        (a, b) => new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime(),
      ),
    [filteredDevices],
  );
  const devicePrintFilter = [
    filteredBySwitchName ? `switch ${filteredBySwitchName}` : null,
    searchQuery ? `search "${searchQuery}"` : null,
    statusFilter !== 'all' ? `status ${statusFilter}` : null,
    tagFilter.length > 0 ? `tags ${tagFilter.join(', ')}` : null,
    quickFilters.size > 0 ? `quick filters ${[...quickFilters].join(', ')}` : null,
  ]
    .filter(Boolean)
    .join('; ');
  const devicePrintCaption = devicePrintFilter
    ? `Devices (filter: ${devicePrintFilter})`
    : 'Devices (all)';

  if (error) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load devices"
        description={error.message}
        onRetry={() => refetch()}
      />
    );
  }

  // Mobile card view (rendered below sm breakpoint instead of DataGrid).
  const renderMobileCards = () => (
    <Stack spacing={1.5} data-testid="device-card-list" data-no-print="true">
      {filteredDevices.length === 0 && (
        (devices?.length ?? 0) === 0 ? (
          <EmptyState
            compact
            drawing="devices"
            title="No devices yet"
            description={
              can('scan:trigger')
                ? 'Run a scan to discover devices on your network.'
                : 'Devices appear here after the next scan.'
            }
            action={scanAction}
          />
        ) : (
          <EmptyState
            compact
            drawing="search"
            title="No devices match your filters"
            description="Adjust the search, tag, or status filters to see more devices."
          />
        )
      )}
      {filteredDevices.map((device) => {
        const familyKey = (device.os_family || 'unknown').toLowerCase();
        const familyInfo = OS_FAMILY_LABEL[familyKey] || OS_FAMILY_LABEL.unknown;
        return (
          <Card key={device.id} variant="outlined">
            <CardContent sx={{ pb: '12px !important' }}>
              <Box
                sx={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "flex-start"
                }}>
                <Box>
                  <Typography variant="mono" component="div" sx={{ fontWeight: 600 }}>
                    {device.mac_address}
                    {isNew(device.first_seen) && <NewMark />}
                  </Typography>
                  <Typography variant="body2" sx={{
                    color: "text.secondary"
                  }}>
                    {device.ip_address || '-'}
                  </Typography>
                </Box>
                <Chip
                  icon={device.is_active ? <ActiveIcon /> : <InactiveIcon />}
                  label={device.is_active ? 'Active' : 'Inactive'}
                  color={device.is_active ? 'success' : 'default'}
                  size="small"
                />
              </Box>
              <Divider sx={{ my: 1 }} />
              <Box
                sx={{
                  display: "flex",
                  flexDirection: "column",
                  gap: 0.5
                }}>
                {device.hostname && (
                  <Typography variant="body2">
                    <strong>Hostname:</strong> {device.hostname}
                  </Typography>
                )}
                {(device.vendor_label || device.vendor) && (
                  <Box
                    sx={{
                      display: "flex",
                      alignItems: "center",
                      gap: 0.5,
                      flexWrap: "wrap"
                    }}>
                    <Typography variant="body2">
                      <strong>Vendor:</strong> {device.vendor_label || device.vendor}
                    </Typography>
                    <Chip
                      size="small"
                      label={familyInfo.label}
                      color={familyInfo.color}
                      variant={familyKey === 'unknown' ? 'outlined' : 'filled'}
                      sx={{ height: 16, fontSize: '0.65rem' }}
                    />
                  </Box>
                )}
                {device.os_version && (
                  <Typography variant="body2">
                    <strong>OS version:</strong> {device.os_version}
                  </Typography>
                )}
                {device.port && (
                  <Typography variant="body2">
                    <strong>Switch port:</strong> {device.port}
                    {device.vlan ? ` (VLAN ${device.vlan})` : ''}
                  </Typography>
                )}
              </Box>
              <Box sx={{
                mt: 1
              }}>
                <DeviceTagsChip deviceId={device.id} maxVisible={3} compact />
              </Box>
              <Box
                sx={{
                  display: "flex",
                  justifyContent: "flex-end",
                  mt: 1,
                  gap: 1
                }}>
                <Tooltip title="View change history">
                  <IconButton color="primary" size="small" onClick={() => handleViewHistory(device)} aria-label={`View history for device ${device.mac_address}`}>
                    <HistoryIcon />
                  </IconButton>
                </Tooltip>
                {canWrite && (
                  <Tooltip title="Delete device">
                    <IconButton color="error" size="small" onClick={() => handleDelete(device.id)} aria-label={`Delete device ${device.mac_address}`}>
                      <DeleteIcon />
                    </IconButton>
                  </Tooltip>
                )}
              </Box>
            </CardContent>
          </Card>
        );
      })}
    </Stack>
  );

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
            Devices
          </Typography>
          <FeatureHint hint="devices" />
        </Box>
        <Box
          data-no-print="true"
          sx={{
            display: "flex",
            gap: 2,
            flexWrap: "wrap",
            alignItems: "center"
          }}>
          <PageSettingsLink
            target="organization"
            label="Open Organization Settings (default device tags, retention)"
            size="small"
          />
          <Tooltip title="Page help and tour">
            <IconButton
              onClick={() => setHelpOpen(true)}
              aria-label="Open Devices help"
              size="small"
            >
              <HelpIcon />
            </IconButton>
          </Tooltip>
          {canWrite && (
            <Tooltip title="Classify only devices that have not yet been categorised (device_kind is null)">
              <span>
                <Button
                  variant="outlined"
                  startIcon={<ClassifyUnclassifiedIcon />}
                  onClick={handleClassifyUnclassified}
                  disabled={classifyingUnclassified}
                  aria-label="Re-classify all unclassified"
                >
                  {classifyingUnclassified ? 'Classifying...' : 'Re-classify all unclassified'}
                </Button>
              </span>
            </Tooltip>
          )}
          {canWrite && (
            <Tooltip title="Re-run OS and vendor classification on all devices (admin only)">
              <span data-tour="devices-reclassify">
                <Button
                  variant="outlined"
                  startIcon={<ClassifyIcon />}
                  onClick={() => setClassifyConfirmOpen(true)}
                  disabled={classifying}
                  aria-label="Re-classify all devices"
                >
                  {classifying ? 'Classifying...' : 'Re-classify all'}
                </Button>
              </span>
            </Tooltip>
          )}
          <Tooltip title="Download all devices as a CSV file" describeChild>
            <Button
              variant="outlined"
              startIcon={<DownloadIcon />}
              onClick={handleExportCsv}
              data-tour="devices-export"
            >
              Export CSV
            </Button>
          </Tooltip>
          <PrintButton title="Print the devices of the current filter, or save them as a PDF" />
          <Tooltip title="Refresh the device list">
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
      </Box>
      {/* Switch filter chip - shown when navigated from SwitchDetail */}
      {switchIdFilter != null && (
        <Box data-no-print="true" data-testid="switch-filter-banner" sx={{
          mb: 2
        }}>
          <Chip
            icon={<FilterListIcon />}
            label={
              filteredBySwitchName
                ? `Filtered by switch: ${filteredBySwitchName}`
                : `Filtered by switch: #${switchIdFilter}`
            }
            onDelete={clearSwitchFilter}
            color="primary"
            variant="outlined"
            aria-label="Remove switch filter"
          />
        </Box>
      )}
      {newOnly && (
        <Box data-no-print="true" data-testid="new-filter-banner" sx={{ mb: 2 }}>
          <Chip
            icon={<FilterListIcon />}
            label="New since your last visit"
            onDelete={() => {
              window.location.hash = '#/devices';
              setNewOnly(false);
            }}
            color="primary"
            variant="outlined"
            aria-label="Remove last visit filter"
          />
        </Box>
      )}
      {/* Bulk action bar - visible only when rows are selected */}
      <Box data-no-print="true">
        <BulkActionBar
          selectedCount={selectedIds.length}
          onBulkAction={handleBulkAction}
          onClear={() => setSelectedIds([])}
          disabled={bulkActing}
        />
        {/* "Tag selected" button - shown when rows are selected */}
        {selectedIds.length > 0 && (
          <Box sx={{ mb: 1 }}>
            <Tooltip title="Add or remove tags on all selected devices">
              <Button
                size="small"
                variant="outlined"
                startIcon={<TagIcon />}
                onClick={() => setBulkTagOpen(true)}
                aria-label="Tag selected"
              >
                Tag selected
              </Button>
            </Tooltip>
          </Box>
        )}
      </Box>
      <Paper sx={{ mb: 2, p: 2 }} data-no-print="true">
        <Box
          sx={{
            display: "flex",
            flexDirection: "column",
            gap: 1.5
          }}>
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 1.5
            }}>
            <TextField
              fullWidth
              variant="outlined"
              placeholder="Search by MAC, IP, Vendor, Hostname, Port, or VLAN..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              data-tour="devices-search"
            />
            {/* Filter by status. */}
            <TextField
              select
              size="small"
              label="Status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as 'all' | EntityStatus)}
              sx={{ minWidth: 160 }}
              data-testid="devices-status-filter"
            >
              {STATUS_FILTER_OPTIONS.map((opt) => (
                <MenuItem key={opt.value} value={opt.value}>
                  {opt.label}
                </MenuItem>
              ))}
            </TextField>
          </Box>

          {/* Tag filter bar */}
          <Box data-tour="devices-tag-filter">
            <Box
              sx={{
                display: "flex",
                alignItems: "center",
                gap: 1,
                flexWrap: "wrap"
              }}>
              <TagIcon fontSize="small" color="action" />
              <Typography
                variant="body2"
                sx={{
                  color: "text.secondary",
                  mr: 0.5
                }}>
                Filter by tag:
              </Typography>
              {tagFilter.map((tag) => (
                <Chip
                  key={tag}
                  label={tag}
                  size="small"
                  onDelete={() => setTagFilter((prev) => prev.filter((t) => t !== tag))}
                />
              ))}
              <TextField
                size="small"
                variant="outlined"
                placeholder="Add tag filter..."
                value={tagFilterInput}
                onChange={(e) => setTagFilterInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && tagFilterInput.trim()) {
                    const trimmed = tagFilterInput.trim();
                    if (!tagFilter.includes(trimmed)) {
                      setTagFilter((prev) => [...prev, trimmed]);
                    }
                    setTagFilterInput('');
                  }
                  if (e.key === 'Escape') {
                    setTagFilterInput('');
                  }
                }}
                sx={{ width: 160 }}
                slotProps={{
                  htmlInput: { 'aria-label': 'Tag filter input' }
                }}
              />
              {tagFilter.length > 0 && (
                <Button
                  size="small"
                  onClick={() => setTagFilter([])}
                >
                  Clear
                </Button>
              )}
            </Box>
          </Box>
        </Box>
      </Paper>
      {/* Quick filter chips */}
      <Box
        data-no-print="true"
        data-testid="quick-filter-chips"
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 1,
          flexWrap: "wrap",
          mb: 1.5
        }}>
        <Chip
          label="Active (24h)"
          color={quickFilters.has('active') ? 'success' : 'default'}
          variant={quickFilters.has('active') ? 'filled' : 'outlined'}
          onClick={() => toggleQuickFilter('active')}
          size="small"
          aria-pressed={quickFilters.has('active')}
        />
        <Chip
          label="Inactive"
          color={quickFilters.has('inactive') ? 'warning' : 'default'}
          variant={quickFilters.has('inactive') ? 'filled' : 'outlined'}
          onClick={() => toggleQuickFilter('inactive')}
          size="small"
          aria-pressed={quickFilters.has('inactive')}
        />
        <Chip
          label="Untagged"
          color={quickFilters.has('untagged') ? 'primary' : 'default'}
          variant={quickFilters.has('untagged') ? 'filled' : 'outlined'}
          onClick={() => toggleQuickFilter('untagged')}
          size="small"
          aria-pressed={quickFilters.has('untagged')}
        />
        <Chip
          label="Unknown vendor"
          color={quickFilters.has('unknown-vendor') ? 'secondary' : 'default'}
          variant={quickFilters.has('unknown-vendor') ? 'filled' : 'outlined'}
          onClick={() => toggleQuickFilter('unknown-vendor')}
          size="small"
          aria-pressed={quickFilters.has('unknown-vendor')}
        />
        {quickFilters.size > 0 && (
          <Chip
            label="Clear filters"
            variant="outlined"
            size="small"
            onDelete={() => setQuickFilters(new Set())}
            onClick={() => setQuickFilters(new Set())}
            color="error"
          />
        )}
      </Box>
      {/* Render card list on mobile, DataGrid above sm.
          When the (filtered) list is empty and not loading, render the
          EmptyState in place of the grid: an empty role="grid" with only a
          no-rows overlay has no row children and fails the axe
          aria-required-children rule. */}
      {isMobile ? renderMobileCards() : filteredDevices.length === 0 && !loading ? (
        <Paper sx={{ width: '100%' }}>
          {(devices?.length ?? 0) === 0 ? (
            <EmptyState
              drawing="devices"
              title="No devices yet"
              description={
                can('scan:trigger')
                  ? 'Run a scan to discover devices on your network.'
                  : 'Devices appear here after the next scan.'
              }
              action={scanAction}
            />
          ) : (
            <EmptyState
              drawing="search"
              title="No devices match your filters"
              description="Adjust the search, tag, or status filters to see more devices."
            />
          )}
        </Paper>
      ) : (
        <Paper sx={{ height: 600, width: '100%' }} data-no-print="true">
          <DataGrid
            rows={filteredDevices}
            columns={columns}
            loading={loading}
            checkboxSelection={canWrite}
            disableRowSelectionOnClick
            onRowSelectionModelChange={(newModel: GridRowSelectionModel) => {
              // Pass the visible (filtered) rows so the "select all" header
              // checkbox - which produces an `exclude`-typed model - expands
              // to the right set of IDs rather than collapsing to [].
              setSelectedIds(extractSelectedIds(newModel, filteredDevices));
            }}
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
              columns: {
                columnVisibilityModel: DEVICE_HIDDEN_COLUMNS,
              },
            }}
            pageSizeOptions={[10, 25, 50, 100]}
          />
        </Paper>
      )}
      {/* Paper and PDF: all devices of the current filter, last seen first. */}
      <PrintTable
        caption={devicePrintCaption}
        columns={DEVICE_PRINT_COLUMNS}
        rows={devicePrintRows}
        rowKey={(d) => d.id}
        emptyText="No devices match the filter."
        data-testid="devices-print-table"
      />
      <DeviceTimelineDrawer
        device={historyDevice}
        open={historyOpen}
        onClose={() => setHistoryOpen(false)}
      />
      {/* Re-classify confirmation dialog */}
      <Dialog
        open={classifyConfirmOpen}
        onClose={() => setClassifyConfirmOpen(false)}
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle>Re-classify all devices</DialogTitle>
        <DialogContent>
          <Typography>
            This will re-run OS and vendor classification on every device row using
            OUI lookup and hostname pattern matching. No network calls are made.
            Continue?
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setClassifyConfirmOpen(false)}>Cancel</Button>
          <Button
            variant="contained"
            onClick={handleReclassify}
            aria-label="Confirm re-classify all"
          >
            Re-classify
          </Button>
        </DialogActions>
      </Dialog>
      {/* Bulk action feedback snackbar */}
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
      {/* Bulk tag dialog */}
      <BulkTagDialog
        open={bulkTagOpen}
        selectedDeviceIds={selectedIds}
        onClose={() => setBulkTagOpen(false)}
        onSuccess={handleBulkTagSuccess}
      />
      {/* Device kind override menu - anchored to the chip the user clicked */}
      {kindMenuDevice && (
        <DeviceKindOverrideMenu
          anchorEl={kindMenuAnchor}
          device={kindMenuDevice}
          onClose={() => {
            setKindMenuAnchor(null);
            setKindMenuDevice(null);
          }}
          onUpdated={handleKindUpdated}
        />
      )}
      {/* Context help drawer */}
      <ContextHelpDrawer
        open={helpOpen}
        page="devices"
        onClose={() => setHelpOpen(false)}
        onStartTour={() => setTourActive(true)}
        hasTour={devicesTourSteps.length > 0}
      />
      {/* Page tour */}
      {tourActive && devicesTourSteps.length > 0 && (
        <PageTour
          steps={devicesTourSteps}
          pageKey="devices"
          onClose={() => setTourActive(false)}
        />
      )}
    </Box>
  );
};
