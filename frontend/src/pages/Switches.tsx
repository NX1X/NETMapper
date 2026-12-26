// Switches Management Page
// Includes SSH key auth UI (auth_method radio + key fields + has_ssh_key chip).
// Column definitions live in Switches.columns.ts; ImportDialog lives in Switches.dialog.tsx.

import React, { useEffect, useRef, useState } from 'react';
import {
  Box,
  Button,
  Card,
  CardContent,
  CircularProgress,
  Chip,
  Divider,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  FormControlLabel,
  FormLabel,
  IconButton,
  MenuItem,
  Paper,
  Radio,
  RadioGroup,
  TextField,
  Typography,
  Alert,
  Tooltip,
  Stack,
  useTheme,
} from '@mui/material';
import useMediaQuery from '@mui/material/useMediaQuery';
import {
  Add as AddIcon,
  Edit as EditIcon,
  Delete as DeleteIcon,
  FileUpload as FileUploadIcon,
  Refresh as RefreshIcon,
  PlayArrow as ScanIcon,
  Key as KeyIcon,
  // Book icon for the help panel; the "?" next to the title is the hint.
  MenuBookOutlined as HelpIcon,
  RotateRight as RotateIcon,
  Security as SecurityIcon,
} from '@mui/icons-material';
import { ContextHelpDrawer } from '../components/ContextHelpDrawer';
import { subscribeAddSwitch, takeAddSwitchRequest } from '../services/paletteHandoff';
import { FeatureHint } from '../components/FeatureHint';
import { PageTour } from '../components/PageTour';
import { EmptyState } from '../components/EmptyState';
import { PageSettingsLink } from '../components/PageSettingsLink';
import { getTourForPage, isTourSeen } from '../hooks/usePageTours';
import { DataGrid, type GridRowSelectionModel } from '@mui/x-data-grid';
import {
  sshHostKeyApi,
  switchApi,
  switchRotationApi,
  switchSshProfileApi,
} from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { useToast } from '../hooks/useToast';
import { usePermissions } from '../hooks/usePermissions';
import type {
  Switch,
  SwitchInput,
  EntityStatus,
  GlobalSshProfile,
  SshHostKeyRefusal,
} from '../types';
import { DEVICE_TYPES, SNMP_CLEAR_TEXT_DEVICE_TYPES, sshHostKeyRefusalFrom } from '../types';
import { formatDistanceToNow } from 'date-fns';
import { makeSwitchColumns } from './Switches.columns';
import { ImportDialog } from './Switches.dialog';
import { StatusChip } from '../components/StatusChip';
import { SshHostKeyStatusChip } from '../components/SshHostKeyStatusChip';
import { SshProfileChip, SshProfileSelect } from '../components/SshProfileField';
import { BulkSshProfileDialog } from '../components/BulkSshProfileDialog';
import {
  effectiveProfile,
  portForProfileChange,
  supportsLegacy,
  supportsTelnet,
} from '../utils/sshProfile';
import { STATUS_FILTER_OPTIONS } from '../components/statusChipOptions';
import { hostKeyActionError, hostKeyErrorText } from '../utils/sshHostKey';
import { MONO_CLASS } from '../theme/tokens';
import { PrintButton } from '../components/print/PrintButton';
import { PrintTable } from '../components/print/PrintTable';
import { SWITCH_PRINT_COLUMNS } from '../components/print/printColumns';
import type { StartScanOptions } from '../hooks/useStartScan';

interface SwitchesProps {
  /** Whether a scan is currently in-flight (controls button disabled state). */
  scanning: boolean;
  /**
   * Start a network scan, or a scan of options.switchIds only. Provided by
   * App.tsx from the global useStartScan instance (AppBar progress chip).
   */
  handleScan: (options?: StartScanOptions) => Promise<void>;
  /** Optional callback to open the per-switch detail page. */
  onNavigateToDetail?: (switchId: number) => void;
  /** Offers "Trust and retry" when adding a switch is refused by its host key. */
  canManageSshHostKeys?: boolean;
}

export const Switches: React.FC<SwitchesProps> = ({
  scanning,
  handleScan,
  onNavigateToDetail,
  canManageSshHostKeys = false,
}) => {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('sm'));
  const pushToast = useToast();
  // Hide what the user cannot run; the API still checks every request.
  const { can } = usePermissions();
  const canWrite = can('switches:write');
  const canScan = can('scan:trigger');

  const [importDialogOpen, setImportDialogOpen] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingSwitch, setEditingSwitch] = useState<Switch | null>(null);
  const [formData, setFormData] = useState<SwitchInput>({
    name: '',
    ip_address: '',
    username: '',
    password: '',
    device_type: null,
    port: 22,
    auth_method: 'password',
    ssh_profile: 'default',
  });
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  // Global default SSH profile (GET /switches/ssh-profile) for the
  // "Default (strict)" label. Strict until loaded, and on older servers.
  const [globalSshDefault, setGlobalSshDefault] = useState<GlobalSshProfile>('strict');
  const [bulkSshOpen, setBulkSshOpen] = useState(false);
  // SNMP v1 / v2c: the community travels in clear text (warned in the form).
  const isClearTextSnmp = SNMP_CLEAR_TEXT_DEVICE_TYPES.includes(formData.device_type ?? '');
  // SSH key auth state
  const [authMethod, setAuthMethod] = useState<'password' | 'ssh_key'>('password');
  const [sshKeyPrivate, setSshKeyPrivate] = useState('');
  const [sshKeyPassphrase, setSshKeyPassphrase] = useState('');
  const [showReplaceKey, setShowReplaceKey] = useState(false);
  // Set when POST /switches answered 409 because the SSH host key check
  // refused the device during auto-detect.
  const [hostKeyRefusal, setHostKeyRefusal] = useState<SshHostKeyRefusal | null>(null);
  const [trustRetryBusy, setTrustRetryBusy] = useState(false);
  // Show the key fields unless we edit a switch that already has a stored key
  // and the user has not asked to replace it.
  const needKeyInput = showReplaceKey || !editingSwitch?.has_ssh_key;

  const { data: switches, loading, error, refetch } = usePolling<Switch[]>(
    switchApi.getAll,
    { interval: 10000, enabled: true }
  );

  // Status filter for the "Filter by status" dropdown.
  const [statusFilter, setStatusFilter] = useState<'all' | EntityStatus>('all');
  const filteredSwitches = React.useMemo(() => {
    if (!switches) return [];
    if (statusFilter === 'all') return switches;
    return switches.filter((s) => (s.status ?? 'unknown') === statusFilter);
  }, [switches, statusFilter]);

  // Row selection for bulk rotation.
  // GridRowSelectionModel v8: { type: 'include'|'exclude', ids: Set<GridRowId> }.
  const [selectionModel, setSelectionModel] = useState<GridRowSelectionModel>({ type: 'include', ids: new Set() });
  const [rotating, setRotating] = useState(false);

  // Derive the numeric IDs from the include-type selection model.
  // Exclude-type (select-all) is treated as "none selected" for safety.
  const selectedRowIds: number[] = selectionModel.type === 'include'
    ? Array.from(selectionModel.ids).filter((id): id is number => typeof id === 'number')
    : [];
  // "Scan selected" sends only active switches: POST /scan refuses a
  // disabled switch with 400.
  const selectedActiveIds: number[] = (switches ?? [])
    .filter((sw) => sw.is_active && selectedRowIds.includes(sw.id))
    .map((sw) => sw.id);
  const selectedDisabledCount = selectedRowIds.length - selectedActiveIds.length;
  const handleScanSelected = () => {
    if (selectedActiveIds.length === 0) return;
    void handleScan({ switchIds: selectedActiveIds });
  };

  const [helpOpen, setHelpOpen] = useState(false);
  const [tourActive, setTourActive] = useState(false);
  const switchesTourSteps = getTourForPage('switches', can) ?? [];

  // Auto-fire the tour on first visit.
  useEffect(() => {
    if (switchesTourSteps.length > 0 && !isTourSeen('switches')) {
      setTourActive(true);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Read the global default SSH profile on load and whenever a dialog that
  // shows it opens (an admin may have changed it meanwhile).
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const defaults = await switchSshProfileApi.getDefaults();
        if (active && defaults?.default) setGlobalSshDefault(defaults.default);
      } catch {
        // Older server or no access: keep strict, the server default.
      }
    })();
    return () => {
      active = false;
    };
  }, [dialogOpen, bulkSshOpen]);

  const handleOpenDialog = (switchToEdit?: Switch) => {
    if (switchToEdit) {
      setEditingSwitch(switchToEdit);
      const method = switchToEdit.auth_method ?? 'password';
      setAuthMethod(method);
      setSshKeyPrivate('');
      setSshKeyPassphrase('');
      setShowReplaceKey(false);
      // GET /switches returns username and port, so prefill them. They can
      // still be missing (older server, legacy row with no port). Blank means
      // "keep the stored value" on update. Secrets are never returned.
      setFormData({
        name: switchToEdit.name,
        ip_address: switchToEdit.ip_address,
        username: switchToEdit.username ?? '',
        password: '',
        device_type: switchToEdit.device_type ?? null,
        port: switchToEdit.port ?? undefined,
        auth_method: method,
        ssh_profile: switchToEdit.ssh_profile ?? 'strict',
      });
    } else {
      setEditingSwitch(null);
      setAuthMethod('password');
      setSshKeyPrivate('');
      setSshKeyPassphrase('');
      setShowReplaceKey(false);
      setFormData({
        name: '',
        ip_address: '',
        username: '',
        password: '',
        device_type: null,
        port: 22,
        auth_method: 'password',
        ssh_profile: 'default',
      });
    }
    setFormErrors({});
    setHostKeyRefusal(null);
    setDialogOpen(true);
  };

  // "Add switch" in the command palette (services/paletteHandoff.ts): open
  // the dialog when the page loads with a request, or when one arrives
  // while the page is open.
  const openAddDialogRef = useRef(handleOpenDialog);
  useEffect(() => {
    openAddDialogRef.current = handleOpenDialog;
  });
  useEffect(() => {
    if (!canWrite) return;
    const openIfRequested = () => {
      if (takeAddSwitchRequest()) openAddDialogRef.current();
    };
    const timer = setTimeout(openIfRequested, 0);
    const unsubscribe = subscribeAddSwitch(openIfRequested);
    return () => {
      clearTimeout(timer);
      unsubscribe();
    };
  }, [canWrite]);

  const handleCloseDialog = () => {
    setDialogOpen(false);
    setEditingSwitch(null);
    setFormErrors({});
    setHostKeyRefusal(null);
    setAuthMethod('password');
    setSshKeyPrivate('');
    setSshKeyPassphrase('');
    setShowReplaceKey(false);
  };

  const validateForm = (): boolean => {
    const errors: Record<string, string> = {};

    if (!formData.name.trim()) {
      errors.name = 'Name is required';
    }

    if (!formData.ip_address.trim()) {
      errors.ip_address = 'IP Address is required';
    } else if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(formData.ip_address)) {
      errors.ip_address = 'Invalid IP Address format';
    }

    // For edit, a blank username keeps the stored one.
    if (!editingSwitch && !formData.username.trim()) {
      errors.username = 'Username is required';
    }

    if (authMethod === 'password') {
      // For a new switch, password is required. For edit, blank = keep existing.
      if (!editingSwitch && !formData.password.trim()) {
        errors.password = 'Password is required';
      }
    } else {
      // ssh_key: key is required for new switches, and for an edit of a switch
      // that has no stored key. Otherwise it is only required when the user
      // explicitly requested a key replacement.
      if (!editingSwitch && !sshKeyPrivate.trim()) {
        errors.ssh_key_private = 'SSH private key (PEM) is required';
      } else if (editingSwitch && needKeyInput && !sshKeyPrivate.trim()) {
        errors.ssh_key_private = 'Enter the new SSH private key (PEM)';
      }
    }

    if (formData.port && (formData.port < 1 || formData.port > 65535)) {
      errors.port = 'Port must be between 1 and 65535';
    }

    // The select shows why; the server would answer 422.
    if (formData.ssh_profile === 'telnet' && !supportsTelnet(formData.device_type)) {
      errors.ssh_profile = 'Telnet is not available for this device type';
    }
    if (formData.ssh_profile === 'legacy' && !supportsLegacy(formData.device_type)) {
      errors.ssh_profile = 'Legacy is not available for this device type';
    }

    setFormErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const handleSubmit = async () => {
    if (!validateForm()) return;
    setHostKeyRefusal(null);

    try {
      if (editingSwitch) {
        // Omitted fields keep their stored values on the server.
        const updateData: Partial<SwitchInput> = {
          name: formData.name,
          ip_address: formData.ip_address,
          device_type: formData.device_type || null,
          auth_method: authMethod,
        };
        if (formData.username.trim()) updateData.username = formData.username;
        if (formData.port) updateData.port = formData.port;
        // Sent only when changed: the server audits a move to compat,
        // legacy or telnet.
        if (formData.ssh_profile && formData.ssh_profile !== (editingSwitch.ssh_profile ?? 'strict')) {
          updateData.ssh_profile = formData.ssh_profile;
        }
        if (authMethod === 'password') {
          if (formData.password) updateData.password = formData.password;
        } else {
          // ssh_key: only include key fields when the user entered a new key
          if (needKeyInput && sshKeyPrivate) {
            updateData.ssh_key_private = sshKeyPrivate;
            if (sshKeyPassphrase) updateData.ssh_key_passphrase = sshKeyPassphrase;
          }
        }
        await switchApi.update(editingSwitch.id, updateData);
      } else {
        const createData: SwitchInput = {
          ...formData,
          device_type: formData.device_type || null,
          auth_method: authMethod,
        };
        if (authMethod === 'ssh_key') {
          createData.ssh_key_private = sshKeyPrivate;
          if (sshKeyPassphrase) createData.ssh_key_passphrase = sshKeyPassphrase;
          // password is not sent for ssh_key auth
          createData.password = '';
        }
        await switchApi.create(createData);
      }
      refetch();
      handleCloseDialog();
    } catch (err) {
      // ApiError carries status and the parsed body (read by shape).
      const apiErr = err as { status?: unknown; data?: unknown } | null;
      const refusal =
        apiErr && apiErr.status === 409 ? sshHostKeyRefusalFrom(apiErr.data) : null;
      if (refusal) {
        // Shown in its own block with the fingerprint; no generic error.
        setHostKeyRefusal(refusal);
        setFormErrors({});
        return;
      }
      setFormErrors({
        submit: err instanceof Error ? err.message : 'Failed to save switch',
      });
    }
  };

  // Trust the key the device presented (it is pending in the store under
  // its host and port), then submit the form again.
  const handleTrustAndRetry = async () => {
    const refusal = hostKeyRefusal;
    if (!refusal?.fingerprint) return;
    setTrustRetryBusy(true);
    try {
      const keys = await sshHostKeyApi.list({ host: refusal.host });
      const match = keys.find(
        (k) =>
          k.port === refusal.port &&
          k.id != null &&
          k.pending?.fingerprint_sha256 === refusal.fingerprint,
      );
      if (!match || match.id == null) {
        setFormErrors({
          submit:
            'The refused key is no longer pending for this device. It may have changed again. Click Add to try again and check the new fingerprint.',
        });
        setHostKeyRefusal(null);
        return;
      }
      await sshHostKeyApi.trust(match.id, refusal.fingerprint);
      pushToast(`SSH host key of ${refusal.host}:${refusal.port} trusted.`, 'success');
      setHostKeyRefusal(null);
      await handleSubmit();
    } catch (err) {
      setFormErrors({ submit: hostKeyActionError(err) });
    } finally {
      setTrustRetryBusy(false);
    }
  };

  const handleDelete = async (id: number) => {
    if (confirm('Are you sure you want to delete this switch?')) {
      try {
        await switchApi.delete(id);
        refetch();
      } catch (err) {
        alert('Failed to delete switch: ' + (err instanceof Error ? err.message : 'Unknown error'));
      }
    }
  };

  // Bulk mark-rotated for selected switches
  const handleBulkRotate = async () => {
    if (selectedRowIds.length === 0) return;
    setRotating(true);
    try {
      const result = await switchRotationApi.bulkMarkRotated({ switch_ids: selectedRowIds });
      pushToast(
        `Marked ${result.updated} switch${result.updated !== 1 ? 'es' : ''} as rotated.`,
        'success',
      );
      setSelectionModel({ type: 'include', ids: new Set() });
      refetch();
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'Failed to mark switches as rotated.',
        'error',
      );
    } finally {
      setRotating(false);
    }
  };

  // Columns are defined in Switches.columns.ts; assembled here
  // with useMemo so the array reference is stable across re-renders that
  // don't change the callbacks.
  const columns = React.useMemo(
    () =>
      makeSwitchColumns({
        onEdit: handleOpenDialog,
        onDelete: handleDelete,
        onOpenDetail: onNavigateToDetail ? (sw) => onNavigateToDetail(sw.id) : undefined,
        canWrite,
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [canWrite],
  );

  if (error) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load switches"
        description={error.message}
        onRetry={() => refetch()}
      />
    );
  }

  // One empty state for the grid and the mobile cards: no switches at all
  // (Add Switch when allowed), or none matching the status filter.
  const renderEmptyState = (compact: boolean) =>
    (switches?.length ?? 0) > 0 && statusFilter !== 'all' ? (
      <EmptyState
        compact={compact}
        drawing="search"
        title="No switches match the filter"
        description="Choose another status to see more switches."
      />
    ) : (
      <EmptyState
        compact={compact}
        drawing="switch"
        title="No switches configured"
        description={
          canWrite
            ? 'Add a switch to start scanning your network.'
            : 'Ask an administrator to add a switch.'
        }
        action={
          canWrite ? { label: 'Add your first switch', onClick: () => handleOpenDialog() } : undefined
        }
      />
    );

  const renderMobileCards = () => (
    <Stack spacing={1.5} data-testid="switch-card-list" data-no-print="true">
      {(!filteredSwitches || filteredSwitches.length === 0) && renderEmptyState(true)}
      {filteredSwitches.map((sw) => (
        <Card key={sw.id} variant="outlined">
          <CardContent sx={{ pb: '12px !important' }}>
            <Box
              sx={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "flex-start"
              }}>
              <Box>
                <Typography variant="subtitle2">{sw.name}</Typography>
                <Typography
                  variant="mono"
                  component="div"
                  sx={{ color: "text.secondary" }}>
                  {sw.ip_address}
                </Typography>
              </Box>
              {/* Status chip drives the visible state; is_active
                  is shown further down as an "Enabled" line so the two
                  concepts do not collide. */}
              <StatusChip
                status={sw.status}
                tooltip={sw.last_scan_error ?? undefined}
                dense
              />
            </Box>
            <Divider sx={{ my: 1 }} />
            <Box
              sx={{
                display: "flex",
                flexDirection: "column",
                gap: 0.5
              }}>
              {sw.device_type && (
                <Typography variant="body2">
                  <strong>Type:</strong>{' '}
                  {DEVICE_TYPES.find((dt) => dt.value === sw.device_type)?.label ?? sw.device_type}
                </Typography>
              )}
              <Box sx={{ alignSelf: 'flex-start' }}>
                <SshHostKeyStatusChip
                  status={sw.ssh_host_key_status}
                  onOpen={onNavigateToDetail ? () => onNavigateToDetail(sw.id) : undefined}
                />
              </Box>
              {(() => {
                // The chip follows the effective profile ("default" resolved).
                const profile =
                  sw.ssh_profile_effective ??
                  effectiveProfile(sw.ssh_profile, globalSshDefault, sw.device_type);
                return profile !== 'strict' ? (
                  <Box sx={{ alignSelf: 'flex-start' }}>
                    <SshProfileChip profile={profile} />
                  </Box>
                ) : null;
              })()}
              {(sw.has_ssh_key || sw.auth_method === 'ssh_key') ? (
                <Chip icon={<KeyIcon />} label="SSH key" size="small" color="info" variant="outlined" sx={{ alignSelf: 'flex-start' }} />
              ) : (
                <Typography variant="caption" sx={{
                  color: "text.secondary"
                }}>Password auth</Typography>
              )}
              {sw.last_scan && (
                <Typography variant="body2">
                  <strong>Last scan:</strong>{' '}
                  {(() => { try { return formatDistanceToNow(new Date(sw.last_scan), { addSuffix: true }); } catch { return sw.last_scan; } })()}
                </Typography>
              )}
            </Box>
            <Box
              sx={{
                display: "flex",
                justifyContent: "flex-end",
                mt: 1,
                gap: 1
              }}>
              {canWrite && (
                <>
                  <Tooltip title="Edit switch">
                    <IconButton color="primary" size="small" onClick={() => handleOpenDialog(sw)} aria-label={`Edit switch ${sw.name}`}>
                      <EditIcon />
                    </IconButton>
                  </Tooltip>
                  <Tooltip title="Delete switch">
                    <IconButton color="error" size="small" onClick={() => handleDelete(sw.id)} aria-label={`Delete switch ${sw.name}`}>
                      <DeleteIcon />
                    </IconButton>
                  </Tooltip>
                </>
              )}
            </Box>
          </CardContent>
        </Card>
      ))}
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
            Switches
          </Typography>
          <FeatureHint hint="switches" />
        </Box>
        <Box
          sx={{
            display: "flex",
            gap: 2,
            alignItems: "center",
            flexWrap: "wrap"
          }}>
          <PageSettingsLink
            target="schedules"
            label="Open Scan Schedules settings"
            size="small"
          />
          <Tooltip title="Page help and tour">
            <IconButton
              onClick={() => setHelpOpen(true)}
              aria-label="Open Switches help"
              size="small"
            >
              <HelpIcon />
            </IconButton>
          </Tooltip>
          {canScan && (
            <Tooltip title="Manually trigger a scan of all active switches">
              <span data-tour="switches-scan">
                <Button
                  variant="contained"
                  color="primary"
                  startIcon={scanning ? <CircularProgress size={20} color="inherit" /> : <ScanIcon />}
                  onClick={() => void handleScan()}
                  disabled={scanning}
                >
                  {scanning ? 'Scanning...' : 'Start Scan'}
                </Button>
              </span>
            </Tooltip>
          )}
          {canWrite && (
            <Tooltip title="Add a new switch to the inventory" describeChild>
              <Button
                variant="contained"
                startIcon={<AddIcon />}
                onClick={() => handleOpenDialog()}
                data-tour="switches-add"
              >
                Add Switch
              </Button>
            </Tooltip>
          )}
          {canWrite && (
            <Tooltip title="Import switches from a CSV, JSON, or YAML file">
              <Button
                variant="outlined"
                startIcon={<FileUploadIcon />}
                onClick={() => setImportDialogOpen(true)}
                data-tour="switches-import"
              >
                Import switches
              </Button>
            </Tooltip>
          )}
          <PrintButton title="Print the switches of the current filter, or save them as a PDF" />
          <Tooltip title="Refresh the switch list">
            <span>
              <Button
                variant="outlined"
                startIcon={<RefreshIcon />}
                onClick={() => refetch()}
                disabled={loading}
              >
                Refresh
              </Button>
            </span>
          </Tooltip>
          {/* Filter by status. */}
          <TextField
            select
            size="small"
            label="Status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | EntityStatus)}
            sx={{ minWidth: 160 }}
            data-testid="switches-status-filter"
          >
            {STATUS_FILTER_OPTIONS.map((opt) => (
              <MenuItem key={opt.value} value={opt.value}>
                {opt.label}
              </MenuItem>
            ))}
          </TextField>
        </Box>
      </Box>
      {/* Bulk rotation action bar */}
      {!isMobile && canWrite && selectedRowIds.length > 0 && (
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            gap: 2,
            mb: 2,
            px: 2,
            py: 1,
            bgcolor: 'primary.50',
            border: 1,
            borderColor: 'primary.200',
            borderRadius: 1,
            flexWrap: 'wrap',
          }}
        >
          <Typography
            variant="body2"
            sx={{
              fontWeight: "medium",
              flexGrow: 1
            }}>
            {selectedRowIds.length} switch{selectedRowIds.length !== 1 ? 'es' : ''} selected
          </Typography>
          {canScan && (
            <Tooltip
              title={
                selectedActiveIds.length === 0
                  ? 'Disabled switches cannot be scanned'
                  : selectedDisabledCount > 0
                    ? `Scan the ${selectedActiveIds.length} active selected switch${selectedActiveIds.length !== 1 ? 'es' : ''} now. Disabled switches are skipped.`
                    : 'Scan only the selected switches now'
              }
            >
              <span>
                <Button
                  size="small"
                  variant="outlined"
                  color="primary"
                  startIcon={scanning ? <CircularProgress size={16} color="inherit" /> : <ScanIcon />}
                  onClick={handleScanSelected}
                  disabled={scanning || rotating || selectedActiveIds.length === 0}
                  aria-label="Scan selected switches"
                >
                  Scan selected
                </Button>
              </span>
            </Tooltip>
          )}
          <Tooltip title="Record that credentials were rotated on the selected switches now">
            <Button
              size="small"
              variant="outlined"
              color="primary"
              startIcon={rotating ? <CircularProgress size={16} color="inherit" /> : <RotateIcon />}
              onClick={handleBulkRotate}
              disabled={rotating}
              aria-label="Mark selected switches rotated"
            >
              Mark rotated
            </Button>
          </Tooltip>
          <Tooltip title="Set the SSH profile of the selected switches">
            <Button
              size="small"
              variant="outlined"
              color="primary"
              startIcon={<SecurityIcon />}
              onClick={() => setBulkSshOpen(true)}
              disabled={rotating}
              aria-label="Set SSH profile of selected switches"
            >
              Set SSH profile
            </Button>
          </Tooltip>
          <Button
            size="small"
            variant="text"
            color="inherit"
            onClick={() => setSelectionModel({ type: 'include', ids: new Set() })}
            disabled={rotating}
            aria-label="Clear selection"
          >
            Clear
          </Button>
        </Box>
      )}
      {/* When the list is empty and not loading, render the EmptyState in
          place of the grid: an empty role="grid" with only a no-rows overlay
          has no row children and fails the axe aria-required-children rule. */}
      {isMobile ? renderMobileCards() : filteredSwitches.length === 0 && !loading ? (
        <Paper sx={{ width: '100%' }} data-tour="switches-grid">
          {renderEmptyState(false)}
        </Paper>
      ) : (
        <Paper sx={{ height: 600, width: '100%' }} data-tour="switches-grid" data-no-print="true">
          <DataGrid
            rows={filteredSwitches}
            columns={columns}
            loading={loading}
            checkboxSelection={canWrite}
            rowSelectionModel={selectionModel}
            onRowSelectionModelChange={(model: GridRowSelectionModel) => {
              setSelectionModel(model);
            }}
            disableRowSelectionOnClick={false}
            onRowClick={onNavigateToDetail ? (params) => {
              // Only navigate if no checkbox was clicked (avoid double-fire)
              onNavigateToDetail(params.row.id);
            } : undefined}
            sx={onNavigateToDetail ? { '& .MuiDataGrid-row': { cursor: 'pointer' } } : undefined}
            initialState={{
              pagination: {
                paginationModel: { pageSize: 25 },
              },
              sorting: {
                sortModel: [{ field: 'name', sort: 'asc' }],
              },
            }}
            pageSizeOptions={[10, 25, 50]}
          />
        </Paper>
      )}
      {/* Paper and PDF: all switches of the current filter, by name. */}
      <PrintTable
        caption={
          statusFilter === 'all'
            ? 'Switches (all)'
            : `Switches (filter: status ${statusFilter})`
        }
        columns={SWITCH_PRINT_COLUMNS}
        rows={[...filteredSwitches].sort((a, b) => a.name.localeCompare(b.name))}
        rowKey={(s) => s.id}
        emptyText="No switches match the filter."
        data-testid="switches-print-table"
      />
      <BulkSshProfileDialog
        open={bulkSshOpen}
        onClose={() => setBulkSshOpen(false)}
        switches={(switches ?? []).filter((sw) => selectedRowIds.includes(sw.id))}
        globalDefault={globalSshDefault}
        onDone={(message) => {
          pushToast(message, 'success');
          setSelectionModel({ type: 'include', ids: new Set() });
          refetch();
        }}
      />
      {/* Batch import dialog */}
      <ImportDialog
        open={importDialogOpen}
        onClose={() => setImportDialogOpen(false)}
        onImported={refetch}
      />
      {/* Add/Edit Dialog */}
      <Dialog open={dialogOpen} onClose={handleCloseDialog} maxWidth="sm" fullWidth>
        <DialogTitle>{editingSwitch ? 'Edit Switch' : 'Add Switch'}</DialogTitle>
        <DialogContent>
          {formErrors.submit && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {formErrors.submit}
            </Alert>
          )}
          {hostKeyRefusal && (
            <Alert severity="error" sx={{ mb: 2 }} data-testid="add-switch-host-key-refusal">
              <Typography variant="body2" sx={{ mb: 1 }}>
                {hostKeyErrorText(hostKeyRefusal.code, hostKeyRefusal.message)}
              </Typography>
              <Typography variant="body2">
                Endpoint:{' '}
                <Box component="span" className={MONO_CLASS}>
                  {hostKeyRefusal.host}:{hostKeyRefusal.port}
                </Box>
              </Typography>
              {hostKeyRefusal.trusted_fingerprint && (
                <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                  Trusted key:{' '}
                  <Box component="span" className={MONO_CLASS}>
                    {hostKeyRefusal.trusted_fingerprint}
                  </Box>
                </Typography>
              )}
              {hostKeyRefusal.fingerprint && (
                <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                  Presented key{hostKeyRefusal.key_type ? ` (${hostKeyRefusal.key_type})` : ''}:{' '}
                  <Box
                    component="span"
                    className={MONO_CLASS}
                    sx={{ fontWeight: 600 }}
                    data-testid="add-switch-presented-fp"
                  >
                    {hostKeyRefusal.fingerprint}
                  </Box>
                </Typography>
              )}
              {!hostKeyRefusal.fingerprint ? null : canManageSshHostKeys ? (
                <>
                  <Typography variant="body2" sx={{ mt: 1 }}>
                    Compare the presented fingerprint with the one the device shows
                    on its own console (the vendor's command that shows the SSH host
                    key fingerprint). Trust it only if they match.
                  </Typography>
                  <Button
                    sx={{ mt: 1 }}
                    variant="contained"
                    color="warning"
                    size="small"
                    onClick={() => void handleTrustAndRetry()}
                    disabled={trustRetryBusy}
                  >
                    {trustRetryBusy ? 'Trusting...' : 'Trust and retry'}
                  </Button>
                </>
              ) : (
                <Typography variant="body2" sx={{ mt: 1 }}>
                  Ask an admin to check and trust the key, then add the switch again.
                </Typography>
              )}
            </Alert>
          )}
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField
              fullWidth
              label="Name"
              value={formData.name}
              onChange={(e) => setFormData({ ...formData, name: e.target.value })}
              error={!!formErrors.name}
              helperText={formErrors.name}
              required
            />
            <Stack direction="row" spacing={2}>
              <TextField
                fullWidth
                label="IP Address"
                value={formData.ip_address}
                onChange={(e) => setFormData({ ...formData, ip_address: e.target.value })}
                error={!!formErrors.ip_address}
                helperText={formErrors.ip_address}
                placeholder="192.168.1.1"
                required
              />
              <TextField
                label="Port"
                type="number"
                value={formData.port ?? ''}
                onChange={(e) =>
                  setFormData({
                    ...formData,
                    // On edit, a blank port keeps the stored port.
                    port: parseInt(e.target.value) || (editingSwitch ? undefined : 22),
                  })
                }
                error={!!formErrors.port}
                helperText={
                  formErrors.port ||
                  (editingSwitch && formData.port === undefined ? 'Blank keeps stored port' : undefined)
                }
                sx={{ width: 120 }}
              />
            </Stack>
            <TextField
              fullWidth
              select
              label="Device Type"
              value={formData.device_type ?? ''}
              onChange={(e) =>
                setFormData({ ...formData, device_type: e.target.value || null })
              }
              helperText={
                editingSwitch
                  ? 'Leave blank to keep the stored device type.'
                  : 'Leave blank to auto-detect the vendor from the SSH banner.'
              }
            >
              <MenuItem value="">
                <em>Auto-detect</em>
              </MenuItem>
              {DEVICE_TYPES.map((type) => (
                <MenuItem key={type.value} value={type.value}>
                  {type.label}
                </MenuItem>
              ))}
            </TextField>
            {isClearTextSnmp && (
              <Alert severity="warning" data-testid="snmp-clear-text-warning">
                SNMP v1 and v2c send the community in clear text. Anyone who can see
                the traffic can read it. Use SNMP v3 if the switch supports it. Put the
                community in the Password field. Port 22 means UDP 161.
              </Alert>
            )}
            {/* SNMP switches do not use SSH, so the profile does not apply. */}
            {!(formData.device_type ?? '').startsWith('snmp') && (
              <SshProfileSelect
                value={formData.ssh_profile ?? 'strict'}
                deviceType={formData.device_type}
                globalDefault={globalSshDefault}
                onChange={(next) =>
                  setFormData((prev) => ({
                    ...prev,
                    ssh_profile: next,
                    port: portForProfileChange(prev.port, prev.ssh_profile ?? 'strict', next),
                  }))
                }
              />
            )}
            <TextField
              fullWidth
              label="Username"
              value={formData.username}
              onChange={(e) => setFormData({ ...formData, username: e.target.value })}
              error={!!formErrors.username}
              helperText={
                formErrors.username ||
                (editingSwitch ? 'Leave blank to keep the stored username' : undefined)
              }
              required={!editingSwitch}
            />
            {/* Auth method radio */}
            <FormControl component="fieldset">
              <FormLabel component="legend">Auth method</FormLabel>
              <RadioGroup
                row
                value={authMethod}
                onChange={(e) => {
                  const val = e.target.value as 'password' | 'ssh_key';
                  setAuthMethod(val);
                  setFormErrors({});
                }}
              >
                <FormControlLabel value="password" control={<Radio />} label="Use password" />
                <FormControlLabel
                  value="ssh_key"
                  control={<Radio />}
                  label={
                    <Box
                      sx={{
                        display: "flex",
                        alignItems: "center",
                        gap: 0.5
                      }}>
                      Use SSH key
                      <Tooltip title="Per-vendor SSH key support varies. Tested on Cisco IOS, Nokia SR Linux, SONiC.">
                        <Chip
                          label="Experimental"
                          size="small"
                          color="warning"
                          variant="outlined"
                          sx={{ fontSize: '0.65rem', height: 18 }}
                        />
                      </Tooltip>
                    </Box>
                  }
                />
              </RadioGroup>
            </FormControl>
            {authMethod === 'password' && (
              <TextField
                fullWidth
                label={isClearTextSnmp ? 'Password (SNMP community)' : 'Password'}
                type="password"
                value={formData.password}
                onChange={(e) => setFormData({ ...formData, password: e.target.value })}
                error={!!formErrors.password}
                helperText={editingSwitch ? 'Leave blank to keep existing password' : formErrors.password}
                required={!editingSwitch}
                autoComplete="new-password"
              />
            )}
            {authMethod === 'ssh_key' && (
              <>
                {editingSwitch && !needKeyInput ? (
                  <Box>
                    <Typography
                      variant="body2"
                      sx={{
                        color: "text.secondary",
                        mb: 1
                      }}>
                      SSH key is stored securely on the server (not shown).
                    </Typography>
                    <Button
                      variant="outlined"
                      size="small"
                      onClick={() => setShowReplaceKey(true)}
                      startIcon={<KeyIcon />}
                    >
                      Replace key
                    </Button>
                  </Box>
                ) : (
                  <>
                    <TextField
                      fullWidth
                      multiline
                      minRows={5}
                      label="SSH Private Key (PEM)"
                      placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;..."
                      value={sshKeyPrivate}
                      onChange={(e) => setSshKeyPrivate(e.target.value)}
                      error={!!formErrors.ssh_key_private}
                      helperText={formErrors.ssh_key_private || 'Paste the full PEM-encoded private key. Never stored in your browser.'}
                      slotProps={{
                        htmlInput: {
                          autoComplete: 'new-password',
                          spellCheck: false,
                          'aria-label': 'SSH private key PEM',
                        }
                      }}
                    />
                    <TextField
                      fullWidth
                      label="Key passphrase (optional)"
                      type="password"
                      value={sshKeyPassphrase}
                      onChange={(e) => setSshKeyPassphrase(e.target.value)}
                      helperText="Leave blank if the key has no passphrase"
                      slotProps={{
                        htmlInput: { autoComplete: 'new-password' }
                      }}
                    />
                  </>
                )}
              </>
            )}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={handleCloseDialog}>Cancel</Button>
          <Button onClick={handleSubmit} variant="contained">
            {editingSwitch ? 'Update' : 'Add'}
          </Button>
        </DialogActions>
      </Dialog>
      {/* Context help drawer */}
      <ContextHelpDrawer
        open={helpOpen}
        page="switches"
        onClose={() => setHelpOpen(false)}
        onStartTour={() => setTourActive(true)}
        hasTour={switchesTourSteps.length > 0}
      />
      {/* Page tour */}
      {tourActive && switchesTourSteps.length > 0 && (
        <PageTour
          steps={switchesTourSteps}
          pageKey="switches"
          onClose={() => setTourActive(false)}
        />
      )}
    </Box>
  );
};
