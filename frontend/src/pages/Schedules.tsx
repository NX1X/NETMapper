// Schedules page: view and manage per-switch automatic scan schedules.
//
// Endpoints consumed:
//   GET    /scan-schedules               - list all schedules (public read)
//   POST   /scan-schedules               - create (admin-only; 403 -> permission snackbar)
//   PUT    /scan-schedules/{switch_id}   - update per-switch schedule (admin-only)
//   PATCH  /scan-schedules/{schedule_id} - update all-switches schedule (admin-only)
//   DELETE /scan-schedules/{switch_id}   - delete (admin-only; 403 -> permission snackbar)
//
// Switch names are resolved client-side via GET /switches (shared usePolling
// call; reuses the 30-second poll already used by Neighbors).

import React, { useState, useCallback } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  FormControlLabel,
  FormHelperText,
  IconButton,
  InputLabel,
  LinearProgress,
  MenuItem,
  Paper,
  Select,
  Snackbar,
  Switch as MuiSwitch,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Add as AddIcon,
  Delete as DeleteIcon,
  Edit as EditIcon,
  Refresh as RefreshIcon,
  ToggleOff as ToggleOffIcon,
  ToggleOn as ToggleOnIcon,
} from '@mui/icons-material';
import { DataGrid, type GridColDef } from '@mui/x-data-grid';
import { EmptyState } from '../components/EmptyState';
import { FeatureHint } from '../components/FeatureHint';
import { scanScheduleApi, switchApi, ApiError } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { usePermissions } from '../hooks/usePermissions';
import type { ScanSchedule, ScanScheduleCreateInput, Switch } from '../types';
import { formatDistanceToNow } from 'date-fns';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type IntervalUnit = 'seconds' | 'minutes' | 'hours' | 'days';

const UNIT_MULTIPLIERS: Record<IntervalUnit, number> = {
  seconds: 1,
  minutes: 60,
  hours: 3600,
  days: 86400,
};

/** Convert interval_seconds to a human-readable string like "5 minutes". */
function formatInterval(seconds: number): string {
  if (seconds >= 86400 && seconds % 86400 === 0) {
    const d = seconds / 86400;
    return `${d} ${d === 1 ? 'day' : 'days'}`;
  }
  if (seconds >= 3600 && seconds % 3600 === 0) {
    const h = seconds / 3600;
    return `${h} ${h === 1 ? 'hour' : 'hours'}`;
  }
  if (seconds >= 60 && seconds % 60 === 0) {
    const m = seconds / 60;
    return `${m} ${m === 1 ? 'minute' : 'minutes'}`;
  }
  return `${seconds} ${seconds === 1 ? 'second' : 'seconds'}`;
}

/** Decompose interval_seconds into a value + unit pair for the form. */
function decomposeInterval(seconds: number): { value: number; unit: IntervalUnit } {
  if (seconds >= 86400 && seconds % 86400 === 0)
    return { value: seconds / 86400, unit: 'days' };
  if (seconds >= 3600 && seconds % 3600 === 0)
    return { value: seconds / 3600, unit: 'hours' };
  if (seconds >= 60 && seconds % 60 === 0)
    return { value: seconds / 60, unit: 'minutes' };
  return { value: seconds, unit: 'seconds' };
}

// ---------------------------------------------------------------------------
// Schedule create / edit dialog
// ---------------------------------------------------------------------------

interface ScheduleDialogProps {
  open: boolean;
  editTarget: ScanSchedule | null; // null = create mode
  switches: Switch[];
  onClose: () => void;
  onSaved: () => void;
}

const ScheduleDialog: React.FC<ScheduleDialogProps> = ({
  open,
  editTarget,
  switches,
  onClose,
  onSaved,
}) => {
  const isEdit = editTarget !== null;

  const initForm = useCallback(() => {
    if (editTarget) {
      const { value, unit } = decomposeInterval(editTarget.interval_seconds);
      return {
        switch_id: editTarget.switch_id ?? (switches[0]?.id ?? 0),
        intervalValue: value,
        intervalUnit: unit as IntervalUnit,
        enabled: editTarget.enabled,
        targetAllSwitches: editTarget.target_all_switches ?? false,
      };
    }
    return {
      switch_id: switches[0]?.id ?? 0,
      intervalValue: 5,
      intervalUnit: 'minutes' as IntervalUnit,
      enabled: true,
      targetAllSwitches: false,
    };
  }, [editTarget, switches]);

  const [form, setForm] = useState(initForm);
  const [intervalError, setIntervalError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Re-initialise when the dialog opens (editTarget or switches may change).
  React.useEffect(() => {
    if (open) {
      setForm(initForm());
      setIntervalError(null);
      setSubmitError(null);
    }
  }, [open, initForm]);

  const computedSeconds =
    form.intervalValue * UNIT_MULTIPLIERS[form.intervalUnit];

  const validate = (): boolean => {
    if (!form.targetAllSwitches && !form.switch_id) {
      setIntervalError(null);
      setSubmitError('Please select a switch.');
      return false;
    }
    if (!Number.isInteger(form.intervalValue) || form.intervalValue <= 0) {
      setIntervalError('Interval must be a positive whole number.');
      return false;
    }
    if (computedSeconds < 60) {
      setIntervalError('Minimum interval is 60 seconds.');
      return false;
    }
    setIntervalError(null);
    return true;
  };

  const handleSubmit = async () => {
    if (!validate()) return;
    setSubmitting(true);
    setSubmitError(null);
    try {
      if (isEdit) {
        // All-switches schedules (switch_id=null) must use PATCH
        // keyed on schedule PK. Per-switch schedules keep using PUT keyed on
        // switch_id for backwards-compat with the existing backend route.
        if (editTarget.target_all_switches || form.targetAllSwitches) {
          await scanScheduleApi.patch(editTarget.id, {
            interval_seconds: computedSeconds,
            enabled: form.enabled,
            target_all_switches: form.targetAllSwitches,
          });
        } else {
          await scanScheduleApi.update(editTarget.switch_id!, {
            interval_seconds: computedSeconds,
            enabled: form.enabled,
          });
        }
      } else {
        const payload: ScanScheduleCreateInput = {
          switch_id: form.targetAllSwitches ? null : form.switch_id,
          interval_seconds: computedSeconds,
          enabled: form.enabled,
          target_all_switches: form.targetAllSwitches,
        };
        await scanScheduleApi.create(payload);
      }
      onSaved();
      onClose();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 422) {
          // Server-side interval validation (sub-min).
          setIntervalError('Minimum interval is 60 seconds (server rejected the value).');
        } else if (err.status === 403) {
          // Global interceptor already fired the permission snackbar.
          setSubmitError('You do not have permission to manage schedules.');
        } else {
          setSubmitError(err.message);
        }
      } else {
        setSubmitError("Could not reach the server. Check your connection.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{isEdit ? 'Edit Schedule' : 'New Schedule'}</DialogTitle>
      <DialogContent>
        {submitting && <LinearProgress sx={{ mb: 2 }} />}
        {submitError && (
          <Alert severity="error" sx={{ mb: 2 }} onClose={() => setSubmitError(null)}>
            {submitError}
          </Alert>
        )}

        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, mt: 1 }}>
          {/* Scan-all toggle */}
          <Box>
            <FormControlLabel
              control={
                <MuiSwitch
                  checked={form.targetAllSwitches}
                  onChange={(e) =>
                    setForm((f) => ({ ...f, targetAllSwitches: e.target.checked }))
                  }
                />
              }
              label="Scan all switches"
            />
            <FormHelperText sx={{ mt: 0 }}>
              When on, this schedule runs against every active switch at fire time. New
              switches added later are auto-included.
            </FormHelperText>
          </Box>

          {/* Switch selector - hidden when targetAllSwitches is on; disabled on edit */}
          {!form.targetAllSwitches && (
            <FormControl fullWidth required disabled={isEdit}>
              <InputLabel id="schedule-switch-label">Switch</InputLabel>
              <Select
                labelId="schedule-switch-label"
                label="Switch"
                value={form.switch_id || ''}
                onChange={(e) =>
                  setForm((f) => ({ ...f, switch_id: Number(e.target.value) }))
                }
              >
                {switches.map((sw) => (
                  <MenuItem key={sw.id} value={sw.id}>
                    {sw.name} ({sw.ip_address})
                  </MenuItem>
                ))}
              </Select>
              {isEdit && (
                <FormHelperText>Switch cannot be changed on an existing schedule.</FormHelperText>
              )}
            </FormControl>
          )}

          {/* Interval: value + unit pair */}
          <Box sx={{ display: 'flex', gap: 1 }}>
            <TextField
              label="Interval"
              type="number"
              value={form.intervalValue}
              onChange={(e) => {
                const v = parseInt(e.target.value, 10);
                setForm((f) => ({ ...f, intervalValue: isNaN(v) ? 1 : v }));
                setIntervalError(null);
              }}
              error={!!intervalError}
              sx={{ flex: 1 }}
              required
              slotProps={{
                htmlInput: { min: 1, step: 1 }
              }}
            />
            <FormControl sx={{ minWidth: 130 }}>
              <InputLabel id="interval-unit-label">Unit</InputLabel>
              <Select
                labelId="interval-unit-label"
                label="Unit"
                value={form.intervalUnit}
                onChange={(e) =>
                  setForm((f) => ({
                    ...f,
                    intervalUnit: e.target.value as IntervalUnit,
                  }))
                }
              >
                <MenuItem value="seconds">Seconds</MenuItem>
                <MenuItem value="minutes">Minutes</MenuItem>
                <MenuItem value="hours">Hours</MenuItem>
                <MenuItem value="days">Days</MenuItem>
              </Select>
            </FormControl>
          </Box>
          {intervalError ? (
            <FormHelperText error>{intervalError}</FormHelperText>
          ) : (
            <FormHelperText>
              {computedSeconds >= 60
                ? `= ${formatInterval(computedSeconds)}`
                : 'Minimum 60 seconds'}
            </FormHelperText>
          )}

          {/* Enabled checkbox */}
          <FormControlLabel
            control={
              <Checkbox
                checked={form.enabled}
                onChange={(e) =>
                  setForm((f) => ({ ...f, enabled: e.target.checked }))
                }
              />
            }
            label="Enabled"
          />
        </Box>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={submitting}>
          Cancel
        </Button>
        <Button onClick={handleSubmit} variant="contained" disabled={submitting}>
          {isEdit ? 'Save' : 'Create'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ---------------------------------------------------------------------------
// Delete confirmation dialog
// ---------------------------------------------------------------------------

interface DeleteConfirmDialogProps {
  open: boolean;
  switchName: string;
  onConfirm: () => void;
  onClose: () => void;
}

const DeleteConfirmDialog: React.FC<DeleteConfirmDialogProps> = ({
  open,
  switchName,
  onConfirm,
  onClose,
}) => (
  <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth>
    <DialogTitle>Delete schedule?</DialogTitle>
    <DialogContent>
      <Typography>
        Delete schedule for switch <strong>{switchName}</strong>? Scans will no
        longer run automatically.
      </Typography>
    </DialogContent>
    <DialogActions>
      <Button onClick={onClose}>Cancel</Button>
      <Button onClick={onConfirm} variant="contained" color="error">
        Delete
      </Button>
    </DialogActions>
  </Dialog>
);

// ---------------------------------------------------------------------------
// Main page
// ---------------------------------------------------------------------------

export const Schedules: React.FC = () => {
  // Create / edit / toggle / delete need schedules:manage.
  const { can } = usePermissions();
  const canManage = can('schedules:manage');
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<ScanSchedule | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ScanSchedule | null>(null);

  // Optimistic toggle state: switch_id -> override enabled value (or null = no override)
  const [toggleOverrides, setToggleOverrides] = useState<
    Record<number, boolean>
  >({});

  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const {
    data: schedules,
    loading: schedulesLoading,
    error: schedulesError,
    refetch,
  } = usePolling<ScanSchedule[]>(scanScheduleApi.getAll, {
    interval: 10000,
    enabled: true,
  });

  const { data: switches } = usePolling<Switch[]>(switchApi.getAll, {
    interval: 30000,
    enabled: true,
  });

  const switchName = useCallback(
    (id: number): string => {
      const sw = switches?.find((s) => s.id === id);
      return sw ? sw.name : `Switch #${id}`;
    },
    [switches]
  );

  // ------------------------------------------------------------------
  // Toggle enabled (optimistic update)
  // ------------------------------------------------------------------
  const handleToggle = async (schedule: ScanSchedule) => {
    const newEnabled = !schedule.enabled;
    // Optimistic override - keyed on schedule.id (switch_id can be null for all-switches rows)
    setToggleOverrides((prev) => ({
      ...prev,
      [schedule.id]: newEnabled,
    }));
    try {
      // All-switches schedules must use PATCH; per-switch use PUT.
      if (schedule.target_all_switches) {
        await scanScheduleApi.patch(schedule.id, { enabled: newEnabled });
      } else {
        await scanScheduleApi.update(schedule.switch_id!, { enabled: newEnabled });
      }
      refetch();
    } catch (err) {
      // Revert optimistic update
      setToggleOverrides((prev) => {
        const next = { ...prev };
        delete next[schedule.id];
        return next;
      });
      if (err instanceof ApiError && err.status === 403) {
        // Global interceptor already fired the snackbar; nothing extra needed.
      } else {
        setActionError(
          err instanceof Error ? err.message : 'Failed to update schedule.'
        );
      }
    }
  };

  // ------------------------------------------------------------------
  // Delete
  // ------------------------------------------------------------------
  const handleDeleteConfirm = async () => {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleteTarget(null);
    try {
      // DELETE /scan-schedules/{switch_id} - backend is keyed on switch_id.
      // For all-switches schedules (switch_id=null) we pass the schedule PK
      // as best-effort; the backend team should add a PK-keyed delete in a
      // follow-up. For now this is a known limitation.
      const deleteKey = target.switch_id ?? target.id;
      await scanScheduleApi.remove(deleteKey);
      const label = target.target_all_switches
        ? 'All-switches schedule'
        : `Schedule for ${switchName(target.switch_id!)}`;
      setSuccessMsg(`${label} deleted.`);
      refetch();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        // Permission snackbar already fired globally.
      } else {
        setActionError(
          err instanceof Error ? err.message : 'Failed to delete schedule.'
        );
      }
    }
  };

  // ------------------------------------------------------------------
  // Columns
  // ------------------------------------------------------------------
  const allColumns: GridColDef<ScanSchedule>[] = [
    {
      field: 'switch_id',
      headerName: 'Switch',
      width: 220,
      renderCell: (params) => {
        if (params.row.target_all_switches) {
          // Show active switch count when available
          const activeCount = switches?.filter((s) => s.is_active).length;
          const label =
            activeCount !== undefined
              ? `All switches (${activeCount})`
              : 'All switches';
          return (
            <Typography variant="body2" sx={{ fontStyle: 'italic' }}>
              {label}
            </Typography>
          );
        }
        return (
          <Typography variant="body2">
            {params.value !== null ? switchName(params.value) : '-'}
          </Typography>
        );
      },
    },
    {
      field: 'interval_seconds',
      headerName: 'Interval',
      width: 160,
      renderCell: (params) => formatInterval(params.value),
    },
    {
      field: 'enabled',
      headerName: 'Status',
      width: 120,
      renderCell: (params) => {
        // Key on schedule.id (switch_id can be null for all-switches rows)
        const effectiveEnabled =
          toggleOverrides[params.row.id] ?? params.value;
        return (
          <Chip
            label={effectiveEnabled ? 'Enabled' : 'Disabled'}
            color={effectiveEnabled ? 'success' : 'default'}
            size="small"
          />
        );
      },
    },
    {
      field: 'updated_at',
      headerName: 'Last Updated',
      width: 180,
      renderCell: (params) => {
        if (!params.value) return '-';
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
      field: 'actions',
      headerName: 'Actions',
      width: 160,
      sortable: false,
      filterable: false,
      renderCell: (params) => {
        const effectiveEnabled =
          toggleOverrides[params.row.id] ?? params.row.enabled;
        return (
          <Box>
            <Tooltip title="Edit schedule">
              <IconButton
                color="primary"
                size="small"
                onClick={() => {
                  setEditTarget(params.row);
                  setDialogOpen(true);
                }}
              >
                <EditIcon />
              </IconButton>
            </Tooltip>
            <Tooltip
              title={effectiveEnabled ? 'Disable schedule' : 'Enable schedule'}
            >
              <IconButton
                color={effectiveEnabled ? 'warning' : 'success'}
                size="small"
                onClick={() => handleToggle(params.row)}
              >
                {effectiveEnabled ? <ToggleOnIcon /> : <ToggleOffIcon />}
              </IconButton>
            </Tooltip>
            <Tooltip title="Delete schedule">
              <IconButton
                color="error"
                size="small"
                onClick={() => setDeleteTarget(params.row)}
              >
                <DeleteIcon />
              </IconButton>
            </Tooltip>
          </Box>
        );
      },
    },
  ];
  const columns = canManage
    ? allColumns
    : allColumns.filter((col) => col.field !== 'actions');

  // ------------------------------------------------------------------
  // Render
  // ------------------------------------------------------------------
  if (schedulesError) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load schedules"
        description={schedulesError.message}
        onRetry={() => refetch()}
      />
    );
  }

  const rows = schedules ?? [];

  return (
    <Box>
      {/* Header */}
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 3
        }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
          <Typography variant="h4" component="h1">
            Schedules
          </Typography>
          <FeatureHint hint="schedules" />
        </Box>
        <Box
          sx={{
            display: "flex",
            gap: 2
          }}>
          {canManage && (
            <Tooltip title="Create a new automatic scan schedule for a switch">
              <span>
                <Button
                  variant="contained"
                  startIcon={<AddIcon />}
                  onClick={() => {
                    setEditTarget(null);
                    setDialogOpen(true);
                  }}
                  disabled={!switches || switches.length === 0}
                >
                  New schedule
                </Button>
              </span>
            </Tooltip>
          )}
          <Tooltip title="Refresh the schedules list">
            <span>
              <Button
                variant="outlined"
                startIcon={<RefreshIcon />}
                onClick={() => refetch()}
                disabled={schedulesLoading}
              >
                Refresh
              </Button>
            </span>
          </Tooltip>
        </Box>
      </Box>
      {/* DataGrid. When the list is empty and not loading, render the
          EmptyState in place of the grid: an empty role="grid" with only a
          no-rows overlay has no row children and fails the axe
          aria-required-children rule. */}
      {rows.length === 0 && !schedulesLoading ? (
        <Paper sx={{ width: '100%' }}>
          {(() => {
            const hasSwitches = (switches?.length ?? 0) > 0;
            if (!canManage) {
              return (
                <EmptyState
                  drawing="schedule"
                  title="No schedules yet"
                  description="Ask an administrator to add a schedule."
                />
              );
            }
            return (
              <EmptyState
                drawing="schedule"
                title="No schedules yet"
                description={
                  hasSwitches
                    ? 'Add a schedule to scan your network automatically.'
                    : 'Add a switch first, then a schedule to scan it automatically.'
                }
                action={
                  hasSwitches
                    ? {
                        label: 'Add your first schedule',
                        onClick: () => {
                          setEditTarget(null);
                          setDialogOpen(true);
                        },
                      }
                    : can('switches:write')
                      ? { label: 'Go to Switches', href: '#/switches' }
                      : undefined
                }
              />
            );
          })()}
        </Paper>
      ) : (
      <Paper sx={{ height: 500, width: '100%' }}>
        <DataGrid
          rows={rows}
          columns={columns}
          loading={schedulesLoading}
          disableRowSelectionOnClick
          initialState={{
            pagination: {
              paginationModel: { pageSize: 25 },
            },
            sorting: {
              sortModel: [{ field: 'switch_id', sort: 'asc' }],
            },
          }}
          pageSizeOptions={[10, 25, 50]}
        />
      </Paper>
      )}
      {/* Create / edit dialog */}
      <ScheduleDialog
        open={dialogOpen}
        editTarget={editTarget}
        switches={switches ?? []}
        onClose={() => {
          setDialogOpen(false);
          setEditTarget(null);
        }}
        onSaved={() => {
          refetch();
          setSuccessMsg(
            editTarget
              ? editTarget.target_all_switches
                ? 'All-switches schedule updated.'
                : `Schedule for ${switchName(editTarget.switch_id!)} updated.`
              : 'Schedule created.'
          );
        }}
      />
      {/* Delete confirmation dialog */}
      <DeleteConfirmDialog
        open={deleteTarget !== null}
        switchName={
          deleteTarget
            ? deleteTarget.target_all_switches
              ? 'all switches'
              : switchName(deleteTarget.switch_id!)
            : ''
        }
        onConfirm={handleDeleteConfirm}
        onClose={() => setDeleteTarget(null)}
      />
      {/* Success snackbar */}
      <Snackbar
        open={successMsg !== null}
        autoHideDuration={5000}
        onClose={() => setSuccessMsg(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert onClose={() => setSuccessMsg(null)} severity="success">
          {successMsg}
        </Alert>
      </Snackbar>
      {/* Action error snackbar */}
      <Snackbar
        open={actionError !== null}
        autoHideDuration={6000}
        onClose={() => setActionError(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert onClose={() => setActionError(null)} severity="error">
          {actionError}
        </Alert>
      </Snackbar>
    </Box>
  );
};
