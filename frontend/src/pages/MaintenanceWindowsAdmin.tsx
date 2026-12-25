// Maintenance Windows admin tab.
//
// Full DataGrid + add/edit/delete dialog implementation backed by
// maintenanceWindowsApi. Mirrors the FirewallChannelsAdmin / VlanArpPriority
// patterns used elsewhere in the Admin console.
//
// Endpoints consumed:
//   GET  /admin/organization/maintenance-windows           (list)
//   GET  /admin/organization/maintenance-windows/active    (currently active)
//   POST /admin/organization/maintenance-windows           (create; admin+CSRF)
//   PUT  /admin/organization/maintenance-windows/{id}     (update; admin+CSRF)
//   DELETE /admin/organization/maintenance-windows/{id}   (delete; admin+CSRF)

import React, { useState, useCallback } from 'react';
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  Switch as MuiSwitch,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Add as AddIcon,
  Delete as DeleteIcon,
  Edit as EditIcon,
} from '@mui/icons-material';
import { DataGrid, type GridColDef, type GridRenderCellParams } from '@mui/x-data-grid';
import { EmptyState } from '../components/EmptyState';
import { TruncatedCell } from '../components/TruncatedCell';
import { RelativeDate } from '../components/RelativeDate';
import { maintenanceWindowsApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { useToast } from '../hooks/useToast';
import type { MaintenanceWindow, MaintenanceWindowInput } from '../types';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const RECURRENCE_OPTIONS = [
  { value: 'none', label: 'None (one-time)' },
  { value: 'daily', label: 'Daily' },
  { value: 'weekly', label: 'Weekly' },
  { value: 'monthly', label: 'Monthly' },
] as const;

/** Convert an ISO string to the "YYYY-MM-DDTHH:MM" format that
 * datetime-local inputs expect. Returns an empty string if the value is
 * falsy so uncontrolled -> controlled transitions don't fire a warning. */
function toDatetimeLocal(iso: string | null | undefined): string {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    // toISOString() is always UTC; we want the local wall-clock representation.
    const pad = (n: number) => String(n).padStart(2, '0');
    return (
      `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
      `T${pad(d.getHours())}:${pad(d.getMinutes())}`
    );
  } catch {
    return '';
  }
}

/** Convert "YYYY-MM-DDTHH:MM" (datetime-local value) to a UTC ISO string.
 * The backend stores+returns UTC; we send local time as ISO and let the
 * backend parse it. */
function fromDatetimeLocal(value: string): string {
  if (!value) return '';
  // The value is already a valid ISO-ish string without timezone offset -
  // new Date() parses it as local time in most modern browsers.
  const d = new Date(value);
  if (isNaN(d.getTime())) return value;
  return d.toISOString();
}

// ---------------------------------------------------------------------------
// Default form state
// ---------------------------------------------------------------------------

function defaultForm(): MaintenanceWindowInput {
  return {
    name: '',
    starts_at: '',
    ends_at: '',
    recurrence: 'none',
    suppress_alerts: true,
    suppress_anomaly_scoring: true,
    suppress_telemetry_ping: false,
    notes: '',
  };
}

// ---------------------------------------------------------------------------
// Add / Edit dialog
// ---------------------------------------------------------------------------

interface WindowDialogProps {
  open: boolean;
  /** When provided, the dialog is in edit mode with this window's data. */
  editWindow?: MaintenanceWindow | null;
  onClose: () => void;
  onSaved: () => void;
}

const WindowDialog: React.FC<WindowDialogProps> = ({
  open,
  editWindow,
  onClose,
  onSaved,
}) => {
  const isEdit = editWindow != null;
  const pushToast = useToast();

  const [form, setForm] = useState<MaintenanceWindowInput>(defaultForm);
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // Sync form when dialog opens with a different window or switches between
  // add/edit mode.
  React.useEffect(() => {
    if (!open) return;
    if (editWindow) {
      setForm({
        name: editWindow.name,
        starts_at: toDatetimeLocal(editWindow.starts_at),
        ends_at: toDatetimeLocal(editWindow.ends_at),
        recurrence: editWindow.recurrence ?? 'none',
        suppress_alerts: editWindow.suppress_alerts,
        suppress_anomaly_scoring: editWindow.suppress_anomaly_scoring,
        suppress_telemetry_ping: editWindow.suppress_telemetry_ping,
        notes: editWindow.notes ?? '',
      });
    } else {
      setForm(defaultForm());
    }
    setFormError(null);
    setSubmitting(false);
  }, [open, editWindow]);

  const handleClose = () => {
    if (!submitting) onClose();
  };

  const handleSubmit = async () => {
    if (!form.name.trim()) {
      setFormError('Name is required.');
      return;
    }
    if (!form.starts_at) {
      setFormError('Start date/time is required.');
      return;
    }
    if (!form.ends_at) {
      setFormError('End date/time is required.');
      return;
    }

    const payload: MaintenanceWindowInput = {
      ...form,
      name: form.name.trim(),
      starts_at: fromDatetimeLocal(form.starts_at),
      ends_at: fromDatetimeLocal(form.ends_at),
      notes: form.notes?.trim() || null,
    };

    setSubmitting(true);
    setFormError(null);
    try {
      if (isEdit && editWindow) {
        await maintenanceWindowsApi.update(editWindow.id, payload);
        pushToast('Maintenance window updated.', 'success');
      } else {
        await maintenanceWindowsApi.create(payload);
        pushToast('Maintenance window created.', 'success');
      }
      onSaved();
      onClose();
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : 'Failed to save maintenance window.';
      setFormError(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const title = isEdit ? 'Edit Maintenance Window' : 'Add Maintenance Window';
  const submitLabel = isEdit ? 'Save Changes' : 'Add Window';

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {formError && (
            // The status fill with the status colour as text: white on the
            // pale fill was below 4.5:1.
            <Box
              sx={{
                p: 1.5,
                borderRadius: 1,
                bgcolor: 'error.light',
                color: 'error.main',
                borderLeft: '4px solid',
                borderLeftColor: 'error.main',
              }}
            >
              <Typography variant="body2">{formError}</Typography>
            </Box>
          )}
          <TextField
            label="Name"
            value={form.name}
            onChange={(e) => setForm({ ...form, name: e.target.value })}
            required
            fullWidth
            autoFocus
            slotProps={{
              htmlInput: { 'aria-label': 'Name' }
            }}
          />
          <TextField
            label="Starts at"
            type="datetime-local"
            value={form.starts_at}
            onChange={(e) => setForm({ ...form, starts_at: e.target.value })}
            required
            fullWidth
            slotProps={{
              inputLabel: { shrink: true },
              htmlInput: { 'aria-label': 'Starts at' }
            }} />
          <TextField
            label="Ends at"
            type="datetime-local"
            value={form.ends_at}
            onChange={(e) => setForm({ ...form, ends_at: e.target.value })}
            required
            fullWidth
            slotProps={{
              inputLabel: { shrink: true },
              htmlInput: { 'aria-label': 'Ends at' }
            }} />
          <FormControl fullWidth>
            <InputLabel id="recurrence-label">Recurrence</InputLabel>
            <Select
              labelId="recurrence-label"
              value={form.recurrence ?? 'none'}
              label="Recurrence"
              onChange={(e) => setForm({ ...form, recurrence: e.target.value })}
            >
              {RECURRENCE_OPTIONS.map((opt) => (
                <MenuItem key={opt.value} value={opt.value}>
                  {opt.label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <FormControlLabel
            control={
              <MuiSwitch
                checked={form.suppress_alerts}
                onChange={(e) =>
                  setForm({ ...form, suppress_alerts: e.target.checked })
                }
              />
            }
            label="Suppress alerts"
          />
          <FormControlLabel
            control={
              <MuiSwitch
                checked={form.suppress_anomaly_scoring}
                onChange={(e) =>
                  setForm({ ...form, suppress_anomaly_scoring: e.target.checked })
                }
              />
            }
            label="Suppress anomaly scoring"
          />
          <FormControlLabel
            control={
              <MuiSwitch
                checked={form.suppress_telemetry_ping}
                onChange={(e) =>
                  setForm({ ...form, suppress_telemetry_ping: e.target.checked })
                }
              />
            }
            label="Suppress telemetry ping"
          />
          <TextField
            label="Notes (optional)"
            value={form.notes ?? ''}
            onChange={(e) => setForm({ ...form, notes: e.target.value })}
            fullWidth
            multiline
            rows={2}
            slotProps={{
              htmlInput: { 'aria-label': 'Notes' }
            }}
          />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={submitting}>
          Cancel
        </Button>
        <Button
          onClick={handleSubmit}
          variant="contained"
          disabled={
            submitting ||
            !form.name.trim() ||
            !form.starts_at ||
            !form.ends_at
          }
        >
          {submitting ? <CircularProgress size={20} /> : submitLabel}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ---------------------------------------------------------------------------
// Delete confirm dialog
// ---------------------------------------------------------------------------

interface DeleteDialogProps {
  open: boolean;
  windowName: string;
  onConfirm: () => void;
  onClose: () => void;
}

const DeleteDialog: React.FC<DeleteDialogProps> = ({
  open,
  windowName,
  onConfirm,
  onClose,
}) => (
  <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth>
    <DialogTitle>Delete maintenance window</DialogTitle>
    <DialogContent>
      <DialogContentText>
        Delete maintenance window: <strong>{windowName}</strong>? This cannot be
        undone.
      </DialogContentText>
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
// Suppression chips helper
// ---------------------------------------------------------------------------

interface SuppressionChipsProps {
  row: MaintenanceWindow;
}

const SuppressionChips: React.FC<SuppressionChipsProps> = ({ row }) => (
  <Stack direction="row" spacing={0.5} sx={{
    flexWrap: "wrap"
  }}>
    {row.suppress_alerts && (
      <Tooltip title="Alerts suppressed">
        <Chip label="Alerts" size="small" color="warning" variant="outlined" />
      </Tooltip>
    )}
    {row.suppress_anomaly_scoring && (
      <Tooltip title="Anomaly scoring suppressed">
        <Chip label="Anomaly" size="small" color="info" variant="outlined" />
      </Tooltip>
    )}
    {row.suppress_telemetry_ping && (
      <Tooltip title="Telemetry ping suppressed">
        <Chip label="Telemetry" size="small" color="default" variant="outlined" />
      </Tooltip>
    )}
    {!row.suppress_alerts && !row.suppress_anomaly_scoring && !row.suppress_telemetry_ping && (
      <Typography variant="caption" sx={{
        color: "text.disabled"
      }}>
        none
      </Typography>
    )}
  </Stack>
);

// ---------------------------------------------------------------------------
// Main component
// ---------------------------------------------------------------------------

const MaintenanceWindowsAdmin: React.FC = () => {
  const pushToast = useToast();

  const { data: windows, loading, error, refetch } = usePolling<MaintenanceWindow[]>(
    maintenanceWindowsApi.list,
    { interval: 30_000 },
  );

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editWindow, setEditWindow] = useState<MaintenanceWindow | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<MaintenanceWindow | null>(null);
  const [deleting, setDeleting] = useState(false);

  const handleAddClick = useCallback(() => {
    setEditWindow(null);
    setDialogOpen(true);
  }, []);

  const handleEditClick = useCallback((row: MaintenanceWindow) => {
    setEditWindow(row);
    setDialogOpen(true);
  }, []);

  const handleDeleteClick = useCallback((row: MaintenanceWindow) => {
    setDeleteTarget(row);
  }, []);

  const handleDialogClose = useCallback(() => {
    setDialogOpen(false);
    setEditWindow(null);
  }, []);

  const handleSaved = useCallback(() => {
    refetch();
  }, [refetch]);

  const handleDeleteConfirm = useCallback(async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await maintenanceWindowsApi.remove(deleteTarget.id);
      pushToast('Maintenance window deleted.', 'success');
      refetch();
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : 'Failed to delete maintenance window.';
      pushToast(msg, 'error');
    } finally {
      setDeleting(false);
      setDeleteTarget(null);
    }
  }, [deleteTarget, pushToast, refetch]);

  // DataGrid columns
  const columns: GridColDef<MaintenanceWindow>[] = [
    {
      field: 'name',
      headerName: 'Name',
      flex: 1.2,
      minWidth: 140,
      renderCell: (params: GridRenderCellParams<MaintenanceWindow, string>) => (
        <TruncatedCell value={params.value} />
      ),
    },
    {
      field: 'starts_at',
      headerName: 'Starts at',
      flex: 1,
      minWidth: 160,
      renderCell: (params: GridRenderCellParams<MaintenanceWindow, string>) => (
        <RelativeDate value={params.value} />
      ),
    },
    {
      field: 'ends_at',
      headerName: 'Ends at',
      flex: 1,
      minWidth: 160,
      renderCell: (params: GridRenderCellParams<MaintenanceWindow, string>) => (
        <RelativeDate value={params.value} />
      ),
    },
    {
      field: 'recurrence',
      headerName: 'Recurrence',
      width: 110,
      renderCell: (params: GridRenderCellParams<MaintenanceWindow, string>) => (
        <Typography variant="body2">
          {params.value ?? 'none'}
        </Typography>
      ),
    },
    {
      field: 'suppression',
      headerName: 'Suppression',
      flex: 1.2,
      minWidth: 200,
      sortable: false,
      renderCell: (params: GridRenderCellParams<MaintenanceWindow>) => (
        <SuppressionChips row={params.row} />
      ),
    },
    {
      field: 'notes',
      headerName: 'Notes',
      flex: 1,
      minWidth: 140,
      renderCell: (params: GridRenderCellParams<MaintenanceWindow, string | null>) => (
        <TruncatedCell value={params.value ?? ''} />
      ),
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 110,
      sortable: false,
      renderCell: (params: GridRenderCellParams<MaintenanceWindow>) => (
        <Stack direction="row" spacing={0.5}>
          <Tooltip title="Edit">
            <span>
              <Button
                size="small"
                startIcon={<EditIcon fontSize="small" />}
                onClick={() => handleEditClick(params.row)}
                aria-label={`Edit ${params.row.name}`}
              >
                Edit
              </Button>
            </span>
          </Tooltip>
          <Tooltip title="Delete">
            <span>
              <Button
                size="small"
                color="error"
                startIcon={<DeleteIcon fontSize="small" />}
                onClick={() => handleDeleteClick(params.row)}
                aria-label={`Delete ${params.row.name}`}
              >
                Delete
              </Button>
            </span>
          </Tooltip>
        </Stack>
      ),
    },
  ];

  // Render
  const hasWindows = Array.isArray(windows) && windows.length > 0;

  return (
    <Box data-testid="maintenance-windows-admin">
      <Stack
        direction="row"
        sx={{
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h6">Maintenance Windows</Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          onClick={handleAddClick}
          aria-label="Add window"
        >
          Add window
        </Button>
      </Stack>
      {error ? (
        <EmptyState
          variant="error"
          title="Failed to load maintenance windows"
          description={error.message}
          onRetry={refetch}
        />
      ) : !hasWindows && !loading ? (
        <EmptyState
          title="No maintenance windows"
          description="Schedule a maintenance window to suppress alerts, anomaly scoring, or telemetry pings during planned downtime."
          action={{ label: 'Add window', onClick: handleAddClick }}
        />
      ) : (
        <Box data-testid="maintenance-windows-grid">
          <DataGrid
            rows={windows ?? []}
            columns={columns}
            loading={loading}
            autoHeight
            pageSizeOptions={[25, 50, 100]}
            initialState={{
              pagination: { paginationModel: { pageSize: 25 } },
            }}
            disableRowSelectionOnClick
            getRowId={(row) => row.id}
          />
        </Box>
      )}
      <WindowDialog
        open={dialogOpen}
        editWindow={editWindow}
        onClose={handleDialogClose}
        onSaved={handleSaved}
      />
      <DeleteDialog
        open={deleteTarget != null}
        windowName={deleteTarget?.name ?? ''}
        onConfirm={handleDeleteConfirm}
        onClose={() => {
          if (!deleting) setDeleteTarget(null);
        }}
      />
    </Box>
  );
};

export default MaintenanceWindowsAdmin;
