// DHCP Sources - admin-only management of the dhcp_sources table.
//
// Lives inside the Settings page as a sub-tab (registered in
// Settings.tsx). Admins can:
//   - List every configured source with status / last_seen / last_error
//   - Add a new source (kea / windows / ...) with credentials
//   - Edit an existing source (password optional; blank = unchanged)
//   - Test connectivity (provider.test_connection())
//   - Refresh leases immediately
//   - Toggle is_active or delete
//
// Backend rejects unknown `kind` values; the kinds dropdown is sourced
// from GET /dhcp/sources/kinds so the UI stays in sync with whatever
// providers the backend currently registers.

import React, { useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  FormControlLabel,
  IconButton,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Snackbar,
  Stack,
  Switch as MuiSwitch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Add as AddIcon,
  Delete as DeleteIcon,
  Edit as EditIcon,
  Refresh as RefreshIcon,
  PlayArrow as TestIcon,
  CloudSync as RefreshLeasesIcon,
  CheckCircle as OkIcon,
  Error as ErrorIcon,
} from '@mui/icons-material';
import { formatDistanceToNow } from 'date-fns';
import { dhcpSourceApi } from '../services/api';
import type {
  DhcpSource,
  DhcpSourceCreateInput,
  DhcpProviderKind,
} from '../types';

type SnackbarState = {
  open: boolean;
  message: string;
  severity: 'success' | 'error' | 'info' | 'warning';
};
const SNACK_CLOSED: SnackbarState = { open: false, message: '', severity: 'info' };

// Default port per kind to pre-fill the Add form.
const DEFAULT_PORT_BY_KIND: Record<string, number | null> = {
  kea: 8000,
  windows: 22,
};

// Transport options shown when kind === 'windows'.
const WINDOWS_TRANSPORTS = ['ssh', 'winrm'] as const;

const emptyForm: DhcpSourceCreateInput = {
  name: '',
  kind: 'kea',
  hostname: '',
  port: 8000,
  username: '',
  password: '',
  transport: null,
  is_active: true,
};

export const DhcpSources: React.FC = () => {
  const [rows, setRows] = useState<DhcpSource[] | null>(null);
  const [kinds, setKinds] = useState<DhcpProviderKind[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [form, setForm] = useState<DhcpSourceCreateInput>(emptyForm);
  const [submitting, setSubmitting] = useState(false);
  const [snackbar, setSnackbar] = useState<SnackbarState>(SNACK_CLOSED);

  const refresh = async () => {
    setLoading(true);
    setError(null);
    try {
      const [list, kindsResp] = await Promise.all([
        dhcpSourceApi.list(),
        dhcpSourceApi.kinds(),
      ]);
      setRows(list);
      setKinds(kindsResp.kinds);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load DHCP sources');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refresh();
  }, []);

  const openCreate = () => {
    setEditingId(null);
    setForm({ ...emptyForm });
    setFormOpen(true);
  };

  const openEdit = (row: DhcpSource) => {
    setEditingId(row.id);
    setForm({
      name: row.name,
      kind: row.kind,
      hostname: row.hostname,
      port: row.port,
      username: row.username || '',
      // Empty password = "leave unchanged" on PATCH. The placeholder
      // hint in the dialog reminds the user.
      password: '',
      transport: row.transport,
      is_active: row.is_active,
    });
    setFormOpen(true);
  };

  const handleKindChange = (newKind: string) => {
    setForm((f) => ({
      ...f,
      kind: newKind,
      // Pre-fill the sensible default port for this provider unless the
      // user already overrode it.
      port: f.port ?? DEFAULT_PORT_BY_KIND[newKind] ?? null,
      // Windows needs a transport; everything else doesn't.
      transport: newKind === 'windows' ? f.transport || 'ssh' : null,
    }));
  };

  const submitForm = async () => {
    if (!form.name.trim() || !form.hostname.trim()) {
      setSnackbar({ open: true, message: 'Name and hostname are required.', severity: 'warning' });
      return;
    }
    setSubmitting(true);
    try {
      // Strip empty-string optional fields before sending.
      const payload: DhcpSourceCreateInput = {
        name: form.name.trim(),
        kind: form.kind,
        hostname: form.hostname.trim(),
        port: form.port || null,
        username: form.username?.trim() || null,
        password: form.password ? form.password : undefined,
        transport: form.transport || null,
        is_active: form.is_active ?? true,
      };
      if (editingId === null) {
        await dhcpSourceApi.create(payload);
        setSnackbar({ open: true, message: 'DHCP source created.', severity: 'success' });
      } else {
        // On update, undefined password = leave unchanged (PATCH semantics).
        await dhcpSourceApi.update(editingId, payload);
        setSnackbar({ open: true, message: 'DHCP source updated.', severity: 'success' });
      }
      setFormOpen(false);
      await refresh();
    } catch (err) {
      setSnackbar({
        open: true,
        message: err instanceof Error ? err.message : 'Failed to save source',
        severity: 'error',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (row: DhcpSource) => {
    if (!confirm(`Delete DHCP source "${row.name}"?`)) return;
    try {
      await dhcpSourceApi.remove(row.id);
      setSnackbar({ open: true, message: 'Deleted.', severity: 'success' });
      await refresh();
    } catch (err) {
      setSnackbar({
        open: true,
        message: err instanceof Error ? err.message : 'Failed to delete',
        severity: 'error',
      });
    }
  };

  const handleTest = async (row: DhcpSource) => {
    setSnackbar({ open: true, message: `Testing ${row.name}...`, severity: 'info' });
    try {
      const result = await dhcpSourceApi.test(row.id);
      setSnackbar({
        open: true,
        message: result.detail || (result.ok ? 'OK' : 'Failed'),
        severity: result.ok ? 'success' : 'error',
      });
      await refresh();
    } catch (err) {
      setSnackbar({
        open: true,
        message: err instanceof Error ? err.message : 'Test failed',
        severity: 'error',
      });
    }
  };

  const handleRefreshLeases = async (row: DhcpSource) => {
    setSnackbar({ open: true, message: `Refreshing leases from ${row.name}...`, severity: 'info' });
    try {
      const result = await dhcpSourceApi.refresh(row.id);
      setSnackbar({
        open: true,
        message: `Fetched ${result.leases_fetched} lease(s) from ${result.source}.`,
        severity: 'success',
      });
      await refresh();
    } catch (err) {
      setSnackbar({
        open: true,
        message: err instanceof Error ? err.message : 'Refresh failed',
        severity: 'error',
      });
    }
  };

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2,
          flexWrap: "wrap",
          gap: 2
        }}>
        <Typography variant="h5">DHCP Sources</Typography>
        <Box
          sx={{
            display: "flex",
            gap: 1
          }}>
          <Tooltip title="Reload from server">
            <span>
              <Button
                variant="outlined"
                startIcon={<RefreshIcon />}
                onClick={refresh}
                disabled={loading}
              >
                Reload
              </Button>
            </span>
          </Tooltip>
          <Tooltip title="Add a new DHCP source">
            <Button variant="contained" startIcon={<AddIcon />} onClick={openCreate}>
              Add Source
            </Button>
          </Tooltip>
        </Box>
      </Box>
      <Typography
        variant="body2"
        sx={{
          color: "text.secondary",
          mb: 2
        }}>
        NETMapper polls every active source for DHCP leases. Add one row per
        DHCP server. Credentials are encrypted at rest. Supported providers:
        {' '}{kinds.join(', ') || 'loading...'}.
      </Typography>
      {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
      <Paper variant="outlined">
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell sx={{ fontWeight: 600 }}>Name</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Kind</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Hostname:Port</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Transport</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Active</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Last seen</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Status</TableCell>
              <TableCell sx={{ fontWeight: 600 }}>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading && !rows && (
              <TableRow>
                <TableCell colSpan={8} align="center">
                  <CircularProgress size={20} />
                </TableCell>
              </TableRow>
            )}
            {rows && rows.length === 0 && (
              <TableRow>
                <TableCell colSpan={8}>
                  <Typography variant="body2" sx={{
                    color: "text.secondary"
                  }}>
                    No DHCP sources configured. Click <strong>Add Source</strong> to
                    register one.
                  </Typography>
                </TableCell>
              </TableRow>
            )}
            {rows && rows.map((r) => (
              <TableRow key={r.id} hover>
                <TableCell>{r.name}</TableCell>
                <TableCell>
                  <Chip size="small" label={r.kind} variant="outlined" />
                </TableCell>
                <TableCell>
                  <code style={{ fontSize: '0.8rem' }}>
                    {r.hostname}{r.port ? `:${r.port}` : ''}
                  </code>
                </TableCell>
                <TableCell>{r.transport || '-'}</TableCell>
                <TableCell>
                  <Chip
                    size="small"
                    label={r.is_active ? 'Active' : 'Inactive'}
                    color={r.is_active ? 'success' : 'default'}
                  />
                </TableCell>
                <TableCell>
                  {r.last_seen
                    ? formatDistanceToNow(new Date(r.last_seen), { addSuffix: true })
                    : <Typography variant="caption" sx={{
                    color: "text.secondary"
                  }}>never</Typography>}
                </TableCell>
                <TableCell>
                  {r.last_error ? (
                    <Tooltip title={r.last_error}>
                      <Chip
                        size="small"
                        icon={<ErrorIcon fontSize="small" />}
                        label="Error"
                        color="error"
                      />
                    </Tooltip>
                  ) : (
                    <Chip
                      size="small"
                      icon={<OkIcon fontSize="small" />}
                      label="OK"
                      color="success"
                      variant="outlined"
                    />
                  )}
                </TableCell>
                <TableCell>
                  <Box
                    sx={{
                      display: "flex",
                      gap: 0.5
                    }}>
                    <Tooltip title="Test connectivity">
                      <IconButton size="small" onClick={() => handleTest(r)}>
                        <TestIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                    <Tooltip title="Refresh leases now">
                      <IconButton size="small" onClick={() => handleRefreshLeases(r)}>
                        <RefreshLeasesIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                    <Tooltip title="Edit">
                      <IconButton size="small" color="primary" onClick={() => openEdit(r)}>
                        <EditIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                    <Tooltip title="Delete">
                      <IconButton size="small" color="error" onClick={() => handleDelete(r)}>
                        <DeleteIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                  </Box>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>
      <Dialog open={formOpen} onClose={() => setFormOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>
          {editingId === null ? 'Add DHCP Source' : 'Edit DHCP Source'}
        </DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField
              label="Name"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              fullWidth
              required
            />
            <FormControl fullWidth>
              <InputLabel id="kind-label">Provider kind</InputLabel>
              <Select
                labelId="kind-label"
                label="Provider kind"
                value={form.kind}
                onChange={(e) => handleKindChange(e.target.value as string)}
                disabled={editingId !== null}
              >
                {kinds.map((k) => (
                  <MenuItem key={k} value={k}>{k}</MenuItem>
                ))}
              </Select>
            </FormControl>
            <TextField
              label="Hostname or URL"
              value={form.hostname}
              onChange={(e) => setForm({ ...form, hostname: e.target.value })}
              fullWidth
              required
              helperText={
                form.kind === 'kea'
                  ? 'Kea Control Agent base URL (e.g. http://kea:8000)'
                  : 'Windows DHCP server hostname or IP'
              }
            />
            <TextField
              label="Port"
              type="number"
              value={form.port ?? ''}
              onChange={(e) => setForm({ ...form, port: e.target.value ? Number(e.target.value) : null })}
              fullWidth
            />
            {form.kind === 'windows' && (
              <FormControl fullWidth>
                <InputLabel id="transport-label">Transport</InputLabel>
                <Select
                  labelId="transport-label"
                  label="Transport"
                  value={form.transport || 'ssh'}
                  onChange={(e) => setForm({ ...form, transport: e.target.value as string })}
                >
                  {WINDOWS_TRANSPORTS.map((t) => (
                    <MenuItem key={t} value={t}>{t}</MenuItem>
                  ))}
                </Select>
              </FormControl>
            )}
            <TextField
              label="Username"
              value={form.username || ''}
              onChange={(e) => setForm({ ...form, username: e.target.value })}
              fullWidth
              autoComplete="new-password"
            />
            <TextField
              label="Password"
              type="password"
              value={form.password || ''}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              fullWidth
              autoComplete="new-password"
              helperText={
                editingId === null
                  ? 'Stored encrypted at rest.'
                  : 'Leave blank to keep the existing password.'
              }
            />
            <FormControlLabel
              control={
                <MuiSwitch
                  checked={form.is_active ?? true}
                  onChange={(e) => setForm({ ...form, is_active: e.target.checked })}
                />
              }
              label="Active"
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setFormOpen(false)} disabled={submitting}>
            Cancel
          </Button>
          <Button variant="contained" onClick={submitForm} disabled={submitting}>
            {submitting ? 'Saving...' : editingId === null ? 'Create' : 'Save'}
          </Button>
        </DialogActions>
      </Dialog>
      <Snackbar
        open={snackbar.open}
        autoHideDuration={5000}
        onClose={() => setSnackbar(SNACK_CLOSED)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert
          onClose={() => setSnackbar(SNACK_CLOSED)}
          severity={snackbar.severity}
          sx={{ width: '100%' }}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
};
