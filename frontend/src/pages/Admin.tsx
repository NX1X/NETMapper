// Admin Console Page
//
// 5-tab admin interface: Users / Roles / Permissions / Audit Log / System.
// Only renders full content when the authenticated user has role === 'admin'.
// Non-admin users see a 403 notice instead of crashing.

import { useExtensions } from '../extensions';
import React, { useCallback, useState } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Checkbox,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Divider,
  FormControl,
  FormControlLabel,
  FormGroup,
  Grid,
  IconButton,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Tabs,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import DeleteSweepIcon from '@mui/icons-material/DeleteSweep';
import {
  Add as AddIcon,
  Block as BlockIcon,
  CheckCircle as CheckCircleIcon,
  CheckCircleOutlined as CheckIcon,
  Close as CloseIcon,
  ContentCopy as CopyIcon,
  Delete as DeleteIcon,
  Edit as EditIcon,
  ExpandMore as ExpandMoreIcon,
  Key as KeyIcon,
  LockReset as LockResetIcon,
  ManageAccounts as ManageAccountsIcon,
  Refresh as RefreshIcon,
  RotateRight as RotateIcon,
} from '@mui/icons-material';
import { DataGrid, type GridColDef } from '@mui/x-data-grid';
import { EmptyState } from '../components/EmptyState';
import { TruncatedCell } from '../components/TruncatedCell';
import { MONO_CLASS } from '../theme/tokens';
import { adminApi, auditLogApi, auditLogExportApi, rbacApi, notificationChannelApi, vlanArpPriorityApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { useToast } from '../hooks/useToast';
import type {
  AdminUser,
  AdminUserCreateInput,
  ApiToken,
  ApiTokenCreated,
  ApiTokenCreateInput,
  AuditLogExportFilters,
  AuditLogQuery,
  AuditLogRow,
  AuditRetentionInfo,
  NotificationChannel,
  NotificationChannelInput,
  PermissionMap,
  RbacPermission,
  RbacRole,
  SystemSnapshot,
  VlanArpPriority,
  VlanArpPriorityCreate,
  FirewallChannelKind,
} from '../types';
import { formatDistanceToNow } from 'date-fns';
import { RelativeDate } from '../components/RelativeDate';
import MaintenanceWindowsAdmin from './MaintenanceWindowsAdmin';
import { SshHostKeysAdmin } from '../components/SshHostKeysAdmin';
import { ExtensionsAdmin } from './ExtensionsAdmin';
import { AuditLogFilterForm } from '../components/AuditLogFilterForm';
import { CompliancePanel } from '../components/CompliancePanel';
import { PageSettingsLink } from '../components/PageSettingsLink';
import { AiCachePanel } from '../components/AiCachePanel';
import { FeatureHint } from '../components/FeatureHint';

// ============================================================
// Types and helpers
// ============================================================

interface AdminProps {
  /** The role of the currently authenticated user. Used to gate the page. */
  userRole?: string;
}

/** Role chip colours. */
const ROLE_COLORS: Record<
  string,
  'default' | 'primary' | 'secondary' | 'warning' | 'error' | 'info' | 'success'
> = {
  admin: 'error',
  operator: 'warning',
  viewer: 'info',
};

function roleChipColor(
  role: string
): 'default' | 'primary' | 'secondary' | 'warning' | 'error' | 'info' | 'success' {
  return ROLE_COLORS[role] ?? 'default';
}

/** "name" or "prefix" or "#id" of the API token behind an audit row; null for a session. */
function auditTokenLabel(row: AuditLogRow): string | null {
  if (row.api_token_id === null || row.api_token_id === undefined) return null;
  return row.api_token_name || row.api_token_prefix || `#${row.api_token_id}`;
}

function formatDate(iso: string | null): string {
  if (!iso) return 'Never';
  try {
    return formatDistanceToNow(new Date(iso), { addSuffix: true });
  } catch {
    return iso;
  }
}

// ============================================================
// Add User Dialog
// ============================================================

interface AddUserDialogProps {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}

const AddUserDialog: React.FC<AddUserDialogProps> = ({ open, onClose, onCreated }) => {
  const [form, setForm] = useState<AdminUserCreateInput>({
    username: '',
    password: '',
    email: '',
    role: 'viewer',
    first_name: '',
    last_name: '',
    avatar_url: '',
    job_title: '',
    phone: '',
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reset = () => {
    setForm({
      username: '',
      password: '',
      email: '',
      role: 'viewer',
      first_name: '',
      last_name: '',
      avatar_url: '',
      job_title: '',
      phone: '',
    });
    setError(null);
    setSubmitting(false);
  };

  const handleClose = () => {
    reset();
    onClose();
  };

  const extractErrorMessage = (err: unknown): string => {
    if (err && typeof err === 'object' && 'data' in err) {
      const data = (err as { data: unknown }).data;
      if (data && typeof data === 'object' && 'detail' in data) {
        const detail = (data as { detail: unknown }).detail;
        if (detail && typeof detail === 'object' && 'violations' in detail) {
          const v = (detail as { violations: string[] }).violations;
          return 'Password policy violations:\n' + v.join('\n');
        }
        if (typeof detail === 'string') return detail;
      }
    }
    if (err instanceof Error) return err.message;
    return 'Failed to create user.';
  };

  const handleSubmit = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const input: AdminUserCreateInput = {
        username: form.username.trim(),
        password: form.password,
        role: form.role,
      };
      if (form.email && form.email.trim()) {
        input.email = form.email.trim();
      }
      // Optional profile fields.
      for (const key of ['first_name', 'last_name', 'avatar_url', 'job_title', 'phone'] as const) {
        const value = form[key];
        if (typeof value === 'string' && value.trim()) {
          input[key] = value.trim();
        }
      }
      await adminApi.createUser(input);
      onCreated();
      handleClose();
    } catch (err: unknown) {
      setError(extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Add User</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {error && (
            <Alert severity="error" sx={{ whiteSpace: 'pre-line' }}>
              {error}
            </Alert>
          )}
          <TextField
            label="Username"
            value={form.username}
            onChange={(e) => setForm({ ...form, username: e.target.value })}
            required
            autoFocus
            fullWidth
          />
          <TextField
            label="Email (optional)"
            type="email"
            value={form.email}
            onChange={(e) => setForm({ ...form, email: e.target.value })}
            fullWidth
          />
          <TextField
            label="Password"
            type="password"
            value={form.password}
            onChange={(e) => setForm({ ...form, password: e.target.value })}
            required
            fullWidth
          />
          <FormControl fullWidth>
            <InputLabel>Role</InputLabel>
            <Select
              value={form.role}
              label="Role"
              onChange={(e) => setForm({ ...form, role: e.target.value })}
            >
              <MenuItem value="admin">admin</MenuItem>
              <MenuItem value="operator">operator</MenuItem>
              <MenuItem value="viewer">viewer</MenuItem>
            </Select>
          </FormControl>
          {/* Optional profile fields */}
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>
            Profile (optional)
          </Typography>
          <TextField
            label="First name"
            value={form.first_name ?? ''}
            onChange={(e) => setForm({ ...form, first_name: e.target.value })}
            fullWidth
            slotProps={{
              htmlInput: { maxLength: 64 }
            }}
          />
          <TextField
            label="Last name"
            value={form.last_name ?? ''}
            onChange={(e) => setForm({ ...form, last_name: e.target.value })}
            fullWidth
            slotProps={{
              htmlInput: { maxLength: 64 }
            }}
          />
          <TextField
            label="Job title"
            value={form.job_title ?? ''}
            onChange={(e) => setForm({ ...form, job_title: e.target.value })}
            fullWidth
            slotProps={{
              htmlInput: { maxLength: 128 }
            }}
          />
          <TextField
            label="Phone"
            value={form.phone ?? ''}
            onChange={(e) => setForm({ ...form, phone: e.target.value })}
            helperText="Digits, spaces, and + - . ( )"
            fullWidth
            slotProps={{
              htmlInput: { maxLength: 32 }
            }}
          />
          <TextField
            label="Avatar URL"
            value={form.avatar_url ?? ''}
            onChange={(e) => setForm({ ...form, avatar_url: e.target.value })}
            helperText="Must start with http:// or https://"
            fullWidth
            slotProps={{
              htmlInput: { maxLength: 1024 }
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
          disabled={submitting || !form.username.trim() || !form.password}
        >
          {submitting ? <CircularProgress size={20} /> : 'Create User'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ============================================================
// Confirmation Dialog (reusable)
// ============================================================

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  onConfirm: () => void;
  onClose: () => void;
}

const ConfirmDialog: React.FC<ConfirmDialogProps> = ({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  onConfirm,
  onClose,
}) => (
  <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth>
    <DialogTitle>{title}</DialogTitle>
    <DialogContent>
      <DialogContentText>{message}</DialogContentText>
    </DialogContent>
    <DialogActions>
      <Button onClick={onClose}>Cancel</Button>
      <Button onClick={onConfirm} variant="contained" color="error">
        {confirmLabel}
      </Button>
    </DialogActions>
  </Dialog>
);

// ============================================================
// Temporary Password Dialog
// ============================================================

interface TempPasswordDialogProps {
  open: boolean;
  username: string;
  tempPassword: string;
  onClose: () => void;
  /** Overrides for other one-time secrets (an API token). */
  title?: string;
  warning?: string;
  copyAriaLabel?: string;
}

const TempPasswordDialog: React.FC<TempPasswordDialogProps> = ({
  open,
  username,
  tempPassword,
  onClose,
  title,
  warning,
  copyAriaLabel = 'copy temp password',
}) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(tempPassword);
      setCopied(true);
      setTimeout(() => setCopied(false), 3000);
    } catch {
      // clipboard access denied - silently ignore
    }
  };

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{title ?? `Temporary Password for ${username}`}</DialogTitle>
      <DialogContent>
        <Alert severity="warning" sx={{ mb: 2 }}>
          {warning ??
            'This password is shown only once. Copy it now before closing. The user must change it on first login.'}
        </Alert>
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            gap: 1,
            p: 2,
            bgcolor: 'action.hover',
            borderRadius: 1,
            wordBreak: 'break-all',
          }}
        >
          <Typography variant="mono" component="div" sx={{ flexGrow: 1, fontSize: '0.9375rem' }}>
            {tempPassword}
          </Typography>
          <Tooltip title={copied ? 'Copied!' : 'Copy to clipboard'}>
            <IconButton
              onClick={handleCopy}
              size="small"
              aria-label={copyAriaLabel}
            >
              {copied ? <CheckCircleIcon color="success" /> : <CopyIcon />}
            </IconButton>
          </Tooltip>
        </Box>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} variant="contained">
          Done
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ============================================================
// Service users: create, and manage their API tokens
// ============================================================

/** Error text from an ApiError body ({detail}) or an Error. */
function apiErrorText(err: unknown, fallback: string): string {
  if (err && typeof err === 'object' && 'data' in err) {
    const data = (err as { data: unknown }).data;
    if (data && typeof data === 'object' && 'detail' in data) {
      const detail = (data as { detail: unknown }).detail;
      if (typeof detail === 'string') return detail;
    }
  }
  if (err instanceof Error) return err.message;
  return fallback;
}

interface AddServiceUserDialogProps {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}

const AddServiceUserDialog: React.FC<AddServiceUserDialogProps> = ({
  open,
  onClose,
  onCreated,
}) => {
  const [username, setUsername] = useState('');
  const [role, setRole] = useState('viewer');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleClose = () => {
    setUsername('');
    setRole('viewer');
    setError(null);
    setSubmitting(false);
    onClose();
  };

  const handleSubmit = async () => {
    setSubmitting(true);
    setError(null);
    try {
      await adminApi.createServiceUser({ username: username.trim(), role });
      onCreated();
      handleClose();
    } catch (err: unknown) {
      setError(apiErrorText(err, 'Failed to create service user.'));
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Add Service User</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Alert severity="info">
            A service user cannot sign in. It only owns API tokens, and its
            tokens act with its role. Give it the smallest role it needs.
          </Alert>
          {error && <Alert severity="error">{error}</Alert>}
          <TextField
            label="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            helperText="For example agent-inventory. Letters, digits and . _ @ : -"
            required
            autoFocus
            fullWidth
            slotProps={{ htmlInput: { maxLength: 64 } }}
          />
          <FormControl fullWidth>
            <InputLabel id="service-user-role-label">Role</InputLabel>
            <Select
              labelId="service-user-role-label"
              value={role}
              label="Role"
              onChange={(e) => setRole(e.target.value)}
            >
              <MenuItem value="viewer">viewer</MenuItem>
              <MenuItem value="operator">operator</MenuItem>
            </Select>
          </FormControl>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={submitting}>
          Cancel
        </Button>
        <Button
          onClick={handleSubmit}
          variant="contained"
          disabled={submitting || !username.trim()}
        >
          {submitting ? <CircularProgress size={20} /> : 'Create Service User'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

interface ServiceUserTokensDialogProps {
  user: AdminUser | null;
  onClose: () => void;
}

const ServiceUserTokensDialog: React.FC<ServiceUserTokensDialogProps> = ({
  user,
  onClose,
}) => {
  const [tokens, setTokens] = useState<ApiToken[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [scope, setScope] = useState('read');
  const [expiresDays, setExpiresDays] = useState<string>('30');
  const [submitting, setSubmitting] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<ApiToken | null>(null);
  const [created, setCreated] = useState<ApiTokenCreated | null>(null);

  const userId = user?.id ?? null;

  // Bumped after a create or revoke to reload the list.
  const [reloadKey, setReloadKey] = useState(0);
  const load = () => setReloadKey((k) => k + 1);

  // The parent mounts one dialog per user (key = user id), so the form
  // state starts fresh for each user; this only loads the list.
  React.useEffect(() => {
    if (userId === null) return;
    let cancelled = false;
    adminApi.listUserApiTokens(userId).then(
      (rows) => {
        if (!cancelled) setTokens(rows);
      },
      (err: unknown) => {
        if (!cancelled) setError(apiErrorText(err, 'Failed to load tokens.'));
      }
    );
    return () => {
      cancelled = true;
    };
  }, [userId, reloadKey]);

  const handleCreate = async () => {
    if (userId === null) return;
    setSubmitting(true);
    setError(null);
    try {
      const input: ApiTokenCreateInput = { name: name.trim(), scope };
      if (expiresDays !== 'never') input.expires_in_days = Number(expiresDays);
      const result = await adminApi.createUserApiToken(userId, input);
      setCreated(result);
      setName('');
      load();
    } catch (err: unknown) {
      setError(apiErrorText(err, 'Failed to create token.'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async () => {
    if (!revokeTarget) return;
    try {
      await adminApi.revokeApiToken(revokeTarget.id);
      setRevokeTarget(null);
      load();
    } catch (err: unknown) {
      setRevokeTarget(null);
      setError(apiErrorText(err, 'Failed to revoke token.'));
    }
  };

  return (
    <Dialog open={user !== null} onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>API tokens of {user?.username}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Alert severity="info">
            These tokens act as {user?.username} with the role{' '}
            <strong>{user?.role}</strong>. A read token may only read and
            cannot run network probes.
          </Alert>
          {error && (
            <Alert severity="error" onClose={() => setError(null)}>
              {error}
            </Alert>
          )}
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
            <TextField
              label="Token name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              size="small"
              sx={{ flex: 1 }}
              slotProps={{ htmlInput: { maxLength: 120 } }}
            />
            <FormControl size="small" sx={{ minWidth: 120 }}>
              <InputLabel id="token-scope-label">Scope</InputLabel>
              <Select
                labelId="token-scope-label"
                value={scope}
                label="Scope"
                onChange={(e) => setScope(e.target.value)}
              >
                <MenuItem value="read">read</MenuItem>
                <MenuItem value="write">write</MenuItem>
              </Select>
            </FormControl>
            <FormControl size="small" sx={{ minWidth: 140 }}>
              <InputLabel id="token-expiry-label">Expires</InputLabel>
              <Select
                labelId="token-expiry-label"
                value={expiresDays}
                label="Expires"
                onChange={(e) => setExpiresDays(e.target.value)}
              >
                <MenuItem value="30">in 30 days</MenuItem>
                <MenuItem value="90">in 90 days</MenuItem>
                <MenuItem value="365">in 365 days</MenuItem>
                <MenuItem value="never">never</MenuItem>
              </Select>
            </FormControl>
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              onClick={handleCreate}
              disabled={submitting || !name.trim() || !user?.is_active}
            >
              Create token
            </Button>
          </Stack>
          {tokens === null ? (
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 2 }}>
              <CircularProgress size={24} />
            </Box>
          ) : tokens.length === 0 ? (
            <Typography variant="body2" sx={{ color: 'text.secondary' }}>
              No tokens yet.
            </Typography>
          ) : (
            <Table size="small" aria-label="service user tokens">
              <TableHead>
                <TableRow>
                  <TableCell>Name</TableCell>
                  <TableCell>Prefix</TableCell>
                  <TableCell>Scope</TableCell>
                  <TableCell>Expires</TableCell>
                  <TableCell>Last used</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell align="right">Actions</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {tokens.map((t) => (
                  <TableRow key={t.id}>
                    <TableCell>{t.name}</TableCell>
                    <TableCell sx={{ typography: 'mono' }}>{t.token_prefix}</TableCell>
                    <TableCell>{t.scope}</TableCell>
                    <TableCell>{t.expires_at ? formatDate(t.expires_at) : 'Never'}</TableCell>
                    <TableCell>{formatDate(t.last_used_at)}</TableCell>
                    <TableCell>
                      {t.is_active ? (
                        <Chip label="Active" color="success" size="small" />
                      ) : (
                        <Chip
                          label={t.revoked_at ? 'Revoked' : 'Expired'}
                          size="small"
                        />
                      )}
                    </TableCell>
                    <TableCell align="right">
                      {t.revoked_at === null && (
                        <Tooltip title="Revoke token">
                          <IconButton
                            size="small"
                            color="error"
                            onClick={() => setRevokeTarget(t)}
                            aria-label={`revoke token ${t.name}`}
                          >
                            <DeleteIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Close</Button>
      </DialogActions>
      <ConfirmDialog
        open={revokeTarget !== null}
        title="Revoke Token"
        message={`Revoke token "${revokeTarget?.name}"? Requests with it fail at once. This cannot be undone.`}
        confirmLabel="Revoke"
        onConfirm={handleRevoke}
        onClose={() => setRevokeTarget(null)}
      />
      <TempPasswordDialog
        open={created !== null}
        username={user?.username ?? ''}
        tempPassword={created?.plaintext_token ?? ''}
        title={`New API token "${created?.name ?? ''}"`}
        warning="This token is shown only once. Copy it now before closing. Store it like a password."
        copyAriaLabel="copy api token"
        onClose={() => setCreated(null)}
      />
    </Dialog>
  );
};

// ============================================================
// Tab A: Users
// ============================================================

const AdminUsers: React.FC = () => {
  const [addOpen, setAddOpen] = useState(false);
  const [addServiceOpen, setAddServiceOpen] = useState(false);
  const [tokensTarget, setTokensTarget] = useState<AdminUser | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AdminUser | null>(null);
  const [rotateTarget, setRotateTarget] = useState<AdminUser | null>(null);
  const [resetTarget, setResetTarget] = useState<AdminUser | null>(null);
  const [assignRoleTarget, setAssignRoleTarget] = useState<AdminUser | null>(null);
  const [tempPwdState, setTempPwdState] = useState<{
    open: boolean;
    username: string;
    password: string;
  }>({ open: false, username: '', password: '' });
  const [actionError, setActionError] = useState<string | null>(null);

  const {
    data: users,
    loading,
    error,
    refetch,
  } = usePolling<AdminUser[]>(adminApi.listUsers, {
    interval: 30000,
    enabled: true,
  });

  const { data: rbacRoles } = usePolling<RbacRole[]>(rbacApi.roles, {
    interval: 0,
    enabled: true,
  });

  const handleToggleActive = async (user: AdminUser) => {
    try {
      await adminApi.updateUser(user.id, { is_active: !user.is_active });
      refetch();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to update user.'
      );
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    try {
      await adminApi.deleteUser(deleteTarget.id);
      setDeleteTarget(null);
      refetch();
    } catch (err) {
      setDeleteTarget(null);
      setActionError(
        err instanceof Error ? err.message : 'Failed to delete user.'
      );
    }
  };

  const handleForceRotation = async () => {
    if (!rotateTarget) return;
    try {
      await adminApi.forcePasswordRotation(rotateTarget.id);
      setRotateTarget(null);
      refetch();
    } catch (err) {
      setRotateTarget(null);
      setActionError(
        err instanceof Error ? err.message : 'Failed to force rotation.'
      );
    }
  };

  const handleResetPassword = async () => {
    if (!resetTarget) return;
    try {
      const result = await adminApi.resetPassword(resetTarget.id);
      setResetTarget(null);
      setTempPwdState({
        open: true,
        username: result.username,
        password: result.temp_password,
      });
      refetch();
    } catch (err) {
      setResetTarget(null);
      setActionError(
        err instanceof Error ? err.message : 'Failed to reset password.'
      );
    }
  };

  const columns: GridColDef<AdminUser>[] = [
    {
      field: 'username',
      headerName: 'Username',
      flex: 1.2,
      minWidth: 120,
      renderCell: (params) => <TruncatedCell value={params.value as string} />,
    },
    {
      field: 'email',
      headerName: 'Email',
      flex: 1.5,
      minWidth: 140,
      valueGetter: (_value: unknown, row: AdminUser) => row.email ?? '-',
      renderCell: (params) => <TruncatedCell value={params.value as string} />,
    },
    {
      field: 'role',
      headerName: 'Role',
      width: 190,
      renderCell: ({ row }: { row: AdminUser }) => (
        <Stack direction="row" spacing={0.5} sx={{ alignItems: 'center', height: '100%' }}>
          <Chip label={row.role} color={roleChipColor(row.role)} size="small" />
          {row.is_service_account && (
            <Chip label="Service user" variant="outlined" size="small" />
          )}
        </Stack>
      ),
    },
    {
      field: 'is_active',
      headerName: 'Status',
      width: 110,
      renderCell: ({ row }: { row: AdminUser }) =>
        row.is_active ? (
          <Chip label="Active" color="success" size="small" />
        ) : (
          <Chip label="Disabled" color="default" size="small" />
        ),
    },
    {
      field: 'last_login_at',
      headerName: 'Last Login',
      flex: 1,
      minWidth: 120,
      valueGetter: (_value: unknown, row: AdminUser) =>
        formatDate(row.last_login_at),
    },
    {
      field: 'created_at',
      headerName: 'Created',
      flex: 1,
      minWidth: 120,
      valueGetter: (_value: unknown, row: AdminUser) =>
        formatDate(row.created_at),
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 240,
      sortable: false,
      renderCell: ({ row }: { row: AdminUser }) => (
        <Stack direction="row" spacing={0.5} sx={{
          alignItems: "center"
        }}>
          <Tooltip title={row.is_active ? 'Disable user' : 'Enable user'}>
            <IconButton
              size="small"
              onClick={() => handleToggleActive(row)}
              aria-label={row.is_active ? 'disable user' : 'enable user'}
            >
              {row.is_active ? (
                <BlockIcon fontSize="small" />
              ) : (
                <CheckIcon fontSize="small" color="success" />
              )}
            </IconButton>
          </Tooltip>
          <Tooltip title="Change role">
            <IconButton
              size="small"
              onClick={() => setAssignRoleTarget(row)}
              aria-label="change role"
            >
              <ManageAccountsIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          {row.is_service_account ? (
            <Tooltip title="API tokens">
              <IconButton
                size="small"
                onClick={() => setTokensTarget(row)}
                aria-label="manage api tokens"
              >
                <KeyIcon fontSize="small" />
              </IconButton>
            </Tooltip>
          ) : (
            <>
              <Tooltip title="Reset password (generates temp)">
                <IconButton
                  size="small"
                  onClick={() => setResetTarget(row)}
                  aria-label="reset password"
                >
                  <LockResetIcon fontSize="small" />
                </IconButton>
              </Tooltip>
              <Tooltip title="Force password rotation on next login">
                <IconButton
                  size="small"
                  onClick={() => setRotateTarget(row)}
                  aria-label="force password rotation"
                >
                  <RotateIcon fontSize="small" />
                </IconButton>
              </Tooltip>
            </>
          )}
          <Tooltip title="Delete user">
            <IconButton
              size="small"
              color="error"
              onClick={() => setDeleteTarget(row)}
              aria-label="delete user"
            >
              <DeleteIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Stack>
      ),
    },
  ];

  if (loading && !users) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          alignItems: "center",
          minHeight: 300
        }}>
        <CircularProgress />
      </Box>
    );
  }

  if (error) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load users"
        description={error.message}
        onRetry={() => refetch()}
      />
    );
  }

  return (
    <Box>
      {actionError && (
        <Alert
          severity="error"
          onClose={() => setActionError(null)}
          sx={{ mb: 2 }}
        >
          {actionError}
        </Alert>
      )}
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h6">Users</Typography>
        <Stack direction="row" spacing={1}>
          <Tooltip title="Refresh user list">
            <IconButton onClick={refetch} aria-label="refresh users">
              <RefreshIcon />
            </IconButton>
          </Tooltip>
          <Button
            variant="outlined"
            startIcon={<KeyIcon />}
            onClick={() => setAddServiceOpen(true)}
          >
            Add Service User
          </Button>
          <Button
            variant="contained"
            startIcon={<AddIcon />}
            onClick={() => setAddOpen(true)}
          >
            Add User
          </Button>
        </Stack>
      </Box>
      <Paper>
        <DataGrid
          rows={users ?? []}
          columns={columns}
          autoHeight
          disableRowSelectionOnClick
          pageSizeOptions={[10, 25, 50]}
          initialState={{
            pagination: { paginationModel: { pageSize: 25 } },
          }}
          getRowClassName={({ row }: { row: AdminUser }) =>
            row.is_active ? '' : 'row-disabled'
          }
          slots={{
            noRowsOverlay: () => (
              <EmptyState
                title="No users found"
                description="Add a user to get started."
              />
            ),
          }}
          sx={{
            '& .row-disabled': {
              opacity: 0.5,
            },
          }}
        />
      </Paper>
      <AddUserDialog
        open={addOpen}
        onClose={() => setAddOpen(false)}
        onCreated={refetch}
      />
      <AddServiceUserDialog
        open={addServiceOpen}
        onClose={() => setAddServiceOpen(false)}
        onCreated={refetch}
      />
      {tokensTarget && (
        <ServiceUserTokensDialog
          key={tokensTarget.id}
          user={tokensTarget}
          onClose={() => setTokensTarget(null)}
        />
      )}
      <ConfirmDialog
        open={deleteTarget !== null}
        title="Delete User"
        message={`Are you sure you want to delete user "${deleteTarget?.username}"? This action cannot be undone.`}
        confirmLabel="Delete"
        onConfirm={handleDelete}
        onClose={() => setDeleteTarget(null)}
      />
      <ConfirmDialog
        open={rotateTarget !== null}
        title="Force Password Rotation"
        message={`Force "${rotateTarget?.username}" to change their password on next login?`}
        confirmLabel="Force Rotation"
        onConfirm={handleForceRotation}
        onClose={() => setRotateTarget(null)}
      />
      <ConfirmDialog
        open={resetTarget !== null}
        title="Reset Password"
        message={`Reset the password for "${resetTarget?.username}"? A temporary password will be generated. The user must change it on next login. The password is shown only once.`}
        confirmLabel="Reset Password"
        onConfirm={handleResetPassword}
        onClose={() => setResetTarget(null)}
      />
      <TempPasswordDialog
        open={tempPwdState.open}
        username={tempPwdState.username}
        tempPassword={tempPwdState.password}
        onClose={() =>
          setTempPwdState({ open: false, username: '', password: '' })
        }
      />
      <AssignRoleDialog
        open={assignRoleTarget !== null}
        user={assignRoleTarget}
        roles={Array.isArray(rbacRoles) ? rbacRoles : []}
        onClose={() => setAssignRoleTarget(null)}
        onAssigned={refetch}
      />
    </Box>
  );
};

// ============================================================
// Assign Role Dialog (accessible from Users tab)
// ============================================================

interface AssignRoleDialogProps {
  open: boolean;
  user: AdminUser | null;
  roles: RbacRole[];
  onClose: () => void;
  onAssigned: () => void;
}

const AssignRoleDialog: React.FC<AssignRoleDialogProps> = ({
  open,
  user,
  roles,
  onClose,
  onAssigned,
}) => {
  const [selectedRoleId, setSelectedRoleId] = useState<number | ''>('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pushToast = useToast();

  const handleClose = () => {
    setSelectedRoleId('');
    setError(null);
    setSubmitting(false);
    onClose();
  };

  const handleSubmit = async () => {
    if (!user || selectedRoleId === '') return;
    setSubmitting(true);
    setError(null);
    try {
      await rbacApi.assignRoleToUser(user.id, selectedRoleId as number);
      pushToast(`Role assigned to ${user.username}.`, 'success');
      onAssigned();
      handleClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to assign role.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="xs" fullWidth>
      <DialogTitle>Change Role for {user?.username}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {error && <Alert severity="error">{error}</Alert>}
          <FormControl fullWidth>
            <InputLabel id="assign-role-select-label">Role</InputLabel>
            <Select
              labelId="assign-role-select-label"
              value={selectedRoleId}
              label="Role"
              onChange={(e) => setSelectedRoleId(e.target.value as number)}
            >
              {roles.map((r) => (
                <MenuItem key={r.id} value={r.id}>
                  {r.name}
                  {r.is_system && (
                    <Chip label="system" size="small" sx={{ ml: 1 }} />
                  )}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={submitting}>Cancel</Button>
        <Button
          variant="contained"
          onClick={handleSubmit}
          disabled={submitting || selectedRoleId === ''}
        >
          {submitting ? <CircularProgress size={20} /> : 'Save'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ============================================================
// Permission checkboxes section (used by Create/Edit dialogs)
// ============================================================

interface PermissionSectionProps {
  permissions: RbacPermission[];
  selected: string[];
  readOnly?: boolean;
  onChange: (keys: string[]) => void;
}

const PermissionSection: React.FC<PermissionSectionProps> = ({
  permissions,
  selected,
  readOnly = false,
  onChange,
}) => {
  const byCategory = permissions.reduce<Record<string, RbacPermission[]>>(
    (acc, p) => {
      if (!acc[p.category]) acc[p.category] = [];
      acc[p.category].push(p);
      return acc;
    },
    {}
  );

  const handleToggle = (key: string) => {
    if (readOnly) return;
    if (selected.includes(key)) {
      onChange(selected.filter((k) => k !== key));
    } else {
      onChange([...selected, key]);
    }
  };

  return (
    <Box>
      {Object.entries(byCategory).sort(([a], [b]) => a.localeCompare(b)).map(([cat, perms]) => (
        <Accordion key={cat} disableGutters defaultExpanded={false}>
          <AccordionSummary expandIcon={<ExpandMoreIcon />}>
            <Typography variant="subtitle2">{cat}</Typography>
            <Typography
              variant="caption"
              sx={{
                color: "text.secondary",
                ml: 1,
                alignSelf: 'center'
              }}>
              ({perms.filter((p) => selected.includes(p.key)).length}/{perms.length})
            </Typography>
          </AccordionSummary>
          <AccordionDetails>
            <FormGroup>
              {perms.map((p) => (
                <FormControlLabel
                  key={p.key}
                  control={
                    <Checkbox
                      checked={selected.includes(p.key)}
                      onChange={() => handleToggle(p.key)}
                      disabled={readOnly}
                      size="small"
                    />
                  }
                  label={
                    <Box>
                      <Typography variant="mono" component="span">
                        {p.key}
                      </Typography>
                      {p.extension && (
                        <Chip
                          size="small"
                          variant="outlined"
                          label="extension"
                          title={`Added by the extension ${p.extension}`}
                          sx={{ ml: 1 }}
                        />
                      )}
                      {p.description && (
                        <Typography
                          variant="caption"
                          sx={{
                            color: "text.secondary",
                            display: "block"
                          }}>
                          {p.description}
                        </Typography>
                      )}
                    </Box>
                  }
                />
              ))}
            </FormGroup>
          </AccordionDetails>
        </Accordion>
      ))}
    </Box>
  );
};

// ============================================================
// Create Role Dialog
// ============================================================

interface CreateRoleDialogProps {
  open: boolean;
  permissions: RbacPermission[];
  onClose: () => void;
  onCreated: () => void;
}

const CreateRoleDialog: React.FC<CreateRoleDialogProps> = ({
  open,
  permissions,
  onClose,
  onCreated,
}) => {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pushToast = useToast();

  const reset = () => {
    setName('');
    setDescription('');
    setSelectedKeys([]);
    setError(null);
    setSubmitting(false);
  };

  const handleClose = () => {
    reset();
    onClose();
  };

  const handleSubmit = async () => {
    if (!name.trim() || selectedKeys.length === 0) return;
    setSubmitting(true);
    setError(null);
    try {
      await rbacApi.createRole({
        name: name.trim(),
        description: description.trim(),
        permission_keys: selectedKeys,
      });
      pushToast(`Role "${name.trim()}" created.`, 'success');
      onCreated();
      handleClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create role.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Create Role</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {error && <Alert severity="error">{error}</Alert>}
          <TextField
            label="Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            autoFocus
            fullWidth
          />
          <TextField
            label="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            multiline
            rows={2}
            fullWidth
          />
          <Typography variant="subtitle2">Permissions</Typography>
          {permissions.length === 0 ? (
            <CircularProgress size={20} />
          ) : (
            <PermissionSection
              permissions={permissions}
              selected={selectedKeys}
              onChange={setSelectedKeys}
            />
          )}
          {selectedKeys.length === 0 && (
            <Typography variant="caption" color="error">
              Select at least one permission.
            </Typography>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={submitting}>Cancel</Button>
        <Button
          variant="contained"
          onClick={handleSubmit}
          disabled={submitting || !name.trim() || selectedKeys.length === 0}
        >
          {submitting ? <CircularProgress size={20} /> : 'Create Role'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ============================================================
// Edit Role Dialog
// ============================================================

interface EditRoleDialogProps {
  open: boolean;
  role: RbacRole | null;
  permissions: RbacPermission[];
  onClose: () => void;
  onUpdated: () => void;
}

const EditRoleDialog: React.FC<EditRoleDialogProps> = ({
  open,
  role,
  permissions,
  onClose,
  onUpdated,
}) => {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pushToast = useToast();

  React.useEffect(() => {
    if (role) {
      setName(role.name);
      setDescription(role.description ?? '');
      setSelectedKeys(role.permission_keys ?? []);
      setError(null);
    }
  }, [role]);

  const handleClose = () => {
    setError(null);
    setSubmitting(false);
    onClose();
  };

  const handleSubmit = async () => {
    if (!role || !name.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      const payload: { name?: string; description?: string; permission_keys?: string[] } = {
        name: name.trim(),
        description: description.trim(),
      };
      if (!role.is_system) {
        payload.permission_keys = selectedKeys;
      }
      await rbacApi.updateRole(role.id, payload);
      pushToast(`Role "${name.trim()}" updated.`, 'success');
      onUpdated();
      handleClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update role.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Edit Role{role?.is_system ? ' (System)' : ''}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {error && <Alert severity="error">{error}</Alert>}
          <TextField
            label="Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            autoFocus
            fullWidth
          />
          <TextField
            label="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            multiline
            rows={2}
            fullWidth
          />
          <Typography variant="subtitle2">Permissions</Typography>
          {role?.is_system && (
            <Alert severity="info" sx={{ py: 0.5 }}>
              System roles cannot have their permissions modified. You can still
              edit the name and description for translations.
            </Alert>
          )}
          {permissions.length === 0 ? (
            <CircularProgress size={20} />
          ) : (
            <PermissionSection
              permissions={permissions}
              selected={selectedKeys}
              readOnly={role?.is_system ?? false}
              onChange={setSelectedKeys}
            />
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={submitting}>Cancel</Button>
        <Button
          variant="contained"
          onClick={handleSubmit}
          disabled={submitting || !name.trim()}
        >
          {submitting ? <CircularProgress size={20} /> : 'Save Changes'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

// ============================================================
// Tab B: RBAC Roles
// ============================================================

const AdminRoles: React.FC = () => {
  const [createOpen, setCreateOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<RbacRole | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<RbacRole | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const {
    data: roles,
    loading: rolesLoading,
    error: rolesError,
    refetch: refetchRoles,
  } = usePolling<RbacRole[]>(rbacApi.roles, { interval: 30000, enabled: true });

  const {
    data: permissions,
  } = usePolling<RbacPermission[]>(rbacApi.permissions, { interval: 0, enabled: true });

  const handleDelete = async () => {
    if (!deleteTarget) return;
    try {
      await rbacApi.deleteRole(deleteTarget.id);
      setDeleteTarget(null);
      refetchRoles();
    } catch (err) {
      setDeleteTarget(null);
      setActionError(err instanceof Error ? err.message : 'Failed to delete role.');
    }
  };

  const canManageRoles = useExtensions().hasFeature('custom-roles');

  const columns: GridColDef<RbacRole>[] = [
    {
      field: 'name',
      headerName: 'Name',
      flex: 1,
      minWidth: 120,
      renderCell: (params) => <TruncatedCell value={params.value as string} />,
    },
    {
      field: 'description',
      headerName: 'Description',
      flex: 1.5,
      minWidth: 140,
      valueGetter: (_value: unknown, row: RbacRole) => row.description ?? '-',
      renderCell: (params) => <TruncatedCell value={params.value as string} />,
    },
    {
      field: 'is_system',
      headerName: 'System',
      width: 100,
      renderCell: ({ row }: { row: RbacRole }) =>
        row.is_system ? (
          <Chip label="system" color="warning" size="small" />
        ) : (
          <Chip label="custom" color="primary" size="small" />
        ),
    },
    {
      field: 'permission_keys',
      headerName: '# Permissions',
      width: 120,
      valueGetter: (_value: unknown, row: RbacRole) =>
        row.permission_keys?.length ?? 0,
    },
    {
      field: 'updated_at',
      headerName: 'Updated',
      width: 150,
      valueGetter: (_value: unknown, row: RbacRole) =>
        formatDate(row.updated_at),
    },
    // Creating, editing and deleting roles is the plugin "custom-roles"
    // feature; Core lists the built-in roles read-only.
    ...(!canManageRoles ? [] : [{
      field: 'actions',
      headerName: 'Actions',
      width: 130,
      sortable: false,
      renderCell: ({ row }: { row: RbacRole }) => (
        <Stack direction="row" spacing={0.5} sx={{
          alignItems: "center"
        }}>
          <Tooltip title="Edit role">
            <IconButton
              size="small"
              onClick={() => setEditTarget(row)}
              aria-label="edit role"
            >
              <EditIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          <Tooltip title={row.is_system ? 'Cannot delete system roles' : 'Delete role'}>
            <span>
              <IconButton
                size="small"
                color="error"
                onClick={() => setDeleteTarget(row)}
                disabled={row.is_system}
                aria-label="delete role"
              >
                <DeleteIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
        </Stack>
      ),
    } satisfies GridColDef<RbacRole>]),
  ];

  if (rolesLoading && !roles) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          alignItems: "center",
          minHeight: 200
        }}>
        <CircularProgress />
      </Box>
    );
  }

  if (rolesError) {
    return (
      <EmptyState
        variant="error"
        title="Couldn't load roles"
        description={rolesError.message}
        onRetry={() => refetchRoles()}
      />
    );
  }

  return (
    <Box>
      {actionError && (
        <Alert severity="error" onClose={() => setActionError(null)} sx={{ mb: 2 }}>
          {actionError}
        </Alert>
      )}
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h6">Roles</Typography>
        <Stack direction="row" spacing={1}>
          <Tooltip title="Refresh roles">
            <IconButton onClick={refetchRoles} aria-label="refresh roles">
              <RefreshIcon />
            </IconButton>
          </Tooltip>
          {canManageRoles && (
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              onClick={() => setCreateOpen(true)}
            >
              Create Role
            </Button>
          )}
        </Stack>
      </Box>
      <Paper>
        <DataGrid
          rows={Array.isArray(roles) ? roles : []}
          columns={columns}
          autoHeight
          disableRowSelectionOnClick
          pageSizeOptions={[10, 25, 50]}
          initialState={{ pagination: { paginationModel: { pageSize: 25 } } }}
          slots={{
            noRowsOverlay: () => (
              <EmptyState
                title="No roles defined"
                description="Roles control what actions users can perform."
              />
            ),
          }}
        />
      </Paper>
      <CreateRoleDialog
        open={createOpen}
        permissions={Array.isArray(permissions) ? permissions : []}
        onClose={() => setCreateOpen(false)}
        onCreated={refetchRoles}
      />
      <EditRoleDialog
        open={editTarget !== null}
        role={editTarget}
        permissions={Array.isArray(permissions) ? permissions : []}
        onClose={() => setEditTarget(null)}
        onUpdated={refetchRoles}
      />
      <ConfirmDialog
        open={deleteTarget !== null}
        title="Delete Role"
        message={`Delete role "${deleteTarget?.name}"? Users assigned to this role will have their role cleared.`}
        confirmLabel="Delete"
        onConfirm={handleDelete}
        onClose={() => setDeleteTarget(null)}
      />
    </Box>
  );
};

// ============================================================
// Tab C: Permissions matrix
// ============================================================

const AdminPermissions: React.FC = () => {
  const { data: perms, loading, error, refetch } = usePolling<PermissionMap>(
    adminApi.getPermissions,
    { interval: 0, enabled: true }
  );

  if (loading && !perms) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          alignItems: "center",
          minHeight: 200
        }}>
        <CircularProgress />
      </Box>
    );
  }

  if (error) {
    return (
      <Alert severity="error">
        Failed to load permissions: {error.message}
      </Alert>
    );
  }

  const routePerms = perms?.route_permissions ?? {};
  const permToRoles = perms?.permission_to_roles ?? {};
  const allRoles = ['admin', 'operator', 'viewer'];
  const routes = Object.keys(routePerms).sort();

  return (
    <Box>
      <Alert severity="info" sx={{ mb: 2 }}>
        Read-only permissions matrix derived from the roles-as-code
        configuration. A check means that role has the required permission to
        call that route.
      </Alert>
      <Box
        sx={{
          display: "flex",
          justifyContent: "flex-end",
          mb: 1
        }}>
        <Tooltip title="Refresh permissions">
          <IconButton onClick={refetch} aria-label="refresh permissions">
            <RefreshIcon />
          </IconButton>
        </Tooltip>
      </Box>
      <Paper sx={{ overflowX: 'auto' }}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell sx={{ fontWeight: 'bold', minWidth: 220 }}>
                Route
              </TableCell>
              <TableCell sx={{ fontWeight: 'bold', minWidth: 120 }}>
                Required Permission
              </TableCell>
              {allRoles.map((role) => (
                <TableCell
                  key={role}
                  align="center"
                  sx={{ fontWeight: 'bold' }}
                >
                  <Chip
                    label={role}
                    color={roleChipColor(role)}
                    size="small"
                  />
                </TableCell>
              ))}
            </TableRow>
          </TableHead>
          <TableBody>
            {routes.map((route) => {
              const requiredPerm = routePerms[route];
              const rolesWithPerm = permToRoles[requiredPerm] ?? [];
              return (
                <TableRow key={route} hover>
                  <TableCell>
                    <Typography variant="mono" component="div">
                      {route}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Typography
                      variant="body2"
                      sx={{
                        color: "text.secondary",
                        fontSize: '0.8rem'
                      }}>
                      {requiredPerm}
                    </Typography>
                  </TableCell>
                  {allRoles.map((role) => (
                    <TableCell key={role} align="center">
                      {/* Shape and a spoken name, not colour alone. */}
                      {rolesWithPerm.includes(role) ? (
                        <CheckCircleIcon color="success" fontSize="small" titleAccess="Allowed" />
                      ) : (
                        <CloseIcon color="disabled" fontSize="small" titleAccess="Not allowed" />
                      )}
                    </TableCell>
                  ))}
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </Paper>
    </Box>
  );
};

// ============================================================
// Retention sub-panel (rendered inside the Audit Log tab)
// ============================================================

const SOURCE_CHIP_COLOR: Record<
  AuditRetentionInfo['source'],
  'warning' | 'primary' | 'default'
> = {
  env: 'warning',
  db: 'primary',
  default: 'default',
};

const AuditRetentionPanel: React.FC = () => {
  const pushToast = useToast();
  const [pruning, setPruning] = useState(false);

  const { data: retention, loading, error, refetch } = usePolling<AuditRetentionInfo>(
    auditLogApi.getRetention,
    { interval: 0, enabled: true }
  );

  const legalHoldActive = Boolean(retention?.legal_hold_active);

  const handlePruneNow = async () => {
    setPruning(true);
    try {
      const result = await auditLogApi.pruneNow();
      pushToast(
        `Pruned ${result.deleted} row${result.deleted !== 1 ? 's' : ''} (retention: ${result.retention_days} days).`,
        'success'
      );
      refetch();
    } catch (err) {
      // The backend returns 423 when legal hold is active.
      // Surface the backend detail message as the toast text.
      pushToast(
        err instanceof Error ? err.message : 'Prune failed.',
        'error'
      );
    } finally {
      setPruning(false);
    }
  };

  return (
    <Paper variant="outlined" sx={{ p: 2, mb: 3 }}>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 1
        }}>
        <Typography variant="subtitle1" sx={{
          fontWeight: "medium"
        }}>
          Retention
        </Typography>
        <Tooltip title="Refresh retention info">
          <IconButton size="small" onClick={refetch} aria-label="refresh retention info">
            <RefreshIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      </Box>
      {/* Legal hold banner - shown at top of panel when active. */}
      {legalHoldActive && (
        <Alert severity="warning" sx={{ mb: 2 }} data-testid="retention-legal-hold-alert">
          Legal hold is active. Audit log retention pruning is suspended. Disable
          Settings &gt; Organization &gt; Compliance &gt; Legal hold to resume.
        </Alert>
      )}
      {loading && !retention && (
        <Box
          sx={{
            display: "flex",
            justifyContent: "center",
            py: 2
          }}>
          <CircularProgress size={24} />
        </Box>
      )}
      {error && (
        <Alert severity="error" sx={{ mb: 1 }}>
          Failed to load retention info: {error.message}
        </Alert>
      )}
      {retention && (
        <Stack spacing={1.5}>
          <Stack
            direction="row"
            spacing={2}
            sx={{
              alignItems: "center",
              flexWrap: "wrap"
            }}>
            <Typography variant="body2">
              <strong>Retention:</strong> {retention.retention_days} days
            </Typography>
            <Chip
              label={retention.source}
              color={SOURCE_CHIP_COLOR[retention.source]}
              size="small"
              aria-label={`retention source: ${retention.source}`}
            />
          </Stack>

          <Stack
            direction="row"
            spacing={2}
            sx={{
              alignItems: "center",
              flexWrap: "wrap"
            }}>
            <Typography variant="body2">
              <strong>Last prune:</strong>{' '}
              {retention.last_prune_at ? (
                <RelativeDate value={retention.last_prune_at} />
              ) : (
                'Never'
              )}
            </Typography>
            {retention.last_prune_count !== null && (
              <Typography variant="body2" sx={{
                color: "text.secondary"
              }}>
                ({retention.last_prune_count} row{retention.last_prune_count !== 1 ? 's' : ''} deleted)
              </Typography>
            )}
          </Stack>

          <Box>
            <Button
              variant="outlined"
              color="warning"
              size="small"
              startIcon={pruning ? <CircularProgress size={14} /> : <DeleteSweepIcon fontSize="small" />}
              onClick={handlePruneNow}
              disabled={pruning || legalHoldActive}
              aria-label="prune audit log now"
            >
              {pruning ? 'Pruning...' : 'Prune now'}
            </Button>
          </Box>

          <Alert severity="info" icon={false} sx={{ py: 0.5 }}>
            <Typography variant="caption">
              <code>NETMAPPER_AUDIT_RETENTION_DAYS</code> sets the start value. A value saved on the Logs page wins over it. With no saved value, set the env var to 0 or a negative value to disable pruning.
            </Typography>
          </Alert>
        </Stack>
      )}
    </Paper>
  );
};

// ============================================================
// Tab D: Audit Log
// ============================================================

const AdminAuditLog: React.FC = () => {
  const [query, setQuery] = useState<AuditLogQuery>({
    limit: 50,
    offset: 0,
  });
  const [exportFilters, setExportFilters] = useState<AuditLogExportFilters>({});
  const [exportLoading, setExportLoading] = useState<'csv' | 'jsonl' | null>(null);
  const pushToast = useToast();
  const { hasFeature } = useExtensions();
  const [filterDraft, setFilterDraft] = useState({
    actor: '',
    action: '',
    target_type: '',
    from_time: '',
    to_time: '',
  });

  const fetchAuditLog = useCallback(
    () => adminApi.getAuditLog(query),
    [query]
  );

  const { data: result, loading, error, refetch } = usePolling(
    fetchAuditLog,
    { interval: 0, enabled: true }
  );

  const handleExportDownload = async (format: 'csv' | 'jsonl') => {
    setExportLoading(format);
    try {
      const blob = await auditLogExportApi.download({ ...exportFilters, format });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `audit-log-${new Date().toISOString()}.${format}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Export failed';
      pushToast(`Export failed: ${msg}`, 'error');
    } finally {
      setExportLoading(null);
    }
  };

  const applyFilters = () => {
    setQuery({
      actor: filterDraft.actor.trim() || undefined,
      action: filterDraft.action.trim() || undefined,
      target_type: filterDraft.target_type.trim() || undefined,
      from_time: filterDraft.from_time || undefined,
      to_time: filterDraft.to_time || undefined,
      limit: 50,
      offset: 0,
    });
  };

  const clearFilters = () => {
    setFilterDraft({
      actor: '',
      action: '',
      target_type: '',
      from_time: '',
      to_time: '',
    });
    setQuery({ limit: 50, offset: 0 });
  };

  const columns: GridColDef<AuditLogRow>[] = [
    {
      field: 'occurred_at',
      headerName: 'Timestamp',
      width: 180,
      valueGetter: (_value: unknown, row: AuditLogRow) => {
        try {
          return new Date(row.occurred_at).toLocaleString();
        } catch {
          return row.occurred_at;
        }
      },
    },
    {
      field: 'actor_username',
      headerName: 'Actor',
      width: 180,
      valueGetter: (_value: unknown, row: AuditLogRow) => {
        const actor = row.actor_username ?? '-';
        const via = auditTokenLabel(row);
        return via ? `${actor} (via token ${via})` : actor;
      },
    },
    { field: 'action', headerName: 'Action', flex: 1, minWidth: 160 },
    {
      field: 'target_type',
      headerName: 'Target Type',
      width: 130,
      valueGetter: (_value: unknown, row: AuditLogRow) =>
        row.target_type ?? '-',
    },
    {
      field: 'target_id',
      headerName: 'Target ID',
      width: 100,
      valueGetter: (_value: unknown, row: AuditLogRow) =>
        row.target_id ?? '-',
    },
    {
      field: 'context',
      headerName: 'Context',
      flex: 1.5,
      minWidth: 160,
      valueGetter: (_value: unknown, row: AuditLogRow) => {
        if (!row.context) return '-';
        try {
          const s = JSON.stringify(row.context);
          return s.length > 120 ? s.slice(0, 117) + '...' : s;
        } catch {
          return '-';
        }
      },
    },
    {
      field: 'request_ip',
      headerName: 'IP',
      width: 130,
      cellClassName: MONO_CLASS,
      valueGetter: (_value: unknown, row: AuditLogRow) =>
        row.request_ip ?? '-',
    },
  ];

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "flex-end",
          mb: 1
        }}>
        <PageSettingsLink
          target="log-settings"
          label="Open Log Settings (audit log retention, level, file path)"
          size="small"
        />
      </Box>
      <AuditRetentionPanel />
      <Box sx={{
        mb: 2
      }}>
        <CompliancePanel />
      </Box>
      <Paper sx={{ p: 2, mb: 2 }}>
        <Typography variant="subtitle2" gutterBottom>
          Export filters
        </Typography>
        <AuditLogFilterForm value={exportFilters} onChange={setExportFilters} />
        <Stack direction="row" spacing={1} sx={{
          mt: 1.5
        }}>
          <Button
            size="small"
            variant="outlined"
            disabled={exportLoading === 'csv'}
            onClick={() => handleExportDownload('csv')}
          >
            {exportLoading === 'csv' ? 'Downloading...' : 'Download as CSV'}
          </Button>
          {/* JSON Lines export is an extension audit format. */}
          {hasFeature('audit-siem-export') && (
            <Button
              size="small"
              variant="outlined"
              disabled={exportLoading === 'jsonl'}
              onClick={() => handleExportDownload('jsonl')}
            >
              {exportLoading === 'jsonl' ? 'Downloading...' : 'Download as JSONL'}
            </Button>
          )}
        </Stack>
      </Paper>
      <Paper sx={{ p: 2, mb: 2 }}>
        <Typography variant="subtitle2" gutterBottom>
          Filters
        </Typography>
        <Grid container spacing={2} sx={{
          alignItems: "flex-end"
        }}>
          <Grid size={{ xs: 12, sm: 6, md: 2 }}>
            <TextField
              label="Actor"
              size="small"
              fullWidth
              value={filterDraft.actor}
              onChange={(e) =>
                setFilterDraft({ ...filterDraft, actor: e.target.value })
              }
            />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 2 }}>
            <TextField
              label="Action"
              size="small"
              fullWidth
              value={filterDraft.action}
              onChange={(e) =>
                setFilterDraft({ ...filterDraft, action: e.target.value })
              }
            />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 2 }}>
            <TextField
              label="Target Type"
              size="small"
              fullWidth
              value={filterDraft.target_type}
              onChange={(e) =>
                setFilterDraft({
                  ...filterDraft,
                  target_type: e.target.value,
                })
              }
            />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 2 }}>
            <TextField
              label="From (ISO date)"
              size="small"
              fullWidth
              placeholder="2026-01-01T00:00:00"
              value={filterDraft.from_time}
              onChange={(e) =>
                setFilterDraft({ ...filterDraft, from_time: e.target.value })
              }
            />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 2 }}>
            <TextField
              label="To (ISO date)"
              size="small"
              fullWidth
              placeholder="2026-12-31T23:59:59"
              value={filterDraft.to_time}
              onChange={(e) =>
                setFilterDraft({ ...filterDraft, to_time: e.target.value })
              }
            />
          </Grid>
          <Grid size={{ xs: 12, sm: 6, md: 2 }}>
            <Stack direction="row" spacing={1}>
              <Button
                variant="contained"
                size="small"
                onClick={applyFilters}
                aria-label="apply audit log filters"
              >
                Apply
              </Button>
              <Button size="small" onClick={clearFilters}>
                Clear
              </Button>
            </Stack>
          </Grid>
        </Grid>
      </Paper>
      {error && !loading && (
        <EmptyState
          variant="error"
          title="Couldn't load audit log"
          description={error.message}
          onRetry={() => refetch()}
        />
      )}
      {!error && (
        <>
          <Box
            sx={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              mb: 1
            }}>
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>
              {result ? `${result.total} total entries` : ''}
            </Typography>
            <Tooltip title="Refresh audit log">
              <IconButton onClick={refetch} aria-label="refresh audit log">
                <RefreshIcon />
              </IconButton>
            </Tooltip>
          </Box>

          <Paper>
            <DataGrid
              rows={result?.rows ?? []}
              columns={columns}
              loading={loading}
              autoHeight
              disableRowSelectionOnClick
              pageSizeOptions={[25, 50, 100]}
              initialState={{
                pagination: { paginationModel: { pageSize: 50 } },
              }}
              rowCount={result?.total ?? 0}
              slots={{
                noRowsOverlay: () => (
                  <EmptyState
                    title="No audit log entries"
                    description="Audit events appear here when admin actions are performed."
                  />
                ),
              }}
            />
          </Paper>

          <Box
            sx={{
              display: "flex",
              justifyContent: "flex-end",
              gap: 1,
              mt: 1
            }}>
            <Button
              size="small"
              disabled={!query.offset || query.offset <= 0}
              onClick={() =>
                setQuery((q) => ({
                  ...q,
                  offset: Math.max(0, (q.offset ?? 0) - (q.limit ?? 50)),
                }))
              }
            >
              Previous
            </Button>
            <Button
              size="small"
              disabled={
                !result ||
                (query.offset ?? 0) + (query.limit ?? 50) >= result.total
              }
              onClick={() =>
                setQuery((q) => ({
                  ...q,
                  offset: (q.offset ?? 0) + (q.limit ?? 50),
                }))
              }
            >
              Next
            </Button>
          </Box>
        </>
      )}
    </Box>
  );
};

// ============================================================
// Tab E: System
// ============================================================

interface SystemStatCardProps {
  label: string;
  value: string | number | null | undefined;
}

const SystemStatCard: React.FC<SystemStatCardProps> = ({ label, value }) => (
  <Card variant="outlined">
    <CardContent sx={{ pb: '16px !important' }}>
      <Typography
        variant="overline"
        component="div"
        sx={{
          color: "text.secondary",
          mb: 0.5
        }}>
        {label}
      </Typography>
      {/* KPI number: serif `kpi` variant in the body text colour. */}
      <Typography
        variant="kpi"
        component="div"
        sx={{ color: 'text.primary', overflowWrap: 'anywhere' }}
      >
        {value === null || value === undefined ? 'N/A' : String(value)}
      </Typography>
    </CardContent>
  </Card>
);

const AdminSystem: React.FC = () => {
  const { data: sys, loading, error, refetch } = usePolling<SystemSnapshot>(
    adminApi.getSystem,
    { interval: 0, enabled: true }
  );

  const formatUptime = (seconds: number): string => {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    return `${d}d ${h}h ${m}m ${s}s`;
  };

  if (loading && !sys) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          alignItems: "center",
          minHeight: 200
        }}>
        <CircularProgress />
      </Box>
    );
  }

  if (error) {
    return (
      <Alert severity="error">
        Failed to load system info: {error.message}
      </Alert>
    );
  }

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h6">System</Typography>
        <Tooltip title="Refresh system info">
          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={refetch}
            aria-label="refresh system info"
          >
            Refresh
          </Button>
        </Tooltip>
      </Box>
      <Grid container spacing={2}>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard label="Version" value={sys?.version} />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard label="DB Kind" value={sys?.db_url_kind} />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard
            label="DB Size"
            value={
              sys?.db_size_mb !== null && sys?.db_size_mb !== undefined
                ? `${sys.db_size_mb} MB`
                : undefined
            }
          />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard
            label="Uptime"
            value={
              sys?.uptime_seconds !== undefined
                ? formatUptime(sys.uptime_seconds)
                : undefined
            }
          />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard label="Users" value={sys?.user_count} />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard label="Switches" value={sys?.switch_count} />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard label="Devices" value={sys?.device_count} />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard label="Scans" value={sys?.scan_count} />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard label="Alert Rules" value={sys?.alert_rule_count} />
        </Grid>
        <Grid size={{ xs: 12, sm: 6, md: 3 }}>
          <SystemStatCard label="Channels" value={sys?.channel_count} />
        </Grid>
        <Grid size={{ xs: 12, sm: 12, md: 6 }}>
          <Card variant="outlined">
            <CardContent sx={{ pb: '16px !important' }}>
              <Typography
                variant="caption"
                gutterBottom
                sx={{
                  color: "text.secondary",
                  display: "block"
                }}>
                Python Version
              </Typography>
              <Typography
                variant="mono"
                component="div"
                sx={{ wordBreak: 'break-all' }}
              >
                {sys?.python_version ?? 'N/A'}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
      {sys?.scheduler_jobs && sys.scheduler_jobs.length > 0 && (
        <Box sx={{
          mt: 3
        }}>
          <Divider sx={{ mb: 2 }} />
          <Typography variant="subtitle2" gutterBottom>
            Scheduler Jobs ({sys.scheduler_jobs.length})
          </Typography>
          <Stack spacing={1}>
            {sys.scheduler_jobs.map((job, i) => (
              <Typography
                key={i}
                variant="mono"
                component="div"
              >
                {job}
              </Typography>
            ))}
          </Stack>
        </Box>
      )}
      {/* AI cache stats */}
      <Box sx={{
        mt: 3
      }}>
        <Divider sx={{ mb: 2 }} />
        <AiCachePanel />
      </Box>
    </Box>
  );
};

// ============================================================
// Tab F: Firewall Channels
// ============================================================

// The three vendor types that register as firewall ARP sources.
const FIREWALL_KINDS: FirewallChannelKind[] = ['checkpoint', 'fortinet', 'palo_alto'];

// Config fields for each firewall vendor.
interface FirewallConfigFields {
  hostname: string;
  username?: string;
  password?: string;
  api_token?: string;
  vdom?: string;
  verify_ssl: boolean;
}

const DEFAULT_FIREWALL_CONFIG: FirewallConfigFields = {
  hostname: '',
  username: '',
  password: '',
  api_token: '',
  vdom: '',
  verify_ssl: true,
};

interface AddFirewallDialogProps {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
  userRole?: string;
}

const AddFirewallDialog: React.FC<AddFirewallDialogProps> = ({ open, onClose, onCreated, userRole }) => {
  const [name, setName] = useState('');
  const [kind, setKind] = useState<FirewallChannelKind>('checkpoint');
  const [cfg, setCfg] = useState<FirewallConfigFields>({ ...DEFAULT_FIREWALL_CONFIG });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reset = () => {
    setName('');
    setKind('checkpoint');
    setCfg({ ...DEFAULT_FIREWALL_CONFIG });
    setError(null);
    setSubmitting(false);
  };

  const handleClose = () => { reset(); onClose(); };

  const buildConfig = (): Record<string, unknown> => {
    if (kind === 'fortinet') {
      return {
        hostname: cfg.hostname,
        api_token: cfg.api_token,
        vdom: cfg.vdom || 'root',
        verify_ssl: cfg.verify_ssl,
      };
    }
    return {
      hostname: cfg.hostname,
      username: cfg.username,
      password: cfg.password,
      verify_ssl: cfg.verify_ssl,
    };
  };

  const handleSubmit = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const payload: NotificationChannelInput = {
        name: name.trim(),
        type: kind,
        config: buildConfig(),
        is_active: true,
      };
      await notificationChannelApi.create(payload);
      onCreated();
      handleClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create firewall channel.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Add Firewall</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {error && <Alert severity="error">{error}</Alert>}
          {userRole !== 'admin' && (
            <Alert severity="warning">Read-only: admin role required to add firewalls.</Alert>
          )}
          <TextField
            label="Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            fullWidth
            disabled={userRole !== 'admin'}
          />
          <FormControl fullWidth>
            <InputLabel>Vendor Kind</InputLabel>
            <Select
              value={kind}
              label="Vendor Kind"
              onChange={(e) => setKind(e.target.value as FirewallChannelKind)}
              disabled={userRole !== 'admin'}
            >
              <MenuItem value="checkpoint">Checkpoint</MenuItem>
              <MenuItem value="fortinet">Fortinet</MenuItem>
              <MenuItem value="palo_alto">Palo Alto</MenuItem>
            </Select>
          </FormControl>
          <TextField
            label="Hostname / IP"
            value={cfg.hostname}
            onChange={(e) => setCfg({ ...cfg, hostname: e.target.value })}
            required
            fullWidth
            disabled={userRole !== 'admin'}
          />
          {kind === 'fortinet' ? (
            <>
              <TextField
                label="API Token"
                value={cfg.api_token}
                onChange={(e) => setCfg({ ...cfg, api_token: e.target.value })}
                fullWidth
                disabled={userRole !== 'admin'}
              />
              <TextField
                label="VDOM (default: root)"
                value={cfg.vdom}
                onChange={(e) => setCfg({ ...cfg, vdom: e.target.value })}
                fullWidth
                disabled={userRole !== 'admin'}
              />
            </>
          ) : (
            <>
              <TextField
                label="Username"
                value={cfg.username}
                onChange={(e) => setCfg({ ...cfg, username: e.target.value })}
                fullWidth
                disabled={userRole !== 'admin'}
              />
              <TextField
                label="Password"
                type="password"
                value={cfg.password}
                onChange={(e) => setCfg({ ...cfg, password: e.target.value })}
                fullWidth
                disabled={userRole !== 'admin'}
              />
            </>
          )}
          <Stack direction="row" spacing={1} sx={{
            alignItems: "center"
          }}>
            <Typography variant="body2">Verify SSL</Typography>
            <Select
              value={cfg.verify_ssl ? 'yes' : 'no'}
              size="small"
              onChange={(e) => setCfg({ ...cfg, verify_ssl: e.target.value === 'yes' })}
              disabled={userRole !== 'admin'}
            >
              <MenuItem value="yes">Yes</MenuItem>
              <MenuItem value="no">No</MenuItem>
            </Select>
          </Stack>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={submitting}>Cancel</Button>
        <Button
          onClick={handleSubmit}
          variant="contained"
          disabled={submitting || !name.trim() || !cfg.hostname || userRole !== 'admin'}
        >
          {submitting ? <CircularProgress size={20} /> : 'Add Firewall'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

const AdminFirewallChannels: React.FC<{ userRole?: string }> = ({ userRole }) => {
  const [addOpen, setAddOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<NotificationChannel | null>(null);
  const [testResult, setTestResult] = useState<string | null>(null);
  const pushToast = useToast();

  const {
    data: channels,
    loading,
    error,
    refetch,
  } = usePolling<NotificationChannel[]>(notificationChannelApi.getAll, {
    interval: 30000,
    enabled: true,
  });

  const firewallChannels = (channels ?? []).filter((c) =>
    FIREWALL_KINDS.includes(c.type as FirewallChannelKind)
  );

  const handleDelete = async () => {
    if (!deleteTarget) return;
    try {
      await notificationChannelApi.delete(deleteTarget.id);
      setDeleteTarget(null);
      refetch();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Delete failed.', 'error');
      setDeleteTarget(null);
    }
  };

  const handleTest = async (ch: NotificationChannel) => {
    try {
      const result = await notificationChannelApi.test(ch.id, {
        subject: 'NETMapper firewall connectivity test',
        message: 'Test connection from NETMapper admin console.',
      });
      setTestResult(result.delivered ? `Connection test passed for ${ch.name}.` : `Test failed for ${ch.name}.`);
    } catch (err) {
      setTestResult(err instanceof Error ? err.message : 'Test failed.');
    }
  };

  const firewallColumns: GridColDef<NotificationChannel>[] = [
    { field: 'name', headerName: 'Name', flex: 1, minWidth: 140 },
    { field: 'type', headerName: 'Type', width: 130 },
    {
      field: 'config_hostname',
      headerName: 'Hostname',
      flex: 1,
      minWidth: 140,
      valueGetter: (_value: unknown, row: NotificationChannel) =>
        String(row.config?.hostname ?? '-'),
    },
    {
      field: 'is_active',
      headerName: 'Status',
      width: 110,
      renderCell: ({ row }: { row: NotificationChannel }) =>
        row.is_active ? (
          <Chip label="Enabled" color="success" size="small" />
        ) : (
          <Chip label="Disabled" color="default" size="small" />
        ),
    },
    {
      field: 'updated_at',
      headerName: 'Last Updated',
      flex: 1,
      minWidth: 140,
      renderCell: ({ row }: { row: NotificationChannel }) => (
        <RelativeDate value={row.updated_at} />
      ),
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 180,
      sortable: false,
      filterable: false,
      renderCell: ({ row }: { row: NotificationChannel }) => (
        <Box
          sx={{
            display: "flex",
            gap: 0.5
          }}>
          <Tooltip title="Test connection">
            <span>
              <IconButton
                size="small"
                onClick={() => handleTest(row)}
                disabled={userRole !== 'admin'}
                aria-label={`test firewall ${row.name}`}
              >
                <RefreshIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
          <Tooltip title="Delete">
            <span>
              <IconButton
                size="small"
                color="error"
                onClick={() => setDeleteTarget(row)}
                disabled={userRole !== 'admin'}
                aria-label={`delete firewall ${row.name}`}
              >
                <DeleteIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
        </Box>
      ),
    },
  ];

  if (error) {
    return <Alert severity="error">Failed to load channels: {error.message}</Alert>;
  }

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h6">Firewall Channels</Typography>
        <Tooltip title={userRole !== 'admin' ? 'Admin role required' : 'Add a firewall as an ARP source'}>
          <span>
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              onClick={() => setAddOpen(true)}
              disabled={userRole !== 'admin'}
              aria-label="add firewall"
            >
              Add Firewall
            </Button>
          </span>
        </Tooltip>
      </Box>
      {testResult && (
        <Alert severity="info" sx={{ mb: 2 }} onClose={() => setTestResult(null)}>
          {testResult}
        </Alert>
      )}
      <Paper sx={{ height: 340, width: '100%', mb: 3 }} data-testid="firewall-channels-grid">
        <DataGrid
          rows={firewallChannels}
          columns={firewallColumns}
          loading={loading}
          initialState={{ pagination: { paginationModel: { pageSize: 10 } } }}
          pageSizeOptions={[10, 25]}
        />
      </Paper>
      <AddFirewallDialog
        open={addOpen}
        onClose={() => setAddOpen(false)}
        onCreated={refetch}
        userRole={userRole}
      />
      <ConfirmDialog
        open={deleteTarget !== null}
        title="Delete Firewall Channel"
        message={`Delete firewall channel "${deleteTarget?.name}"? This cannot be undone.`}
        confirmLabel="Delete"
        onConfirm={handleDelete}
        onClose={() => setDeleteTarget(null)}
      />
    </Box>
  );
};

// ============================================================
// Tab F, part 2: VLAN ARP Priority table
// ============================================================

interface AddVlanArpRuleDialogProps {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
  firewallChannels: NotificationChannel[];
  userRole?: string;
}

const AddVlanArpRuleDialog: React.FC<AddVlanArpRuleDialogProps> = ({
  open,
  onClose,
  onCreated,
  firewallChannels,
  userRole,
}) => {
  const [vlanId, setVlanId] = useState('');
  const [sourceKind, setSourceKind] = useState('');
  const [priority, setPriority] = useState('10');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reset = () => {
    setVlanId('');
    setSourceKind('');
    setPriority('10');
    setError(null);
    setSubmitting(false);
  };

  const handleClose = () => { reset(); onClose(); };

  const handleSubmit = async () => {
    setSubmitting(true);
    setError(null);
    const parsed: VlanArpPriorityCreate = {
      vlan_id: parseInt(vlanId, 10),
      source_kind: sourceKind.trim(),
      priority: parseInt(priority, 10),
    };
    try {
      await vlanArpPriorityApi.create(parsed);
      onCreated();
      handleClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create rule.');
    } finally {
      setSubmitting(false);
    }
  };

  // Build source kind suggestions from registered firewall channels.
  const sourceOptions = firewallChannels.map((ch) => ({
    value: `firewall:${ch.type}:${String(ch.config?.hostname ?? ch.name)}`,
    label: `Firewall - ${ch.name} (${ch.type})`,
  }));

  const isValid =
    vlanId !== '' &&
    !isNaN(parseInt(vlanId, 10)) &&
    sourceKind.trim() !== '' &&
    !isNaN(parseInt(priority, 10));

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Add VLAN ARP Priority Rule</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          {error && <Alert severity="error">{error}</Alert>}
          <TextField
            label="VLAN ID (0-4094)"
            value={vlanId}
            onChange={(e) => setVlanId(e.target.value)}
            type="number"
            required
            fullWidth
            disabled={userRole !== 'admin'}
            slotProps={{
              htmlInput: { min: 0, max: 4094 }
            }}
          />
          <FormControl fullWidth>
            <InputLabel>Source Kind</InputLabel>
            <Select
              value={sourceKind}
              label="Source Kind"
              onChange={(e) => setSourceKind(e.target.value)}
              disabled={userRole !== 'admin'}
              displayEmpty
            >
              {sourceOptions.map((opt) => (
                <MenuItem key={opt.value} value={opt.value}>
                  {opt.label}
                </MenuItem>
              ))}
              <MenuItem value="">
                <em>Enter manually below</em>
              </MenuItem>
            </Select>
          </FormControl>
          <TextField
            label="Source Kind (manual, e.g. switch:core01 or firewall:cp:10.0.0.1)"
            value={sourceKind}
            onChange={(e) => setSourceKind(e.target.value)}
            fullWidth
            disabled={userRole !== 'admin'}
            helperText="Lower-wins. 1 = highest priority."
          />
          <TextField
            label="Priority (1-9999)"
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            type="number"
            required
            fullWidth
            disabled={userRole !== 'admin'}
            slotProps={{
              htmlInput: { min: 1, max: 9999 }
            }}
          />
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={submitting}>Cancel</Button>
        <Button
          onClick={handleSubmit}
          variant="contained"
          disabled={submitting || !isValid || userRole !== 'admin'}
        >
          {submitting ? <CircularProgress size={20} /> : 'Add Rule'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};

const AdminVlanArpPriority: React.FC<{ userRole?: string }> = ({ userRole }) => {
  const [addOpen, setAddOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<VlanArpPriority | null>(null);
  const pushToast = useToast();

  const { data: rules, loading, error, refetch } = usePolling<VlanArpPriority[]>(
    vlanArpPriorityApi.list,
    { interval: 30000, enabled: true }
  );

  const { data: channels } = usePolling<NotificationChannel[]>(
    notificationChannelApi.getAll,
    { interval: 0, enabled: true }
  );

  const firewallChannels = (channels ?? []).filter((c) =>
    FIREWALL_KINDS.includes(c.type as FirewallChannelKind)
  );

  const handleDelete = async () => {
    if (!deleteTarget) return;
    try {
      await vlanArpPriorityApi.delete(deleteTarget.id);
      setDeleteTarget(null);
      refetch();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Delete failed.', 'error');
      setDeleteTarget(null);
    }
  };

  const columns: GridColDef<VlanArpPriority>[] = [
    { field: 'vlan_id', headerName: 'VLAN ID', width: 100, type: 'number' },
    { field: 'source_kind', headerName: 'Source Kind', flex: 1, minWidth: 200 },
    { field: 'priority', headerName: 'Priority', width: 100, type: 'number' },
    {
      field: 'created_at',
      headerName: 'Created',
      flex: 1,
      minWidth: 140,
      renderCell: ({ row }: { row: VlanArpPriority }) => (
        <RelativeDate value={row.created_at} />
      ),
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 100,
      sortable: false,
      filterable: false,
      renderCell: ({ row }: { row: VlanArpPriority }) => (
        <Tooltip title="Delete rule">
          <span>
            <IconButton
              size="small"
              color="error"
              onClick={() => setDeleteTarget(row)}
              disabled={userRole !== 'admin'}
              aria-label={`delete vlan arp rule ${row.id}`}
            >
              <DeleteIcon fontSize="small" />
            </IconButton>
          </span>
        </Tooltip>
      ),
    },
  ];

  if (error) {
    return <Alert severity="error">Failed to load rules: {error.message}</Alert>;
  }

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h6">VLAN ARP Source Priority</Typography>
        <Tooltip title={userRole !== 'admin' ? 'Admin role required' : 'Add a VLAN ARP priority rule'}>
          <span>
            <Button
              variant="contained"
              startIcon={<AddIcon />}
              onClick={() => setAddOpen(true)}
              disabled={userRole !== 'admin'}
              aria-label="add priority rule"
            >
              Add Priority Rule
            </Button>
          </span>
        </Tooltip>
      </Box>
      <Paper sx={{ height: 340, width: '100%' }} data-testid="vlan-arp-priority-grid">
        <DataGrid
          rows={rules ?? []}
          columns={columns}
          loading={loading}
          initialState={{
            pagination: { paginationModel: { pageSize: 10 } },
            sorting: { sortModel: [{ field: 'vlan_id', sort: 'asc' }] },
          }}
          pageSizeOptions={[10, 25]}
        />
      </Paper>
      <AddVlanArpRuleDialog
        open={addOpen}
        onClose={() => setAddOpen(false)}
        onCreated={refetch}
        firewallChannels={firewallChannels}
        userRole={userRole}
      />
      <ConfirmDialog
        open={deleteTarget !== null}
        title="Delete VLAN ARP Priority Rule"
        message={`Delete rule for VLAN ${deleteTarget?.vlan_id}, source "${deleteTarget?.source_kind}"?`}
        confirmLabel="Delete"
        onConfirm={handleDelete}
        onClose={() => setDeleteTarget(null)}
      />
    </Box>
  );
};

// ============================================================
// Root Admin page with 6 Tabs (adds Firewall / ARP)
// ============================================================

const TAB_LABELS = [
  'Users',
  'Roles',
  'Permissions',
  'Audit Log',
  'System',
  'Firewall / ARP',
  'Maintenance Windows',
  'SSH host keys',
  'Extensions',
];

export const Admin: React.FC<AdminProps> = ({ userRole }) => {
  const [activeTab, setActiveTab] = useState(0);

  // Non-admin users see a 403 message rather than crashing.
  if (userRole !== 'admin') {
    return (
      <Box
        sx={{
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          minHeight: "400px",
          gap: 2
        }}>
        <Alert severity="error" sx={{ maxWidth: 480 }}>
          <Typography variant="h6" gutterBottom>
            403 - Admin Role Required
          </Typography>
          <Typography variant="body2">
            You do not have permission to access the admin console. Contact an
            administrator to have your role updated.
          </Typography>
        </Alert>
      </Box>
    );
  }

  const renderTab = () => {
    switch (activeTab) {
      case 0:
        return <AdminUsers />;
      case 1:
        return <AdminRoles />;
      case 2:
        return <AdminPermissions />;
      case 3:
        return <AdminAuditLog />;
      case 4:
        return <AdminSystem />;
      case 5:
        return (
          <Box>
            <AdminFirewallChannels userRole={userRole} />
            <Divider sx={{ my: 3 }} />
            <AdminVlanArpPriority userRole={userRole} />
          </Box>
        );
      case 6:
        return <MaintenanceWindowsAdmin />;
      case 7:
        return <SshHostKeysAdmin />;
      case 8:
        return <ExtensionsAdmin />;
      default:
        return <AdminUsers />;
    }
  };

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 1 }}>
        <Typography variant="h4" component="h1">
          Admin Console
        </Typography>
        <FeatureHint hint="admin" />
      </Box>
      <Paper sx={{ mb: 3 }}>
        <Tabs
          value={activeTab}
          onChange={(_e, v: number) => setActiveTab(v)}
          aria-label="admin console tabs"
          variant="scrollable"
          scrollButtons="auto"
        >
          {TAB_LABELS.map((label) => (
            <Tab key={label} label={label} />
          ))}
        </Tabs>
      </Paper>
      <Box>{renderTab()}</Box>
    </Box>
  );
};

export default Admin;
