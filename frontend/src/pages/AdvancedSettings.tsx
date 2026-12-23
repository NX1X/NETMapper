// Advanced Settings page: every operator-tunable knob, grouped.
//
// Consumes GET /admin/settings and PUT /admin/settings. The backend resolves
// each value as environment variable, then stored row, then default; a row it
// reports as pinned_by_env is rendered read-only, because a write would be
// accepted into the database and then ignored, which is worse than refusing.
//
// Saving sends only the fields that changed, and the API applies all of them
// or none, so a validation error never leaves half a form applied.
//
// A secret setting (the metrics token) is write-only: the API reports only
// is_set, the field starts empty, and a typed value is dropped from state as
// soon as the save returns. Removing it sends an empty string.
//
// Audit log retention is NOT a registry setting. It keeps its own stored row
// and page (Settings > Logs); this page only shows the effective value and
// links there, so there is one source of truth.

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  FormControlLabel,
  InputAdornment,
  MenuItem,
  Paper,
  Snackbar,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Lock as LockIcon,
  Refresh as RefreshIcon,
  RestartAlt as RestartAltIcon,
  Save as SaveIcon,
  Undo as UndoIcon,
} from '@mui/icons-material';
import { adminSettingsApi, auditLogApi } from '../services/api';
import type { AdminSetting } from '../services/api';

// null marks a secret the operator asked to remove.
type DraftValue = number | boolean | string | null;
type Draft = Record<string, DraftValue>;

type SnackbarState = {
  open: boolean;
  message: string;
  severity: 'success' | 'error' | 'info';
};

const SNACKBAR_CLOSED: SnackbarState = { open: false, message: '', severity: 'info' };

/** Order the groups deliberately rather than however the API happens to list them. */
const GROUP_ORDER = [
  'Scanning',
  'Inventory',
  'Security',
  'Monitoring',
  'Reachability probe',
  'Anomaly scoring',
  'Other',
];

function groupRank(group: string): number {
  const i = GROUP_ORDER.indexOf(group);
  return i === -1 ? GROUP_ORDER.length : i;
}

function sameValue(a: unknown, b: unknown): boolean {
  // The API returns numbers as numbers and the text field gives strings, so
  // compare loosely on purpose: "30" and 30 are not a pending change.
  return String(a) === String(b);
}

/**
 * The value to send for a secret, or undefined when there is nothing to send.
 * A typed value replaces the secret; null (Remove) clears it, if one is set.
 */
function secretPending(setting: AdminSetting, draft: DraftValue | undefined): string | undefined {
  if (draft === undefined) return undefined;
  if (draft === null) return setting.is_set ? '' : undefined;
  const text = String(draft);
  return text.trim() === '' ? undefined : text;
}

interface RowProps {
  setting: AdminSetting;
  draft: DraftValue | undefined;
  onChange: (key: string, value: DraftValue) => void;
  onReset: (key: string) => void;
}

const SecretRow: React.FC<RowProps> = ({ setting, draft, onChange }) => {
  const disabled = setting.pinned_by_env;
  const removing = draft === null;
  const dirty = secretPending(setting, draft) !== undefined;
  return (
    <Box
      sx={{
        py: 2,
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '1fr 260px' },
        gap: 2,
        alignItems: 'start',
      }}
      data-testid={`setting-${setting.key}`}
    >
      <Box>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
          <Typography component="span" sx={{ fontWeight: 500 }}>
            {setting.label}
          </Typography>
          <Chip
            size="small"
            label={setting.is_set ? 'set' : 'not set'}
            color={setting.is_set ? 'success' : 'default'}
            variant="outlined"
            data-testid={`secret-status-${setting.key}`}
          />
          {setting.pinned_by_env && (
            <Tooltip
              title={`Set by ${setting.env_var} in the environment. Remove it from .env and restart to edit this here.`}
            >
              <Chip
                size="small"
                icon={<LockIcon fontSize="small" />}
                label="set in .env"
                variant="outlined"
              />
            </Tooltip>
          )}
          {removing && dirty && <Chip size="small" label="will be removed" color="warning" />}
          {!removing && dirty && <Chip size="small" label="unsaved" color="warning" />}
        </Box>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
          {setting.help}
        </Typography>
        <Typography variant="caption" color="text.secondary">
          {setting.env_var}
        </Typography>
      </Box>

      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <TextField
          size="small"
          fullWidth
          type="password"
          autoComplete="new-password"
          value={typeof draft === 'string' ? draft : ''}
          disabled={disabled || removing}
          placeholder={setting.is_set ? 'New value replaces it' : 'Not set'}
          onChange={(e) => onChange(setting.key, e.target.value)}
          slotProps={{ htmlInput: { 'aria-label': setting.label } }}
        />
        {setting.is_set && !disabled && (
          <Button
            size="small"
            color={removing ? 'inherit' : 'error'}
            onClick={() => onChange(setting.key, removing ? '' : null)}
          >
            {removing ? 'Keep' : 'Remove'}
          </Button>
        )}
      </Box>
    </Box>
  );
};

/**
 * Audit log retention has its own stored row and page (Settings > Logs). This
 * card is read-only: it shows the effective value and links to where it is
 * changed, so the registry does not become a second source of truth.
 */
const AuditRetentionCard: React.FC = () => {
  const [info, setInfo] = useState<{ days: number; source: string } | null>(null);

  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const res = await auditLogApi.getRetention();
        if (alive) setInfo({ days: res.retention_days, source: res.source });
      } catch {
        // Show the link without the value; the Logs page reports the error.
      }
    })();
    return () => {
      alive = false;
    };
  }, []);

  const sourceText =
    info?.source === 'env'
      ? 'set by NETMAPPER_AUDIT_RETENTION_DAYS in .env'
      : info?.source === 'db'
        ? 'set in Settings > Logs'
        : 'default';

  return (
    <Paper sx={{ p: 2, mb: 2 }} variant="outlined" data-testid="audit-retention-card">
      <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
        Audit log retention
      </Typography>
      <Divider sx={{ my: 1 }} />
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 2,
          flexWrap: 'wrap',
        }}
      >
        <Box>
          <Typography variant="body2" color="text.secondary">
            Managed on the Logs page. Resolves from NETMAPPER_AUDIT_RETENTION_DAYS,
            then the Logs page value, then 90 days.
          </Typography>
          {info && (
            <Typography variant="body2" sx={{ mt: 0.5 }}>
              Current: {info.days > 0 ? `${info.days} days` : 'pruning off'} ({sourceText})
            </Typography>
          )}
        </Box>
        <Button size="small" href="#/log-settings">
          Open Logs settings
        </Button>
      </Box>
    </Paper>
  );
};

const SettingRow: React.FC<RowProps> = ({ setting, draft, onChange, onReset }) => {
  if (setting.secret) {
    return <SecretRow setting={setting} draft={draft} onChange={onChange} onReset={onReset} />;
  }
  const current = draft !== undefined && draft !== null ? draft : (setting.value ?? '');
  const dirty = draft !== undefined && !sameValue(draft, setting.value);
  const atDefault = sameValue(current, setting.default);
  const disabled = setting.pinned_by_env;

  const label = (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
      <Typography component="span" sx={{ fontWeight: 500 }}>
        {setting.label}
      </Typography>
      {setting.pinned_by_env && (
        <Tooltip
          title={`Set by ${setting.env_var} in the environment. Remove it from .env and restart to edit this here.`}
        >
          <Chip
            size="small"
            icon={<LockIcon fontSize="small" />}
            label="set in .env"
            color="default"
            variant="outlined"
          />
        </Tooltip>
      )}
      {setting.restart_required && (
        <Tooltip title="A change here applies after the backend restarts.">
          <Chip
            size="small"
            icon={<RestartAltIcon fontSize="small" />}
            label="needs restart"
            variant="outlined"
          />
        </Tooltip>
      )}
      {dirty && <Chip size="small" label="unsaved" color="warning" />}
    </Box>
  );

  return (
    <Box
      sx={{
        py: 2,
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '1fr 260px' },
        gap: 2,
        alignItems: 'start',
      }}
      data-testid={`setting-${setting.key}`}
    >
      <Box>
        {label}
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
          {setting.help}
        </Typography>
        <Typography variant="caption" color="text.secondary">
          {setting.env_var}
          {!atDefault && ` · default ${String(setting.default)}`}
        </Typography>
      </Box>

      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        {setting.type === 'bool' ? (
          <FormControlLabel
            control={
              <Switch
                checked={current === true || current === 'true'}
                disabled={disabled}
                onChange={(e) => onChange(setting.key, e.target.checked)}
                slotProps={{ input: { 'aria-label': setting.label } }}
              />
            }
            label={current === true || current === 'true' ? 'On' : 'Off'}
          />
        ) : setting.choices && setting.choices.length > 0 ? (
          // A setting with a fixed list of values (for example the SSH host
          // key policy) gets a select, so the operator cannot type a value
          // the API would refuse.
          <>
            <TextField
              select
              size="small"
              fullWidth
              value={String(current)}
              disabled={disabled}
              onChange={(e) => onChange(setting.key, e.target.value)}
              slotProps={{
                select: { SelectDisplayProps: { 'aria-label': setting.label } },
              }}
              data-testid={`setting-select-${setting.key}`}
            >
              {setting.choices.map((choice) => (
                <MenuItem key={choice} value={choice}>
                  {choice}
                  {sameValue(choice, setting.default) ? ' (default)' : ''}
                </MenuItem>
              ))}
            </TextField>
            {setting.source === 'database' && !dirty && !disabled && (
              <Tooltip title="Reset to the default">
                <Button
                  size="small"
                  onClick={() => onReset(setting.key)}
                  aria-label={`Reset ${setting.label} to the default`}
                >
                  <UndoIcon fontSize="small" />
                </Button>
              </Tooltip>
            )}
          </>
        ) : (
          <TextField
            size="small"
            fullWidth
            type={setting.type === 'str' ? 'text' : 'number'}
            value={String(current)}
            disabled={disabled}
            onChange={(e) => onChange(setting.key, e.target.value)}
            slotProps={{
              htmlInput: {
                'aria-label': setting.label,
                ...(setting.minimum !== null ? { min: setting.minimum } : {}),
                ...(setting.maximum !== null ? { max: setting.maximum } : {}),
                ...(setting.type === 'float' ? { step: 0.1 } : {}),
              },
              input:
                setting.source === 'database' && !dirty
                  ? {
                      endAdornment: (
                        <InputAdornment position="end">
                          <Tooltip title="Reset to the default">
                            <Button
                              size="small"
                              onClick={() => onReset(setting.key)}
                              aria-label={`Reset ${setting.label} to the default`}
                            >
                              <UndoIcon fontSize="small" />
                            </Button>
                          </Tooltip>
                        </InputAdornment>
                      ),
                    }
                  : undefined,
            }}
          />
        )}
      </Box>
    </Box>
  );
};

export const AdvancedSettings: React.FC = () => {
  const [settings, setSettings] = useState<AdminSetting[] | null>(null);
  const [draft, setDraft] = useState<Draft>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [snackbar, setSnackbar] = useState<SnackbarState>(SNACKBAR_CLOSED);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await adminSettingsApi.list();
      setSettings(res.settings);
      setDraft({});
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load the settings.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const onChange = useCallback((key: string, value: DraftValue) => {
    setDraft((prev) => ({ ...prev, [key]: value }));
  }, []);

  const onReset = useCallback(
    (key: string) => {
      const setting = settings?.find((s) => s.key === key);
      if (setting) setDraft((prev) => ({ ...prev, [key]: setting.default }));
    },
    [settings],
  );

  // Only the fields whose draft differs from what the server returned.
  const pending = useMemo<Draft>(() => {
    if (!settings) return {};
    const out: Draft = {};
    for (const s of settings) {
      const d = draft[s.key];
      if (s.secret) {
        const send = secretPending(s, d);
        if (send !== undefined) out[s.key] = send;
      } else if (d !== undefined && !sameValue(d, s.value)) {
        out[s.key] = d;
      }
    }
    return out;
  }, [draft, settings]);

  const pendingCount = Object.keys(pending).length;

  const save = async () => {
    if (pendingCount === 0) return;
    setSaving(true);
    try {
      // Numbers arrive from the text field as strings; the API coerces them,
      // and rejects the whole request if any one value is invalid.
      const res = await adminSettingsApi.update(pending);
      setSettings(res.settings);
      setDraft({});
      const needsRestart = res.settings.some(
        (s) => s.restart_required && pending[s.key] !== undefined,
      );
      setSnackbar({
        open: true,
        severity: 'success',
        message: needsRestart
          ? 'Saved. Restart the backend for the changes that need it.'
          : 'Saved.',
      });
    } catch (e) {
      setSnackbar({
        open: true,
        severity: 'error',
        message: e instanceof Error ? e.message : 'Could not save the settings.',
      });
    } finally {
      setSaving(false);
    }
  };

  const grouped = useMemo(() => {
    const map = new Map<string, AdminSetting[]>();
    for (const s of settings ?? []) {
      const list = map.get(s.group) ?? [];
      list.push(s);
      map.set(s.group, list);
    }
    return [...map.entries()].sort((a, b) => groupRank(a[0]) - groupRank(b[0]));
  }, [settings]);

  const pinnedCount = (settings ?? []).filter((s) => s.pinned_by_env).length;

  return (
    <Box>
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 2,
          flexWrap: 'wrap',
          mb: 2,
        }}
      >
        <Box>
          <Typography variant="h6">Advanced</Typography>
          <Typography variant="body2" color="text.secondary">
            Operational settings. You do not need to edit <code>.env</code> to
            change these. A value set in <code>.env</code> still wins and is shown
            read-only here.
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button
            startIcon={<RefreshIcon />}
            onClick={() => void load()}
            disabled={loading || saving}
          >
            Reload
          </Button>
          <Button
            variant="contained"
            startIcon={<SaveIcon />}
            onClick={() => void save()}
            disabled={pendingCount === 0 || saving}
          >
            {pendingCount > 0 ? `Save ${pendingCount} change${pendingCount === 1 ? '' : 's'}` : 'Save'}
          </Button>
        </Box>
      </Box>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}

      {pinnedCount > 0 && (
        <Alert severity="info" sx={{ mb: 2 }}>
          {pinnedCount} setting{pinnedCount === 1 ? ' is' : 's are'} pinned by
          environment variables in this deployment and cannot be changed here.
          Remove the variable from <code>.env</code> and restart to manage it in the
          UI.
        </Alert>
      )}

      {loading && <Typography color="text.secondary">Loading...</Typography>}

      {!loading &&
        grouped.map(([group, rows]) => (
          <Paper key={group} sx={{ p: 2, mb: 2 }} variant="outlined">
            <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
              {group}
            </Typography>
            <Divider sx={{ my: 1 }} />
            {rows.map((s, i) => (
              <React.Fragment key={s.key}>
                {i > 0 && <Divider />}
                <SettingRow
                  setting={s}
                  draft={draft[s.key]}
                  onChange={onChange}
                  onReset={onReset}
                />
              </React.Fragment>
            ))}
          </Paper>
        ))}

      {!loading && settings && <AuditRetentionCard />}

      <Snackbar
        open={snackbar.open}
        autoHideDuration={6000}
        onClose={() => setSnackbar(SNACKBAR_CLOSED)}
      >
        <Alert
          severity={snackbar.severity}
          onClose={() => setSnackbar(SNACKBAR_CLOSED)}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
};

export default AdvancedSettings;
