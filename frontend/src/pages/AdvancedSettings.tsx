// Advanced Settings page: every operator-tunable knob, grouped.
//
// Consumes GET /admin/settings and PUT /admin/settings. The backend resolves
// each value as stored row, then environment variable, then default: a value
// saved here wins, and .env gives the start value. A field its env var sets
// stays editable and says so; "Use .env value" sends null, which clears the
// stored row. With NETMAPPER_SETTINGS_ENV_LOCK on, the env var wins instead:
// the API reports the row as pinned_by_env and it is rendered read-only.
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
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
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
import { FeatureHint } from '../components/FeatureHint';
import { VendorTablesCard } from '../components/VendorTablesCard';
import { LEGACY_RISK_TEXT } from '../components/SshProfileField';

// Setting key of the global default SSH profile (backend ssh_profiles.py).
const SSH_PROFILE_DEFAULT_KEY = 'ssh_profile_default';

// null marks a stored value the operator asked to clear: a secret to remove,
// or a plain setting to put back to its .env value or the default.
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
 * A typed value replaces the secret; null (Remove) clears the stored one.
 */
function secretPending(setting: AdminSetting, draft: DraftValue | undefined): string | undefined {
  if (draft === undefined) return undefined;
  if (draft === null) return setting.source === 'database' ? '' : undefined;
  const text = String(draft);
  return text.trim() === '' ? undefined : text;
}

/** The value in force once the stored row is cleared: the .env value, else the default. */
function baseValue(setting: AdminSetting): AdminSetting['value'] {
  if (setting.env_set && setting.env_value !== null && setting.env_value !== undefined) {
    return setting.env_value;
  }
  return setting.default;
}

/** True when the env var gives the start value and a value saved here wins. */
function envEditable(setting: AdminSetting): boolean {
  return Boolean(setting.env_set) && !setting.pinned_by_env;
}

const LOCK_VAR = 'NETMAPPER_SETTINGS_ENV_LOCK';

/**
 * The line under a field that its env var sets. It says which value wins, or
 * that the lock makes the field read-only. Nothing for a field .env leaves alone.
 */
const EnvNote: React.FC<{
  setting: AdminSetting;
  dirty: boolean;
  clearing: boolean;
  onUseEnv: () => void;
  onKeep: () => void;
}> = ({ setting, dirty, clearing, onUseEnv, onKeep }) => {
  if (setting.pinned_by_env) {
    return (
      <Typography
        variant="caption"
        color="text.secondary"
        sx={{ display: 'block' }}
        data-testid={`env-note-${setting.key}`}
      >
        Set in .env as {setting.env_var}. Locked by {LOCK_VAR}.
      </Typography>
    );
  }
  if (!setting.env_set) return null;
  const overrides = setting.source === 'database';
  const envShown =
    !setting.secret && setting.env_value !== null && setting.env_value !== undefined;
  return (
    <Box
      sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}
      data-testid={`env-note-${setting.key}`}
    >
      <Typography variant="caption" color="text.secondary">
        Set in .env as {setting.env_var}. A value saved here wins.
        {overrides && envShown && ` Overrides .env value ${String(setting.env_value)}.`}
      </Typography>
      {overrides && !dirty && (
        <Button size="small" onClick={onUseEnv} sx={{ py: 0 }}>
          Use .env value
        </Button>
      )}
      {overrides && clearing && (
        <Button size="small" color="inherit" onClick={onKeep} sx={{ py: 0 }}>
          Keep saved value
        </Button>
      )}
    </Box>
  );
};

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
  // Only a stored secret can be removed; one that comes from .env stays.
  const canRemove = setting.source === 'database' && !disabled;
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
              title={`Set by ${setting.env_var} in the environment and locked by ${LOCK_VAR}. Remove it from .env and restart to edit this here.`}
            >
              <Chip
                size="small"
                icon={<LockIcon fontSize="small" />}
                label="set in .env"
                variant="outlined"
              />
            </Tooltip>
          )}
          {removing && dirty && (
            <Chip
              size="small"
              label={setting.env_set ? 'will use .env value' : 'will be removed'}
              color="warning"
            />
          )}
          {!removing && dirty && <Chip size="small" label="unsaved" color="warning" />}
        </Box>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
          {setting.help}
        </Typography>
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
          {setting.env_var}
        </Typography>
        {/* The Keep button beside the field undoes a removal. */}
        <EnvNote
          setting={setting}
          dirty={dirty}
          clearing={false}
          onUseEnv={() => onChange(setting.key, null)}
          onKeep={() => onChange(setting.key, '')}
        />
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
        {/* With .env set, the "Use .env value" action under the help text
            does the same thing, so Remove is only for a token without one. */}
        {canRemove && (!setting.env_set || removing) ? (
          <Button
            size="small"
            color={removing ? 'inherit' : 'error'}
            onClick={() => onChange(setting.key, removing ? '' : null)}
          >
            {removing ? 'Keep' : 'Remove'}
          </Button>
        ) : null}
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
  const [info, setInfo] = useState<{
    days: number;
    source: string;
    envLocked: boolean;
  } | null>(null);

  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const res = await auditLogApi.getRetention();
        if (alive) {
          setInfo({
            days: res.retention_days,
            source: res.source,
            envLocked: Boolean(res.env_locked),
          });
        }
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
      ? info.envLocked
        ? `set by NETMAPPER_AUDIT_RETENTION_DAYS in .env, locked by ${LOCK_VAR}`
        : 'set by NETMAPPER_AUDIT_RETENTION_DAYS in .env'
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
            Managed on the Logs page. A value saved there wins over
            NETMAPPER_AUDIT_RETENTION_DAYS. The default is 90 days.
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
  // A null draft clears the stored value: show what will then be in force.
  const clearing = draft === null;
  const current =
    draft === undefined ? (setting.value ?? '') : clearing ? (baseValue(setting) ?? '') : draft;
  const dirty =
    draft !== undefined && (clearing ? setting.source === 'database' : !sameValue(draft, setting.value));
  const atDefault = sameValue(current, setting.default);
  const disabled = setting.pinned_by_env;
  // The reset affordance on a stored value. With .env set, "Use .env value"
  // in the note under the help text does that job instead.
  const canReset = setting.source === 'database' && !dirty && !disabled && !envEditable(setting);

  const label = (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
      <Typography component="span" sx={{ fontWeight: 500 }}>
        {setting.label}
      </Typography>
      {setting.pinned_by_env && (
        <Tooltip
          title={`Set by ${setting.env_var} in the environment and locked by ${LOCK_VAR}. Remove it from .env and restart to edit this here.`}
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
      {dirty && (
        <Chip
          size="small"
          label={clearing ? (setting.env_set ? 'will use .env value' : 'will reset') : 'unsaved'}
          color="warning"
        />
      )}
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
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
          {setting.env_var}
          {!atDefault && ` · default ${String(setting.default)}`}
        </Typography>
        <EnvNote
          setting={setting}
          dirty={dirty}
          clearing={clearing && dirty}
          onUseEnv={() => onChange(setting.key, null)}
          onKeep={() => onChange(setting.key, setting.value)}
        />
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
            {canReset && (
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
                canReset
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
      // With .env set (and not locked), "reset" means back to the .env value:
      // null clears the stored row. Otherwise send the default, which the API
      // also stores as "no row".
      if (setting) {
        setDraft((prev) => ({ ...prev, [key]: envEditable(setting) ? null : setting.default }));
      }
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
      } else if (d === null) {
        // Clear the stored value; nothing to clear when none is stored.
        if (s.source === 'database') out[s.key] = null;
      } else if (d !== undefined && !sameValue(d, s.value)) {
        out[s.key] = d;
      }
    }
    return out;
  }, [draft, settings]);

  const pendingCount = Object.keys(pending).length;

  // A weaker global default SSH profile needs a confirm with the risk.
  const [confirmSshDefault, setConfirmSshDefault] = useState<string | null>(null);

  const save = async () => {
    if (pendingCount === 0) return;
    const sshDefault = pending[SSH_PROFILE_DEFAULT_KEY];
    if (sshDefault === 'compat' || sshDefault === 'legacy') {
      setConfirmSshDefault(sshDefault);
      return;
    }
    await doSave();
  };

  const doSave = async () => {
    setConfirmSshDefault(null);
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

  // Only settings the lock makes read-only. A field .env merely starts is
  // still editable here, so it is not counted.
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
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
            <Typography variant="h6">Advanced</Typography>
            <FeatureHint hint="advanced-settings" label="About Advanced settings" />
          </Box>
          <Typography variant="body2" color="text.secondary">
            Operational settings. You do not need to edit <code>.env</code> to
            change these. A value in <code>.env</code> is the start value, and a
            value saved here wins over it.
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
          {pinnedCount} setting{pinnedCount === 1 ? ' is' : 's are'} locked by{' '}
          <code>{LOCK_VAR}</code>: the <code>.env</code> value wins and cannot be
          changed here. Remove the variable from <code>.env</code>, or turn the
          lock off, and restart to manage it in the UI.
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

      {!loading && settings && <VendorTablesCard />}

      <Dialog
        open={confirmSshDefault !== null}
        onClose={() => setConfirmSshDefault(null)}
        maxWidth="sm"
        fullWidth
        data-testid="ssh-profile-default-confirm"
      >
        <DialogTitle>Make {confirmSshDefault} the default SSH profile?</DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ mb: 1 }}>
            Every switch whose SSH profile is Default will use {confirmSshDefault} at its
            next scan. Switches with their own profile keep it.
          </Typography>
          <Alert severity="warning">
            {confirmSshDefault === 'legacy'
              ? `${LEGACY_RISK_TEXT} A switch whose vendor has no legacy support uses compat.`
              : 'Compat also allows CBC ciphers and SHA-1 MACs, which are weaker than strict.'}
          </Alert>
          <Typography variant="body2" sx={{ mt: 1 }}>
            The change is written to the audit log.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirmSshDefault(null)}>Cancel</Button>
          <Button variant="contained" color="warning" onClick={() => void doSave()}>
            Save with {confirmSshDefault}
          </Button>
        </DialogActions>
      </Dialog>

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
