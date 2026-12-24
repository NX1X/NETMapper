// Log Settings Page
// View and update logging level + retention policy.
// Route: #/log-settings (admin-only nav entry in Layout.tsx)
//
// Consumes: GET /admin/log-settings, PATCH /admin/log-settings,
//           GET /admin/audit-log/retention (the effective audit retention)
//
// Audit retention: a value saved here wins over NETMAPPER_AUDIT_RETENTION_DAYS,
// which is the start value. The field shows the value in force, and Save
// sends retention_days only when the operator changed it, so a level change
// never turns the stored row into an override by accident. "Use .env value"
// sends null. With NETMAPPER_SETTINGS_ENV_LOCK on, the field is read-only.

import React, { useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  FormControl,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  TextField,
  Tooltip,
  Typography,
  Snackbar,
} from '@mui/material';
import {
  Save as SaveIcon,
  Refresh as RefreshIcon,
} from '@mui/icons-material';
import { auditLogApi, logSettingsApi } from '../services/api';
import type {
  AuditRetentionInfo,
  LogLevel,
  LogSettings as LogSettingsData,
  LogSettingsInput,
} from '../types';

const LOG_LEVELS: LogLevel[] = ['DEBUG', 'INFO', 'WARNING', 'ERROR'];

type SnackbarState = {
  open: boolean;
  message: string;
  severity: 'success' | 'error' | 'warning' | 'info';
};

const SNACKBAR_CLOSED: SnackbarState = { open: false, message: '', severity: 'info' };

/**
 * The retention to show in the field: the value in force. An env value
 * outside 1-3650 (0 turns pruning off) cannot go in this field, so the
 * stored row is shown instead.
 */
function shownRetention(info: AuditRetentionInfo | null, rowDays: number): number {
  if (info && info.source === 'env' && info.retention_days >= 1 && info.retention_days <= 3650) {
    return info.retention_days;
  }
  return rowDays;
}

export const LogSettings: React.FC = () => {
  const [settings, setSettings] = useState<LogSettingsData | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [snackbar, setSnackbar] = useState<SnackbarState>(SNACKBAR_CLOSED);

  // Editable form state - mirrored from settings on load
  const [level, setLevel] = useState<LogLevel>('INFO');
  // Placeholder until the server value loads; matches the 90-day audit default.
  const [retentionDays, setRetentionDays] = useState<string>('90');
  const [retentionError, setRetentionError] = useState<string | null>(null);
  // The effective audit retention and where it comes from, and the value the
  // field started with, so Save can tell whether the operator changed it.
  const [retention, setRetention] = useState<AuditRetentionInfo | null>(null);
  const [loadedRetention, setLoadedRetention] = useState<string>('90');

  const loadSettings = async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await logSettingsApi.get();
      let info: AuditRetentionInfo | null = null;
      try {
        info = await auditLogApi.getRetention();
      } catch {
        // Without it the page still works; it just cannot explain .env.
      }
      setSettings(data);
      setRetention(info);
      setLevel(data.level);
      const shown = shownRetention(info, data.retention_days);
      setRetentionDays(String(shown));
      setLoadedRetention(String(shown));
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load log settings');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSettings();
  }, []);

  const validateRetention = (val: string): string | null => {
    const n = parseInt(val, 10);
    if (isNaN(n) || n < 1 || n > 3650) return 'Retention must be 1-3650 days';
    return null;
  };

  const retentionLocked = Boolean(retention?.env_locked);
  const retentionChanged = retentionDays !== loadedRetention;

  const save = async (body: LogSettingsInput) => {
    setSaving(true);
    try {
      const updated = await logSettingsApi.update(body);
      setSettings(updated);
      if (body.retention_days !== undefined) {
        let info: AuditRetentionInfo | null = null;
        try {
          info = await auditLogApi.getRetention();
        } catch {
          // Keep the previous explanation; the save itself succeeded.
        }
        if (info) setRetention(info);
        const shown = String(shownRetention(info, updated.retention_days));
        setRetentionDays(shown);
        setLoadedRetention(shown);
      }
      setSnackbar({ open: true, message: 'Log settings saved successfully.', severity: 'success' });
    } catch (err) {
      setSnackbar({
        open: true,
        message: err instanceof Error ? err.message : 'Failed to save log settings',
        severity: 'error',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleSave = async () => {
    const body: LogSettingsInput = { level };
    if (retentionChanged && !retentionLocked) {
      const re = validateRetention(retentionDays);
      setRetentionError(re);
      if (re) return;
      body.retention_days = parseInt(retentionDays, 10);
    }
    await save(body);
  };

  // Clear the saved retention, so NETMAPPER_AUDIT_RETENTION_DAYS applies again.
  const handleUseEnv = async () => {
    setRetentionError(null);
    await save({ retention_days: null });
  };

  const retentionEnvNote = (() => {
    if (!retention?.env_set) return null;
    if (retentionLocked) {
      return 'Set in .env as NETMAPPER_AUDIT_RETENTION_DAYS. Locked by NETMAPPER_SETTINGS_ENV_LOCK.';
    }
    const overrides =
      retention.saved && retention.source === 'db' && retention.env_value !== null && retention.env_value !== undefined
        ? ` Overrides .env value ${retention.env_value}.`
        : '';
    return `Set in .env as NETMAPPER_AUDIT_RETENTION_DAYS. A value saved here wins.${overrides}`;
  })();

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 3
        }}>
        <Typography variant="h4" component="h1">
          Log Settings
        </Typography>
        <Tooltip title="Reload log settings from server">
          <span>
            <Button
              variant="outlined"
              startIcon={<RefreshIcon />}
              onClick={loadSettings}
              disabled={loading}
              aria-label="Refresh log settings"
            >
              Refresh
            </Button>
          </span>
        </Tooltip>
      </Box>
      {loadError && (
        <Alert severity="error" sx={{ mb: 3 }}>
          {loadError}
        </Alert>
      )}
      <Alert severity="warning" sx={{ mb: 3 }}>
        Level changes apply immediately in this worker. Multi-worker deployments
        (Gunicorn / multi-process uvicorn) may need a restart to propagate the
        new level to all workers.
      </Alert>
      <Paper sx={{ p: 3, maxWidth: 560 }}>
        <Typography variant="h6" sx={{
          mb: 2
        }}>
          Logging configuration
        </Typography>

        <Box
          sx={{
            display: "flex",
            flexDirection: "column",
            gap: 3
          }}>
          <FormControl fullWidth>
            <InputLabel id="log-level-label">Log level</InputLabel>
            <Select
              labelId="log-level-label"
              value={level}
              label="Log level"
              onChange={(e) => setLevel(e.target.value as LogLevel)}
              disabled={loading || saving}
            >
              {LOG_LEVELS.map((l) => (
                <MenuItem key={l} value={l}>
                  {l}
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          <TextField
            fullWidth
            label="Retention (days)"
            type="number"
            value={retentionDays}
            onChange={(e) => {
              setRetentionDays(e.target.value);
              setRetentionError(null);
            }}
            error={!!retentionError}
            helperText={retentionError || 'Number of days to keep log entries (1-3650)'}
            disabled={loading || saving || retentionLocked}
            slotProps={{
              htmlInput: { min: 1, max: 3650 }
            }}
          />

          {retentionEnvNote && (
            <Box
              sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap', mt: -2 }}
              data-testid="retention-env-note"
            >
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                {retentionEnvNote}
              </Typography>
              {!retentionLocked && retention?.saved && retention.source === 'db' && (
                <Button
                  size="small"
                  sx={{ py: 0 }}
                  onClick={() => void handleUseEnv()}
                  disabled={loading || saving}
                >
                  Use .env value
                </Button>
              )}
            </Box>
          )}

          {settings && (
            <Box>
              <Typography
                variant="caption"
                sx={{
                  color: "text.secondary",
                  display: "block"
                }}>
                Last updated: {new Date(settings.updated_at).toLocaleString()}
              </Typography>
              {settings.updated_by && (
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    display: "block"
                  }}>
                  Updated by user ID: {settings.updated_by}
                </Typography>
              )}
            </Box>
          )}

          <Box>
            <Tooltip title="Save log settings">
              <span>
                <Button
                  variant="contained"
                  startIcon={<SaveIcon />}
                  onClick={handleSave}
                  disabled={loading || saving}
                  aria-label="Save log settings"
                >
                  {saving ? 'Saving...' : 'Save'}
                </Button>
              </span>
            </Tooltip>
          </Box>
        </Box>
      </Paper>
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
    </Box>
  );
};
