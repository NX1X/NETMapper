// Log Settings Page
// View and update logging level + retention policy.
// Route: #/log-settings (admin-only nav entry in Layout.tsx)
//
// Consumes: GET /admin/log-settings, PATCH /admin/log-settings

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
import { logSettingsApi } from '../services/api';
import type { LogLevel, LogSettings as LogSettingsData } from '../types';

const LOG_LEVELS: LogLevel[] = ['DEBUG', 'INFO', 'WARNING', 'ERROR'];

type SnackbarState = {
  open: boolean;
  message: string;
  severity: 'success' | 'error' | 'warning' | 'info';
};

const SNACKBAR_CLOSED: SnackbarState = { open: false, message: '', severity: 'info' };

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

  const loadSettings = async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await logSettingsApi.get();
      setSettings(data);
      setLevel(data.level);
      setRetentionDays(String(data.retention_days));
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

  const handleSave = async () => {
    const re = validateRetention(retentionDays);
    setRetentionError(re);
    if (re) return;

    setSaving(true);
    try {
      const updated = await logSettingsApi.update({
        level,
        retention_days: parseInt(retentionDays, 10),
      });
      setSettings(updated);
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
            disabled={loading || saving}
            slotProps={{
              htmlInput: { min: 1, max: 3650 }
            }}
          />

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
