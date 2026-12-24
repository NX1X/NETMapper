// TelemetrySettings.tsx - telemetry settings UI
//
// Two layers:
//   * Installation-wide anonymous usage statistics (admin only). On by
//     default with a clear opt-out. NETMAPPER_TELEMETRY_ENABLED in the
//     environment is the start value and a value saved here wins; with
//     NETMAPPER_SETTINGS_ENV_LOCK on, the env var locks the switch.
//   * Per-user toggle for anonymous stats. Default OFF, explicit opt-in.
//     The crash-report toggle is hidden in 0.1.0 (Sentry is not active).
//
// Endpoint contracts:
//   GET  /admin/telemetry         -> {telemetry_enabled, source, env_locked,
//                                     env_set, env_value,
//                                     destination_configured}  (admin)
//   PUT  /admin/telemetry         -> same shape; null clears the saved value;
//                                     409 when env-locked  (admin + CSRF)
//   GET  /me/telemetry-status     -> {anon_stats_enabled, crash_reporting_enabled}
//   POST /me/telemetry-status     -> same shape (partial update body)  (CSRF)
//   POST /admin/telemetry/send    -> {sent: bool}   (admin + CSRF)

import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Divider,
  FormControlLabel,
  Paper,
  Snackbar,
  Stack,
  Switch,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Block as NeverSentIcon,
  Info as InfoIcon,
  Send as SendIcon,
  Shield as ShieldIcon,
} from '@mui/icons-material';
import { telemetryApi } from '../services/api';
import type { AdminTelemetryStatus, TelemetryStatus } from '../types';

const PRIVACY_URL = 'https://github.com/NX1X/NETMapper/blob/main/PRIVACY.md';

/** Exact payload fields, mirrored from backend telemetry.collect_anonymous_payload. */
const INSTALL_STATS_FIELDS: ReadonlyArray<{ field: string; meaning: string }> = [
  { field: 'install_id', meaning: 'persistent random UUID (no MAC / IP / hostname)' },
  { field: 'version', meaning: 'NETMapper version string' },
  { field: 'python_version', meaning: 'Python version string' },
  { field: 'os', meaning: 'OS family from platform.system()' },
  { field: 'switch_count_bucket', meaning: 'privacy-bucketed active switch count' },
  { field: 'device_count_bucket', meaning: 'privacy-bucketed active device count' },
  { field: 'scans_per_day_bucket', meaning: 'privacy-bucketed scan count in last 24 h' },
  { field: 'alerts_per_day_bucket', meaning: 'privacy-bucketed alert count in last 24 h' },
  { field: 'scanner_kinds', meaning: 'set of device_type strings in use' },
  { field: 'ai_provider_kinds', meaning: 'set of AI provider kinds configured' },
];

const INSTALL_STATS_NOTHING_ABOUT_NETWORK =
  'Nothing about your network: no IPs, MACs, hostnames, switch names, credentials or scan output.';

interface SnackbarState {
  open: boolean;
  message: string;
  severity: 'success' | 'error' | 'info';
}

const EMPTY_SNACKBAR: SnackbarState = {
  open: false,
  message: '',
  severity: 'success',
};

/** Items explicitly documented as never sent. */
const NEVER_SENT_ITEMS = [
  'Switch credentials (usernames, passwords, SSH keys)',
  'AI API keys or provider credentials',
  'User passwords or session tokens',
  'AI prompt contents or conversation history',
  'Scan results, device MAC addresses, or IP addresses',
  'Audit log contents',
  'Notification channel secrets (webhooks, bot tokens)',
];

// The crash-report toggle (crash_reporting_enabled) is not shown: 0.1.0
// never starts the Sentry client, so the option would do nothing. The API
// field stays for compatibility. See PRIVACY.md.
type ShownToggle = 'anon_stats_enabled';

/** Description for each toggle (sourced from PRIVACY.md intent). */
const TOGGLE_DESCRIPTIONS: Record<
  ShownToggle,
  { title: string; description: string; detail: string }
> = {
  anon_stats_enabled: {
    title: 'Help improve NETMapper with anonymous usage stats',
    description:
      'Sends a small anonymised payload once per day: NETMapper version, ' +
      'approximate counts (switches, devices, alert rules), and a random ' +
      'installation ID that cannot be linked back to you. No hostnames, ' +
      'IP addresses, or credentials are included.',
    detail: 'Sent daily when the scheduler runs. No PII.',
  },
};

interface TelemetrySettingsPageProps {
  /** Passed from App.tsx via the route (user role from /auth/me). */
  userRole?: string;
}

const TelemetrySettingsPage: React.FC<TelemetrySettingsPageProps> = ({
  userRole,
}) => {
  const isAdmin = userRole === 'admin';

  const [status, setStatus] = useState<TelemetryStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [toggling, setToggling] = useState<Set<string>>(new Set());
  const [adminSending, setAdminSending] = useState(false);
  const [snackbar, setSnackbar] = useState<SnackbarState>(EMPTY_SNACKBAR);

  const [installStats, setInstallStats] = useState<AdminTelemetryStatus | null>(null);
  const [installStatsError, setInstallStatsError] = useState<string | null>(null);
  const [installStatsBusy, setInstallStatsBusy] = useState(false);

  const loadInstallStats = useCallback(async () => {
    setInstallStatsError(null);
    try {
      setInstallStats(await telemetryApi.adminGet());
    } catch (err) {
      setInstallStatsError(
        err instanceof Error ? err.message : 'Failed to load installation statistics setting.'
      );
    }
  }, []);

  useEffect(() => {
    if (isAdmin) {
      loadInstallStats();
    }
  }, [isAdmin, loadInstallStats]);

  // null clears the saved value, so NETMAPPER_TELEMETRY_ENABLED applies again.
  const handleInstallStatsToggle = useCallback(async (value: boolean | null) => {
    setInstallStatsBusy(true);
    try {
      const updated = await telemetryApi.adminSet(value);
      setInstallStats(updated);
      setSnackbar({
        open: true,
        message:
          value === null
            ? 'Now using the .env value for this installation.'
            : value
              ? 'Anonymous usage statistics enabled for this installation.'
              : 'Anonymous usage statistics disabled for this installation.',
        severity: 'success',
      });
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Failed to update installation setting.';
      setSnackbar({ open: true, message, severity: 'error' });
    } finally {
      setInstallStatsBusy(false);
    }
  }, []);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const s = await telemetryApi.getStatus();
      setStatus(s);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load telemetry settings.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const handleToggle = useCallback(
    async (field: ShownToggle, value: boolean) => {
      setToggling((prev) => new Set(prev).add(field));
      try {
        const updated = await telemetryApi.updateStatus({ [field]: value });
        setStatus(updated);
        setSnackbar({
          open: true,
          message: value ? 'Setting enabled.' : 'Setting disabled.',
          severity: 'success',
        });
      } catch (err) {
        const message =
          err instanceof Error ? err.message : 'Failed to update setting.';
        setSnackbar({ open: true, message, severity: 'error' });
      } finally {
        setToggling((prev) => {
          const next = new Set(prev);
          next.delete(field);
          return next;
        });
      }
    },
    []
  );

  const handleAdminSend = useCallback(async () => {
    setAdminSending(true);
    try {
      const result = await telemetryApi.adminSend();
      setSnackbar({
        open: true,
        message: result.sent
          ? 'Anonymous stats payload sent successfully.'
          : 'Payload collected but not sent: no destination is configured ' +
            '(NETMAPPER_TELEMETRY_POSTHOG_KEY with NETMAPPER_TELEMETRY_POSTHOG_HOST, ' +
            'or NETMAPPER_TELEMETRY_URL).',
        severity: result.sent ? 'success' : 'info',
      });
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Failed to send telemetry.';
      setSnackbar({ open: true, message, severity: 'error' });
    } finally {
      setAdminSending(false);
    }
  }, []);

  const renderToggle = (field: ShownToggle) => {
    const def = TOGGLE_DESCRIPTIONS[field];
    const checked = status ? status[field] : false;
    const busy = toggling.has(field);
    return (
      <Paper variant="outlined" sx={{ p: 2 }} key={field}>
        <Stack
          direction="row"
          spacing={2}
          sx={{
            alignItems: "flex-start",
            justifyContent: "space-between"
          }}>
          <Box sx={{
            flex: 1
          }}>
            <Typography variant="subtitle1" gutterBottom sx={{
              fontWeight: 600
            }}>
              {def.title}
            </Typography>
            <Typography variant="body2" gutterBottom sx={{
              color: "text.secondary"
            }}>
              {def.description}
            </Typography>
            <Typography variant="caption" sx={{
              color: "text.secondary"
            }}>
              {def.detail}
            </Typography>
          </Box>
          <Box>
            {busy ? (
              <CircularProgress size={24} sx={{ mt: 0.5 }} />
            ) : (
              <Tooltip
                title={
                  status === null
                    ? 'Loading...'
                    : checked
                    ? 'Disable this telemetry'
                    : 'Enable this telemetry'
                }
              >
                <FormControlLabel
                  control={
                    <Switch
                      checked={checked}
                      onChange={(_, v) => handleToggle(field, v)}
                      disabled={status === null}
                      data-testid={`toggle-${field}`}
                      slotProps={{
                        input: {
                          'aria-label': def.title,
                        }
                      }}
                    />
                  }
                  label={checked ? 'On' : 'Off'}
                  labelPlacement="start"
                />
              </Tooltip>
            )}
          </Box>
        </Stack>
      </Paper>
    );
  };

  return (
    <Box sx={{
      maxWidth: 720
    }}>
      {/* Page header */}
      <Stack
        direction="row"
        spacing={1}
        sx={{
          alignItems: "center",
          mb: 1
        }}>
        <ShieldIcon color="action" />
        <Typography variant="h4" component="h1">
          Privacy &amp; Telemetry
        </Typography>
      </Stack>
      <Typography
        variant="body2"
        sx={{
          color: "text.secondary",
          mb: 3
        }}>
        Control what anonymous data NETMapper may send. The per-user settings
        below default to OFF and require explicit opt-in. Your choices are
        stored per-user and respected immediately.
      </Typography>
      {/* Admin: installation-wide anonymous usage statistics (opt-out) */}
      {isAdmin && (
        <Paper
          variant="outlined"
          sx={{ p: 2, mb: 3 }}
          data-testid="install-stats-section"
        >
          <Stack
            direction="row"
            spacing={2}
            sx={{
              alignItems: "flex-start",
              justifyContent: "space-between"
            }}>
            <Box sx={{
              flex: 1
            }}>
              <Typography variant="subtitle1" gutterBottom sx={{
                fontWeight: 600
              }}>
                Anonymous usage statistics (this installation)
              </Typography>
              {installStats !== null && !installStats.destination_configured && (
                <Alert severity="info" sx={{ mb: 1 }} data-testid="telemetry-no-destination">
                  Nothing is sent from this installation: no destination is
                  configured. This release ships without a telemetry key or
                  host. To collect the ping in your own PostHog project, set{' '}
                  <code>NETMAPPER_TELEMETRY_POSTHOG_KEY</code> and{' '}
                  <code>NETMAPPER_TELEMETRY_POSTHOG_HOST</code> in <code>.env</code>.
                </Alert>
              )}
              <Typography variant="body2" gutterBottom sx={{
                color: "text.secondary"
              }}>
                On by default. When a destination is configured, NETMapper
                sends exactly these fields once a day, so we know which
                versions, platforms and scanner kinds are in use:
              </Typography>
              <Box component="ul" sx={{ mt: 0, mb: 1, pl: 2.5 }}>
                {INSTALL_STATS_FIELDS.map(({ field, meaning }) => (
                  <Typography component="li" variant="body2" key={field}>
                    <code>{field}</code> - {meaning}
                  </Typography>
                ))}
              </Box>
              <Typography variant="body2" gutterBottom sx={{
                fontWeight: 600
              }}>
                {INSTALL_STATS_NOTHING_ABOUT_NETWORK}
              </Typography>
              <Typography variant="caption" sx={{
                color: "text.secondary"
              }}>
                Turn it off here, or set NETMAPPER_TELEMETRY_ENABLED=false in
                .env as the start value. A value saved here wins over .env.
                Details in the{' '}
                <a href={PRIVACY_URL} target="_blank" rel="noopener noreferrer">
                  privacy policy
                </a>
                .
              </Typography>
              {installStats?.env_locked && (
                <Alert severity="info" sx={{ mt: 1.5 }} data-testid="install-stats-env-locked">
                  This switch is set by the NETMAPPER_TELEMETRY_ENABLED
                  environment variable (currently{' '}
                  {installStats.telemetry_enabled ? 'true' : 'false'}) and locked by
                  NETMAPPER_SETTINGS_ENV_LOCK. Change or unset it in .env and
                  restart the backend to control it here.
                </Alert>
              )}
              {installStats && installStats.env_set && !installStats.env_locked && (
                <Box
                  sx={{ mt: 1, display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}
                  data-testid="install-stats-env-note"
                >
                  <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                    Set in .env as NETMAPPER_TELEMETRY_ENABLED. A value saved here wins.
                    {installStats.source === 'setting' &&
                      installStats.env_value !== null &&
                      installStats.env_value !== undefined &&
                      ` Overrides .env value ${installStats.env_value ? 'true' : 'false'}.`}
                  </Typography>
                  {installStats.source === 'setting' && (
                    <Button
                      size="small"
                      sx={{ py: 0 }}
                      disabled={installStatsBusy}
                      onClick={() => handleInstallStatsToggle(null)}
                    >
                      Use .env value
                    </Button>
                  )}
                </Box>
              )}
              {installStatsError && (
                <Alert
                  severity="error"
                  sx={{ mt: 1.5 }}
                  action={
                    <Button size="small" onClick={loadInstallStats}>
                      Retry
                    </Button>
                  }
                >
                  {installStatsError}
                </Alert>
              )}
            </Box>
            <Box>
              {installStatsBusy ? (
                <CircularProgress size={24} sx={{ mt: 0.5 }} />
              ) : (
                <FormControlLabel
                  control={
                    <Switch
                      checked={installStats?.telemetry_enabled ?? false}
                      onChange={(_, v) => handleInstallStatsToggle(v)}
                      disabled={installStats === null || installStats.env_locked}
                      data-testid="toggle-install-stats"
                      slotProps={{
                        input: {
                          'aria-label': 'Anonymous usage statistics (this installation)',
                        }
                      }}
                    />
                  }
                  label={installStats?.telemetry_enabled ? 'On' : 'Off'}
                  labelPlacement="start"
                />
              )}
            </Box>
          </Stack>
        </Paper>
      )}
      {/* Loading / error */}
      {loading && (
        <Box
          sx={{
            display: "flex",
            justifyContent: "center",
            py: 6
          }}>
          <CircularProgress />
        </Box>
      )}
      {!loading && loadError && (
        <Alert
          severity="error"
          action={
            <Button size="small" onClick={loadStatus}>
              Retry
            </Button>
          }
          sx={{ mb: 3 }}
        >
          {loadError}
        </Alert>
      )}
      {/* Toggles */}
      {!loading && !loadError && (
        <Stack spacing={2} sx={{
          mb: 3
        }}>
          {renderToggle('anon_stats_enabled')}
        </Stack>
      )}
      {/* What we never send callout */}
      <Paper
        variant="outlined"
        sx={{ p: 2, borderColor: 'error.main', mb: 3 }}
        data-testid="never-sent-box"
      >
        <Stack
          direction="row"
          spacing={1}
          sx={{
            alignItems: "center",
            mb: 1
          }}>
          <NeverSentIcon color="error" fontSize="small" />
          <Typography variant="subtitle2" sx={{
            color: "error.dark"
          }}>
            What we NEVER send
          </Typography>
        </Stack>
        <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
          {NEVER_SENT_ITEMS.map((item) => (
            <Typography component="li" variant="body2" key={item}>
              {item}
            </Typography>
          ))}
        </Box>
      </Paper>
      {/* Admin: manual trigger */}
      {isAdmin && (
        <>
          <Divider sx={{ mb: 2 }} />
          <Paper variant="outlined" sx={{ p: 2 }} data-testid="admin-send-section">
            <Stack
              direction="row"
              spacing={1}
              sx={{
                alignItems: "center",
                mb: 1
              }}>
              <InfoIcon color="action" fontSize="small" />
              <Typography variant="subtitle2">Admin: manual trigger</Typography>
            </Stack>
            <Typography variant="body2" gutterBottom sx={{
              color: "text.secondary"
            }}>
              Send the anonymous stats payload immediately, regardless of the
              scheduler. Useful for verifying the telemetry endpoint is
              reachable. Requires NETMAPPER_TELEMETRY_URL to be configured.
            </Typography>
            <Button
              variant="outlined"
              startIcon={adminSending ? <CircularProgress size={16} /> : <SendIcon />}
              disabled={adminSending}
              onClick={handleAdminSend}
              sx={{ mt: 1 }}
              data-testid="admin-send-btn"
            >
              Send anonymous stats now
            </Button>
          </Paper>
        </>
      )}
      {/* Footer: privacy policy link */}
      <Box sx={{
        mt: 3
      }}>
        <Typography variant="caption" sx={{
          color: "text.secondary"
        }}>
          <a
            href={PRIVACY_URL}
            target="_blank"
            rel="noopener noreferrer"
          >
            Read the full privacy policy
          </a>
        </Typography>
      </Box>
      {/* Feedback snackbar */}
      <Snackbar
        open={snackbar.open}
        autoHideDuration={5000}
        onClose={() => setSnackbar((s) => ({ ...s, open: false }))}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}
      >
        <Alert
          severity={snackbar.severity}
          onClose={() => setSnackbar((s) => ({ ...s, open: false }))}
          sx={{ width: '100%' }}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
};

export default TelemetrySettingsPage;
