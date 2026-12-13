// AnomalyResults.tsx
//
// Admin page for running anomaly detectors and reviewing findings.
//
// Endpoint contracts:
//   POST /admin/anomaly/scan         -> {findings_count, alerts_created}   (admin+CSRF)
//   GET  /alerts?alert_type=anomaly&limit=50 -> AppAlert[]                 (auth)
//   POST /alerts/{id}/acknowledge    -> {message}                           (CSRF)
//
// Shipped detectors documented in the Info box below:
//   1. device_count_spike               - active device count > 20% spike
//   2. new_mac_oui_in_restricted_vlan   - unknown OUI in a restricted VLAN
//   3. consecutive_missed_scans         - switch missed N consecutive scans

import React, { useCallback, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Card,
  CardActions,
  CardContent,
  Chip,
  CircularProgress,
  Divider,
  Paper,
  Snackbar,
  Stack,
  Typography,
} from '@mui/material';
import {
  BugReport as BugReportIcon,
  CheckCircle as AcknowledgeIcon,
  Info as InfoIcon,
  PlayArrow as RunIcon,
  Refresh as RefreshIcon,
} from '@mui/icons-material';
import { anomalyApi, alertApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import type { AppAlert } from '../types';

/** Map alert severity strings to MUI Chip colours. */
const SEVERITY_COLOR: Record<string, 'error' | 'warning' | 'info' | 'success' | 'default'> = {
  critical: 'error',
  warning: 'warning',
  info: 'info',
};

function severityColor(s: string): 'error' | 'warning' | 'info' | 'success' | 'default' {
  return SEVERITY_COLOR[s?.toLowerCase()] ?? 'default';
}

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '-';
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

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

const DETECTOR_DOCS = [
  {
    name: 'device_count_spike',
    description:
      'Fires when the number of active devices increases by more than 20 % in a single scan cycle. ' +
      'May indicate a rogue-device flood or a large data-centre move.',
  },
  {
    name: 'new_mac_oui_in_restricted_vlan',
    description:
      'Fires when a device with an unrecognised OUI (manufacturer prefix) appears in a VLAN ' +
      'that has been marked as restricted. Useful for detecting unauthorised hardware.',
  },
  {
    name: 'consecutive_missed_scans',
    description:
      'Fires when a switch has failed to respond during several consecutive scan cycles. ' +
      'Typically indicates the switch is down, unreachable, or has changed credentials.',
  },
];

const AnomalyResultsPage: React.FC = () => {
  const {
    data: alerts,
    loading: alertsLoading,
    error: alertsError,
    refetch: refetchAlerts,
  } = usePolling<AppAlert[]>(() => anomalyApi.getAlerts(50), {
    interval: 0,
  });

  const [scanning, setScanning] = useState(false);
  const [acknowledged, setAcknowledged] = useState<Set<number>>(new Set());
  const [ackLoading, setAckLoading] = useState<Set<number>>(new Set());
  const [snackbar, setSnackbar] = useState<SnackbarState>(EMPTY_SNACKBAR);

  const handleRunScan = useCallback(async () => {
    setScanning(true);
    try {
      const result = await anomalyApi.scan();
      setSnackbar({
        open: true,
        message: `Scan complete - ${result.findings_count} finding(s), ${result.alerts_created} alert(s) created.`,
        severity: 'success',
      });
      // Refresh the alert list after a scan so new findings appear immediately.
      refetchAlerts();
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Anomaly scan failed. Please try again.';
      setSnackbar({ open: true, message, severity: 'error' });
    } finally {
      setScanning(false);
    }
  }, [refetchAlerts]);

  const handleAcknowledge = useCallback(async (alert: AppAlert) => {
    setAckLoading((prev) => new Set(prev).add(alert.id));
    try {
      await alertApi.acknowledge(alert.id, 'admin');
      setAcknowledged((prev) => new Set(prev).add(alert.id));
      setSnackbar({
        open: true,
        message: `Alert #${alert.id} acknowledged.`,
        severity: 'success',
      });
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Acknowledge failed. Please try again.';
      setSnackbar({ open: true, message, severity: 'error' });
    } finally {
      setAckLoading((prev) => {
        const next = new Set(prev);
        next.delete(alert.id);
        return next;
      });
    }
  }, []);

  const visibleAlerts = (alerts ?? []).filter((a) => !acknowledged.has(a.id));
  const isEmpty = !alertsLoading && !alertsError && visibleAlerts.length === 0;

  return (
    <Box>
      {/* Page header */}
      <Stack
        direction="row"
        spacing={1}
        sx={{
          alignItems: "center",
          mb: 1
        }}>
        <BugReportIcon color="action" />
        <Typography variant="h4" component="h1">
          Anomaly Results
        </Typography>
      </Stack>
      <Typography
        variant="body2"
        sx={{
          color: "text.secondary",
          mb: 3
        }}>
        Run the anomaly detectors on demand and review findings below. Each
        finding creates an Alert row that can be acknowledged once investigated.
      </Typography>
      {/* Primary action row */}
      <Stack
        direction="row"
        spacing={2}
        sx={{
          alignItems: "center",
          mb: 3
        }}>
        <Button
          variant="contained"
          startIcon={scanning ? <CircularProgress size={16} color="inherit" /> : <RunIcon />}
          disabled={scanning}
          onClick={handleRunScan}
          data-testid="run-scan-btn"
        >
          Run anomaly scan now
        </Button>
        <Button
          variant="outlined"
          startIcon={<RefreshIcon />}
          disabled={alertsLoading}
          onClick={refetchAlerts}
        >
          Refresh
        </Button>
      </Stack>
      {/* Detector documentation */}
      <Paper
        variant="outlined"
        sx={{ p: 2, mb: 3, borderColor: 'info.main', backgroundColor: 'info.50' }}
        data-testid="detector-docs"
      >
        <Stack
          direction="row"
          spacing={1}
          sx={{
            alignItems: "center",
            mb: 1
          }}>
          <InfoIcon color="info" fontSize="small" />
          <Typography variant="subtitle2" sx={{
            color: "info.dark"
          }}>
            Shipped anomaly detectors
          </Typography>
        </Stack>
        {DETECTOR_DOCS.map((det, idx) => (
          <Box key={det.name}>
            {idx > 0 && <Divider sx={{ my: 1 }} />}
            <Typography variant="body2" component="span" sx={{
              fontWeight: 600
            }}>
              {det.name}
            </Typography>
            <Typography variant="body2" component="span" sx={{
              color: "text.secondary"
            }}>
              {' - '}
              {det.description}
            </Typography>
          </Box>
        ))}
      </Paper>
      {/* Alert list loading / error */}
      {alertsLoading && (
        <Box
          sx={{
            display: "flex",
            justifyContent: "center",
            py: 6
          }}>
          <CircularProgress />
        </Box>
      )}
      {!alertsLoading && alertsError && (
        <Alert
          severity="error"
          action={
            <Button size="small" onClick={refetchAlerts}>
              Retry
            </Button>
          }
          sx={{ mb: 3 }}
        >
          {alertsError.message}
        </Alert>
      )}
      {/* Empty state */}
      {isEmpty && (
        <Paper
          variant="outlined"
          sx={{ p: 4, textAlign: 'center', color: 'text.secondary' }}
          data-testid="empty-state"
        >
          <Typography>
            No anomalies detected yet. Click &quot;Run anomaly scan now&quot; to
            check the current state of the network.
          </Typography>
        </Paper>
      )}
      {/* Finding cards */}
      {!alertsLoading && !alertsError && visibleAlerts.length > 0 && (
        <Stack spacing={2}>
          {visibleAlerts.map((alert) => {
            const busy = ackLoading.has(alert.id);
            return (
              <Card key={alert.id} variant="outlined" data-testid={`alert-card-${alert.id}`}>
                <CardContent>
                  {/* Header row: rule name + severity */}
                  <Stack
                    direction="row"
                    spacing={1}
                    sx={{
                      alignItems: "center",
                      flexWrap: "wrap",
                      mb: 1
                    }}>
                    <Typography variant="subtitle1" sx={{
                      fontWeight: 600
                    }}>
                      {alert.title || alert.alert_type}
                    </Typography>
                    <Chip
                      label={alert.severity}
                      color={severityColor(alert.severity)}
                      size="small"
                    />
                    {alert.is_acknowledged && (
                      <Chip label="Acknowledged" size="small" variant="outlined" />
                    )}
                  </Stack>

                  {/* Target + timestamp */}
                  <Typography variant="body2" gutterBottom sx={{
                    color: "text.secondary"
                  }}>
                    Type: {alert.alert_type}
                    {alert.device_id != null && ` | Device #${alert.device_id}`}
                    {' | Fired: '}
                    {fmtDate(alert.created_at)}
                  </Typography>

                  {/* Message */}
                  {alert.message && (
                    <Typography variant="body2" gutterBottom>
                      {alert.message}
                    </Typography>
                  )}

                  {/* Context JSON */}
                  {alert.context && Object.keys(alert.context).length > 0 && (
                    <Box
                      component="pre"
                      sx={{
                        mt: 1,
                        p: 1.5,
                        bgcolor: 'action.hover',
                        borderRadius: 1,
                        fontSize: '0.75rem',
                        overflowX: 'auto',
                        maxHeight: 160,
                        fontFamily: 'monospace',
                      }}
                    >
                      {JSON.stringify(alert.context, null, 2)}
                    </Box>
                  )}
                </CardContent>
                <CardActions sx={{ justifyContent: 'flex-end', pt: 0 }}>
                  {!alert.is_acknowledged && (
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={busy ? <CircularProgress size={14} /> : <AcknowledgeIcon />}
                      disabled={busy}
                      onClick={() => handleAcknowledge(alert)}
                      aria-label={`Acknowledge alert ${alert.id}`}
                      data-testid={`ack-btn-${alert.id}`}
                    >
                      Acknowledge
                    </Button>
                  )}
                </CardActions>
              </Card>
            );
          })}
        </Stack>
      )}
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

export default AnomalyResultsPage;
