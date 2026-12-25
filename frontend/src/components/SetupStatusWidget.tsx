// SetupStatusWidget - Dashboard card showing the four first-run setup steps.
//
// Renders above the existing widget grid on the Dashboard page only when at
// least one setup step is not yet complete. When all four steps are green the
// widget hides itself entirely so it does not clutter the dashboard of a
// fully-configured instance.
//
// State source (all existing endpoints - no new backend API required):
//   GET /switches                -> step 1 green when count > 0
//   GET /notification-channels   -> step 2 green when count > 0
//   GET /scan-schedules          -> step 3 green when count > 0
//   GET /me/ai-configs           -> step 4 green when count > 0
//
// Steps 2-4 are labelled "Optional" when incomplete so the user understands
// they are not blockers.
//
// Each step shows only to users with the permission it needs. A user who
// cannot add a switch (a viewer) sees a short notice instead while no
// switch exists.
//
// Note: if the backend ever ships a POST /admin/sample-alert-rules endpoint
// it can be surfaced here as a one-click action. For now the widget links to
// Settings > Alerting so the admin can configure rules manually.

import React, { useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Divider,
  Typography,
} from '@mui/material';
import CheckCircleIcon from '@mui/icons-material/CheckCircle';
import CancelIcon from '@mui/icons-material/Cancel';
import InfoIcon from '@mui/icons-material/Info';
import { bootstrapApi } from '../services/api';
import { usePermissions } from '../hooks/usePermissions';
import type { BootstrapStatus, PermissionKey } from '../types';

interface SetupStep {
  key: keyof BootstrapStatus;
  label: string;
  /** Human-readable description of the incomplete state. */
  incompleteText: string;
  /** When true the step is considered optional (neutral chip, not red). */
  optional: boolean;
  /** Permission needed to do the step; users without it do not see it. */
  requires: PermissionKey;
}

const SETUP_STEPS: SetupStep[] = [
  {
    key: 'has_switch',
    label: 'Add a switch',
    incompleteText: 'No switches added yet',
    optional: false,
    requires: 'switches:write',
  },
  {
    key: 'has_notification_channel',
    label: 'Configure a notification channel',
    incompleteText: 'Optional',
    optional: true,
    requires: 'notifications:manage',
  },
  {
    key: 'has_scan_schedule',
    label: 'Set up scheduled scanning',
    incompleteText: 'Optional',
    optional: true,
    requires: 'schedules:manage',
  },
  {
    key: 'has_ai_config',
    label: 'Connect an AI provider',
    incompleteText: 'Optional',
    optional: true,
    requires: 'ai:query',
  },
];

export const SetupStatusWidget: React.FC = () => {
  // A user only sees the steps they can do (viewers see none). The API
  // still checks every request; this only decides what is shown.
  const { can } = usePermissions();
  const steps = SETUP_STEPS.filter((step) => can(step.requires));
  const [status, setStatus] = useState<BootstrapStatus | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    // loading starts as true (initial useState value); no synchronous
    // setState call needed here.
    bootstrapApi
      .getStatus()
      .then((s) => {
        if (!cancelled) {
          setStatus(s);
          setLoading(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Show a slim spinner while loading; never block the Dashboard render.
  if (loading) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          py: 1
        }}>
        <CircularProgress size={20} />
      </Box>
    );
  }

  // If we could not load status, hide.
  if (!status) {
    return null;
  }

  // Every step this user can do is complete (or they can do none).
  if (steps.every((step) => status[step.key])) {
    // Someone who cannot add a switch still learns why the pages are empty,
    // without being told to do something they cannot.
    if (!status.has_switch) {
      return (
        <Alert severity="info" sx={{ mb: 3 }} data-testid="setup-no-switch-notice">
          No switches have been added yet. Ask an administrator to add a switch.
        </Alert>
      );
    }
    return null;
  }

  return (
    <Card variant="outlined" sx={{ mb: 3 }}>
      <CardContent>
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1,
            mb: 1
          }}>
          <InfoIcon color="primary" fontSize="small" />
          <Typography variant="subtitle1" sx={{
            fontWeight: "bold"
          }}>
            Setup checklist
          </Typography>
        </Box>
        <Typography variant="body2" gutterBottom sx={{
          color: "text.secondary"
        }}>
          Complete these steps to get the most out of NETMapper. Optional steps
          unlock extra features but are not required to start scanning.
        </Typography>
        <Divider sx={{ my: 1 }} />
        <Box
          sx={{
            display: "flex",
            flexDirection: "column",
            gap: 1,
            mt: 1
          }}>
          {steps.map((step, idx) => {
            const complete = status[step.key];
            return (
              <Box
                key={step.key}
                sx={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 1
                }}>
                <Box
                  sx={{
                    display: "flex",
                    alignItems: "center",
                    gap: 1
                  }}>
                  {complete ? (
                    <CheckCircleIcon
                      color="success"
                      fontSize="small"
                      aria-label={`Step ${idx + 1} complete`}
                    />
                  ) : step.optional ? (
                    <InfoIcon
                      color="action"
                      fontSize="small"
                      aria-label={`Step ${idx + 1} optional`}
                    />
                  ) : (
                    <CancelIcon
                      color="error"
                      fontSize="small"
                      aria-label={`Step ${idx + 1} incomplete`}
                    />
                  )}
                  <Typography variant="body2">{step.label}</Typography>
                </Box>
                {!complete && (
                  <Chip
                    label={step.incompleteText}
                    size="small"
                    color={step.optional ? 'default' : 'error'}
                    variant="outlined"
                  />
                )}
              </Box>
            );
          })}
        </Box>
      </CardContent>
    </Card>
  );
};
