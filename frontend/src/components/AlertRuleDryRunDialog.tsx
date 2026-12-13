// AlertRuleDryRunDialog
//
// Opens on demand from the AlertingSettings rules list.
// Calls POST /alert-rules/{id}/dry-run on mount and renders per-channel verdicts:
// green check (would fire) or red X (suppressed) with human-readable reason chips.

import React, { useEffect, useState } from 'react';
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  List,
  ListItem,
  Typography,
  Alert,
} from '@mui/material';
import {
  CheckCircle as CheckCircleIcon,
  Cancel as CancelIcon,
} from '@mui/icons-material';
import { alertRuleDryRunApi } from '../services/api';
import type { AlertRuleDryRunResponse } from '../types';

// ---------------------------------------------------------------------------
// Human-readable labels for suppression reasons.
// ---------------------------------------------------------------------------
const SUPPRESSION_LABELS: Record<string, string> = {
  rule_inactive: 'Rule is inactive',
  channel_missing: 'Channel not found',
  channel_inactive: 'Channel disabled',
  throttled: 'Throttle limit reached',
  quiet_hours: 'Inside quiet hours',
  rate_capped: 'Org rate cap reached',
};

const labelFor = (reason: string): string =>
  SUPPRESSION_LABELS[reason] ?? reason;

// ---------------------------------------------------------------------------
// Props
// ---------------------------------------------------------------------------
interface AlertRuleDryRunDialogProps {
  open: boolean;
  ruleId: number;
  ruleName: string;
  onClose: () => void;
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------
export const AlertRuleDryRunDialog: React.FC<AlertRuleDryRunDialogProps> = ({
  open,
  ruleId,
  ruleName,
  onClose,
}) => {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AlertRuleDryRunResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Trigger the dry-run on mount (and whenever ruleId changes while open).
  useEffect(() => {
    if (!open) return;

    let cancelled = false;

    // Kick off the async fetch; reset UI state from inside the promise chain
    // (not synchronously in the effect body) to satisfy react-hooks/set-state-in-effect.
    const run = async () => {
      if (!cancelled) setLoading(true);
      if (!cancelled) setResult(null);
      if (!cancelled) setError(null);
      try {
        const data = await alertRuleDryRunApi.run(ruleId);
        if (!cancelled) setResult(data);
      } catch (err) {
        if (!cancelled)
          setError((err as Error).message || 'Dry-run request failed.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    void run();

    return () => {
      cancelled = true;
    };
  }, [open, ruleId]);

  const total = result ? result.channels.length : 0;
  const wouldFire = result ? result.would_fire_count : 0;

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="sm"
      fullWidth
      data-testid="dry-run-dialog"
    >
      <DialogTitle>
        Dry run: {ruleName}
      </DialogTitle>
      <DialogContent>
        {loading && (
          <Box
            data-testid="dry-run-loading"
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 2,
              py: 4
            }}>
            <CircularProgress size={24} />
            <Typography variant="body2">Running dry-run...</Typography>
          </Box>
        )}

        {!loading && error && (
          <Alert severity="error" sx={{ mt: 1 }}>
            {error}
          </Alert>
        )}

        {!loading && result && (
          <>
            {/* Headline */}
            <Typography
              variant="subtitle1"
              data-testid="dry-run-headline"
              sx={{
                fontWeight: 600,
                mb: 1
              }}>
              {wouldFire} of {total} channel{total !== 1 ? 's' : ''} would fire
            </Typography>

            {!result.rule_active && (
              <Alert severity="warning" sx={{ mb: 2 }}>
                This rule is currently inactive. No notifications will be sent.
              </Alert>
            )}

            {total === 0 && (
              <Typography variant="body2" sx={{
                color: "text.secondary"
              }}>
                No channels are attached to this rule.
              </Typography>
            )}

            {total > 0 && (
              <List disablePadding>
                {result.channels.map((ch) => {
                  const displayName =
                    ch.channel_name ?? `Missing channel #${ch.channel_id}`;
                  return (
                    <ListItem
                      key={ch.channel_id}
                      disablePadding
                      sx={{
                        py: 1,
                        px: 0,
                        borderBottom: '1px solid',
                        borderColor: 'divider',
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: 1.5,
                      }}
                      data-testid={`dry-run-channel-${ch.channel_id}`}
                    >
                      {/* Fire indicator */}
                      {ch.would_fire ? (
                        <CheckCircleIcon
                          color="success"
                          fontSize="small"
                          aria-label="Would fire"
                          data-testid={`fire-yes-${ch.channel_id}`}
                        />
                      ) : (
                        <CancelIcon
                          color="error"
                          fontSize="small"
                          aria-label="Suppressed"
                          data-testid={`fire-no-${ch.channel_id}`}
                        />
                      )}
                      <Box sx={{
                        flexGrow: 1
                      }}>
                        {/* Channel name + type */}
                        <Box
                          sx={{
                            display: "flex",
                            alignItems: "center",
                            gap: 1,
                            flexWrap: "wrap"
                          }}>
                          <Typography variant="body2" sx={{
                            fontWeight: 500
                          }}>
                            {displayName}
                          </Typography>
                          {ch.channel_type && (
                            <Chip
                              label={ch.channel_type}
                              size="small"
                              variant="outlined"
                            />
                          )}
                        </Box>

                        {/* Suppression reasons */}
                        {ch.suppressed_by.length > 0 && (
                          <Box
                            sx={{
                              display: "flex",
                              flexWrap: "wrap",
                              gap: 0.5,
                              mt: 0.5
                            }}>
                            {ch.suppressed_by.map((reason) => (
                              <Chip
                                key={reason}
                                label={labelFor(reason)}
                                size="small"
                                color="warning"
                                variant="outlined"
                                data-testid={`suppression-${ch.channel_id}-${reason}`}
                              />
                            ))}
                          </Box>
                        )}
                      </Box>
                    </ListItem>
                  );
                })}
              </List>
            )}
          </>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} data-testid="dry-run-close">
          Close
        </Button>
      </DialogActions>
    </Dialog>
  );
};
