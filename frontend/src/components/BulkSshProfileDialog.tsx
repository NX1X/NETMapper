// Set the SSH profile of the selected switches in one step
// (POST /switches/ssh-profile). Telnet is not offered: it moves the port
// and may need the password again, so it is set per switch.

import React, { useState } from 'react';
import {
  Alert,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import type { BulkSshProfileInput, GlobalSshProfile, Switch } from '../types';
import { switchSshProfileApi } from '../services/api';
import { SSH_PROFILE_OPTIONS, defaultProfileLabel, supportsLegacy } from '../utils/sshProfile';
import { LEGACY_RISK_TEXT } from './SshProfileField';

type BulkProfile = BulkSshProfileInput['ssh_profile'];

interface BulkSshProfileDialogProps {
  open: boolean;
  onClose: () => void;
  /** The selected switches. */
  switches: Switch[];
  globalDefault: GlobalSshProfile;
  /** Called with a short result text after a successful change. */
  onDone: (message: string) => void;
}

function errorText(err: unknown): string {
  const data = (err as { data?: unknown } | null)?.data as
    | { detail?: unknown }
    | undefined;
  const detail = data?.detail;
  if (typeof detail === 'string') return detail;
  if (detail && typeof detail === 'object' && 'message' in detail) {
    const message = (detail as { message?: unknown }).message;
    if (typeof message === 'string') return message;
  }
  return err instanceof Error ? err.message : 'Failed to change the SSH profile.';
}

export const BulkSshProfileDialog: React.FC<BulkSshProfileDialogProps> = ({
  open,
  onClose,
  switches,
  globalDefault,
  onDone,
}) => {
  const [profile, setProfile] = useState<BulkProfile>('default');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const noLegacy = switches.filter((sw) => !supportsLegacy(sw.device_type));
  const legacyBlocked = profile === 'legacy' && noLegacy.length > 0;
  const effectiveLegacy =
    profile === 'legacy' || (profile === 'default' && globalDefault === 'legacy');

  const handleClose = () => {
    if (busy) return;
    setError(null);
    setProfile('default');
    onClose();
  };

  const handleApply = async () => {
    setBusy(true);
    setError(null);
    try {
      const result = await switchSshProfileApi.bulkSet({
        switch_ids: switches.map((sw) => sw.id),
        ssh_profile: profile,
      });
      const changed = result.updated.length;
      onDone(
        `SSH profile set on ${changed} switch${changed !== 1 ? 'es' : ''}` +
          (result.unchanged.length ? ` (${result.unchanged.length} already had it).` : '.'),
      );
      setProfile('default');
      onClose();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Set SSH profile</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <Typography variant="body2">
            {switches.length} switch{switches.length !== 1 ? 'es' : ''} selected. Telnet is
            set per switch in the edit form.
          </Typography>
          {error && (
            <Alert severity="error" data-testid="bulk-ssh-profile-error">
              {error}
            </Alert>
          )}
          <TextField
            select
            fullWidth
            label="New SSH profile"
            value={profile}
            onChange={(e) => setProfile(e.target.value as BulkProfile)}
            slotProps={{ htmlInput: { 'data-testid': 'bulk-ssh-profile-select' } }}
          >
            {SSH_PROFILE_OPTIONS.filter((opt) => opt.value !== 'telnet').map((opt) => (
              <MenuItem key={opt.value} value={opt.value}>
                {opt.value === 'default' ? defaultProfileLabel(globalDefault) : opt.label}
              </MenuItem>
            ))}
          </TextField>
          {legacyBlocked && (
            <Alert severity="error" data-testid="bulk-ssh-profile-legacy-blocked">
              Legacy is not available for {noLegacy.length} of the selected switches (
              {noLegacy
                .slice(0, 5)
                .map((sw) => sw.name)
                .join(', ')}
              {noLegacy.length > 5 ? ', ...' : ''}). Clear them from the selection first.
            </Alert>
          )}
          {effectiveLegacy && !legacyBlocked && (
            <Alert severity="warning">{LEGACY_RISK_TEXT}</Alert>
          )}
          {profile === 'compat' && (
            <Alert severity="info">
              Compat also allows CBC ciphers and SHA-1 MACs. Use it only for switches that
              do not support strict.
            </Alert>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose} disabled={busy}>
          Cancel
        </Button>
        <Button
          variant="contained"
          onClick={() => void handleApply()}
          disabled={busy || legacyBlocked || switches.length === 0}
          startIcon={busy ? <CircularProgress size={16} color="inherit" /> : undefined}
        >
          Apply
        </Button>
      </DialogActions>
    </Dialog>
  );
};
