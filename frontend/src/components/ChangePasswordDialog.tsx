// Voluntary change-password dialog. Opened from the AppBar "Change
// password" button. Mirrors the policy + error handling of
// pages/ChangePassword.tsx (the gated-rotation full-page variant) but
// runs as an MUI Dialog so the user stays where they were instead of
// being thrown to a full-screen flow.
//
// The backend `POST /auth/change-password` is the same endpoint either
// way and applies the full T21 + C3 policy: length floor (>= 12),
// length cap (128), not in the common-passwords tripwire, not equal to
// the username, and (C3) not present in the HIBP breach corpus.

import React, { useState } from 'react';
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  List,
  ListItem,
  ListItemText,
  TextField,
  Typography,
  CircularProgress,
} from '@mui/material';
import { ApiError, authApi } from '../services/api';

interface ChangePasswordDialogProps {
  open: boolean;
  username: string;
  onClose: () => void;
  onChanged?: () => void;
}

const extractViolations = (detail: unknown): string[] => {
  if (typeof detail === 'string') return [detail];
  if (detail && typeof detail === 'object') {
    const obj = detail as {
      violations?: unknown;
      policy?: unknown;
      detail?: unknown;
    };
    if (Array.isArray(obj.violations)) {
      return obj.violations.filter((v): v is string => typeof v === 'string');
    }
    // The policy endpoint nests {message, violations, policy} under detail.
    if (obj.detail && typeof obj.detail === 'object') return extractViolations(obj.detail);
    if (typeof obj.detail === 'string') return [obj.detail];
  }
  return ['Password change failed.'];
};

export const ChangePasswordDialog: React.FC<ChangePasswordDialogProps> = ({
  open,
  username,
  onClose,
  onChanged,
}) => {
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [violations, setViolations] = useState<string[]>([]);
  const [otherError, setOtherError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);

  const mismatch =
    confirmPassword.length > 0 && newPassword !== confirmPassword;

  const reset = () => {
    setOldPassword('');
    setNewPassword('');
    setConfirmPassword('');
    setViolations([]);
    setOtherError(null);
    setSuccess(false);
    setSubmitting(false);
  };

  const handleClose = () => {
    if (submitting) return;
    reset();
    onClose();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setViolations([]);
    setOtherError(null);

    if (newPassword !== confirmPassword) {
      setOtherError('New password and confirmation do not match.');
      return;
    }

    setSubmitting(true);
    try {
      await authApi.changePassword({
        old_password: oldPassword,
        new_password: newPassword,
      });
      setSuccess(true);
      if (onChanged) onChanged();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 400 || err.status === 422) {
          setViolations(extractViolations(err.data));
        } else if (err.status === 401) {
          setOtherError('Current password is incorrect.');
        } else {
          setOtherError(err.message);
        }
      } else if (err instanceof Error) {
        setOtherError(err.message);
      } else {
        setOtherError('Password change failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={handleClose}
      maxWidth="sm"
      fullWidth
      aria-labelledby="change-password-dialog-title"
      // Don't let backdrop click dismiss while the request is in flight -
      // we'd rather the user see the result than abandon mid-call.
    >
      <DialogTitle id="change-password-dialog-title">Change password</DialogTitle>
      <form onSubmit={handleSubmit}>
        <DialogContent>
          {success ? (
            <Alert severity="success">
              Password changed. Use your new password on next login.
            </Alert>
          ) : (
            <>
              <DialogContentText sx={{ mb: 2 }}>
                Changing password for <strong>{username}</strong>.
              </DialogContentText>

              {violations.length > 0 && (
                <Alert severity="error" sx={{ mb: 2 }}>
                  <Typography
                    variant="body2"
                    sx={{ fontWeight: 'bold', mb: 1 }}
                  >
                    Password does not meet policy:
                  </Typography>
                  <List dense disablePadding>
                    {violations.map((v, i) => (
                      <ListItem key={i} sx={{ py: 0 }}>
                        <ListItemText primary={`- ${v}`} />
                      </ListItem>
                    ))}
                  </List>
                </Alert>
              )}

              {otherError && (
                <Alert severity="error" sx={{ mb: 2 }}>
                  {otherError}
                </Alert>
              )}

              <Typography
                variant="caption"
                sx={{
                  color: "text.secondary",
                  display: 'block',
                  mb: 2
                }}>
                Policy: at least 12 characters, not a common password, not
                equal to your username, and not present in any known
                credential breach (HIBP).
              </Typography>

              <TextField
                label="Current password"
                type="password"
                value={oldPassword}
                onChange={(e) => setOldPassword(e.target.value)}
                fullWidth
                required
                autoFocus
                autoComplete="current-password"
                margin="dense"
                disabled={submitting}
              />
              <TextField
                label="New password"
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                fullWidth
                required
                autoComplete="new-password"
                margin="dense"
                disabled={submitting}
                helperText="At least 12 characters."
              />
              <TextField
                label="Confirm new password"
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                fullWidth
                required
                autoComplete="new-password"
                margin="dense"
                disabled={submitting}
                error={mismatch}
                helperText={mismatch ? 'Passwords do not match.' : ' '}
              />
            </>
          )}
        </DialogContent>

        <DialogActions>
          <Button onClick={handleClose} disabled={submitting}>
            {success ? 'Close' : 'Cancel'}
          </Button>
          {!success && (
            <Button
              type="submit"
              variant="contained"
              disabled={
                submitting ||
                !oldPassword ||
                !newPassword ||
                !confirmPassword ||
                mismatch
              }
            >
              {submitting ? (
                <CircularProgress size={20} color="inherit" />
              ) : (
                'Change'
              )}
            </Button>
          )}
        </DialogActions>
      </form>
    </Dialog>
  );
};
