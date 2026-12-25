// ChangePassword page - shown when the authenticated user's
// must_change_password flag is true (T21 / C4 force-rotation gate).
//
// While the flag is set, the backend 403s every endpoint except
// /auth/me, /auth/change-password, /auth/login, /auth/login/json, and
// /auth/logout. App.tsx gates the rest of the SPA on this flag, so
// this page is the only UI the user can reach until they rotate.
//
// Backend policy (T21 + C3): length >= 12, length <= 128, not in the
// common-passwords tripwire list, must-not-equal-username, not present
// in the HIBP breach corpus. Violations come back in the 400 detail.

import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  List,
  ListItem,
  ListItemText,
  Paper,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import { LockReset as LockResetIcon } from '@mui/icons-material';
import { ApiError, authApi } from '../services/api';

interface ChangePasswordProps {
  username: string;
  onPasswordChanged: () => void;
  onLogout: () => void;
}

const extractViolations = (detail: unknown): string[] => {
  // The backend returns either a single string or { violations: string[], policy: string }
  // depending on which check fires. Normalise both into a list.
  if (typeof detail === 'string') return [detail];
  if (detail && typeof detail === 'object') {
    const obj = detail as { violations?: unknown; policy?: unknown; detail?: unknown };
    if (Array.isArray(obj.violations)) {
      return obj.violations.filter((v): v is string => typeof v === 'string');
    }
    if (typeof obj.detail === 'string') return [obj.detail];
  }
  return ['Password change failed.'];
};

export const ChangePassword: React.FC<ChangePasswordProps> = ({
  username,
  onPasswordChanged,
  onLogout,
}) => {
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [violations, setViolations] = useState<string[]>([]);
  const [otherError, setOtherError] = useState<string | null>(null);

  const mismatch =
    confirmPassword.length > 0 && newPassword !== confirmPassword;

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
      // Success: the backend cleared must_change_password and issued a
      // fresh token. App.tsx re-fetches /auth/me and renders the main
      // layout because the gate is gone.
      onPasswordChanged();
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 400 || err.status === 422) {
          setViolations(extractViolations(err.data));
        } else if (err.status === 401) {
          setOtherError('Old password is incorrect.');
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
    <Box
      sx={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        p: 2,
      }}
    >
      <Paper sx={{ p: 4, width: '100%', maxWidth: 480 }}>
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            mb: 2,
          }}
        >
          <LockResetIcon
            color="primary"
            sx={{ fontSize: 40, mr: 1 }}
          />
          <Typography variant="h4" component="h1">
            Change Your Password
          </Typography>
        </Box>

        <Alert severity="info" sx={{ mb: 3 }}>
          Your account ({username}) requires a password change before you
          can continue. This is a one-time security step.
        </Alert>

        {violations.length > 0 && (
          <Alert severity="error" sx={{ mb: 2 }}>
            <Typography variant="body2" sx={{ fontWeight: 'bold', mb: 1 }}>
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
          variant="body2"
          sx={{
            color: "text.secondary",
            mb: 2
          }}>
          Policy: at least 12 characters, not a common password, not equal
          to your username, and not present in any known credential breach.
        </Typography>

        <Box component="form" onSubmit={handleSubmit} noValidate>
          <TextField
            label="Current password"
            type="password"
            value={oldPassword}
            onChange={(e) => setOldPassword(e.target.value)}
            fullWidth
            required
            autoFocus
            autoComplete="current-password"
            margin="normal"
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
            margin="normal"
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
            margin="normal"
            disabled={submitting}
            error={mismatch}
            helperText={mismatch ? 'Passwords do not match.' : ' '}
          />
          <Box sx={{ mt: 3, display: 'flex', gap: 2 }}>
            <Tooltip title="Submit the password change">
              <span style={{ flex: 1 }}>
                <Button
                  type="submit"
                  variant="contained"
                  fullWidth
                  disabled={
                    submitting ||
                    !oldPassword ||
                    !newPassword ||
                    !confirmPassword ||
                    mismatch
                  }
                >
                  {submitting ? (
                    <CircularProgress size={24} color="inherit" />
                  ) : (
                    'Change Password'
                  )}
                </Button>
              </span>
            </Tooltip>
            <Button
              variant="text"
              onClick={onLogout}
              disabled={submitting}
            >
              Sign out
            </Button>
          </Box>
        </Box>
      </Paper>
    </Box>
  );
};
