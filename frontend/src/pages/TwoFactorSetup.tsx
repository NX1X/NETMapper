// TwoFactorSetup page - #/two-factor
//
// Allows users to enable, verify, and manage TOTP 2FA.
// Three states:
//   disabled  - user has 2FA off; "Enable 2FA" button calls POST /me/2fa/setup.
//   setup     - shows the provisioning_uri (otpauth text, no external QR dep)
//               + 10 backup codes + a TOTP code field to activate.
//   enabled   - shows last verified_at, backup codes remaining, and lets the
//               user regenerate backup codes or disable 2FA.
//
// QR-code note: we intentionally do NOT add a QR-renderer npm dependency
// here (requires orchestrator security-gate approval). Instead, the
// provisioning URI is displayed as a monospace code block with instructions
// to paste it into the authenticator app. A QR renderer can be added later
// once approved.

import React, { useState, useCallback, useEffect } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Paper,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  CheckCircle as CheckCircleIcon,
  Lock as LockIcon,
  LockOpen as LockOpenIcon,
  ContentCopy as CopyIcon,
} from '@mui/icons-material';
import { twoFactorApi, ApiError } from '../services/api';
import { FONT } from '../theme/tokens';
import type { TwoFactorStatus, TwoFactorSetupResponse, TwoFactorBackupCodesResponse } from '../types';

// ----------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------

/** Format an ISO timestamp to a human-readable local datetime string. */
function formatTs(ts: string | null): string {
  if (!ts) return 'never';
  try {
    return new Date(ts).toLocaleString();
  } catch {
    return ts;
  }
}

/** Write text to clipboard with a graceful fallback. */
async function copyToClipboard(text: string): Promise<void> {
  if (navigator.clipboard) {
    await navigator.clipboard.writeText(text);
  }
}

// ----------------------------------------------------------------
// Sub-components
// ----------------------------------------------------------------

/** Shows the list of 10 backup codes in a copyable monospace block. */
const BackupCodeList: React.FC<{ codes: string[] }> = ({ codes }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    await copyToClipboard(codes.join('\n'));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <Box>
      <Box
        sx={{
          bgcolor: 'background.default',
          border: 1,
          borderColor: 'divider',
          borderRadius: 1,
          p: 2,
          fontFamily: FONT.mono,
          fontVariantLigatures: 'none',
          fontSize: '0.85rem',
          lineHeight: 1.8,
          display: 'grid',
          gridTemplateColumns: '1fr 1fr',
          gap: 0.5,
        }}
      >
        {codes.map((code, i) => (
          <Typography
            key={i}
            component="span"
            sx={{ fontFamily: FONT.mono, fontSize: '0.85rem' }}
          >
            {code}
          </Typography>
        ))}
      </Box>
      <Button
        size="small"
        startIcon={<CopyIcon />}
        onClick={handleCopy}
        sx={{ mt: 1 }}
      >
        {copied ? 'Copied!' : 'Copy all codes'}
      </Button>
    </Box>
  );
};

const INCORRECT_CODE_MESSAGE =
  'The authenticator code or backup code is missing or incorrect.';

// ----------------------------------------------------------------
// Password confirmation dialog (used for disable + regen backup codes)
// ----------------------------------------------------------------

interface PasswordDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  loading: boolean;
  error: string | null;
  /** Also ask for the current authenticator code or a backup code. */
  withCode?: boolean;
  onConfirm: (password: string, code: string) => void;
  onClose: () => void;
}

const PasswordDialog: React.FC<PasswordDialogProps> = ({
  open,
  title,
  description,
  confirmLabel,
  loading,
  error,
  withCode = false,
  onConfirm,
  onClose,
}) => {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const ready = Boolean(password) && (!withCode || Boolean(code.trim()));

  const handleClose = () => {
    setPassword('');
    setCode('');
    onClose();
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (ready) onConfirm(password, code.trim());
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="xs" fullWidth>
      <DialogTitle>{title}</DialogTitle>
      <Box component="form" onSubmit={handleSubmit}>
        <DialogContent>
          <Typography variant="body2" sx={{ mb: 2 }}>
            {description}
          </Typography>
          {error && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {error}
            </Alert>
          )}
          <TextField
            label="Your password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            fullWidth
            required
            autoFocus
            autoComplete="current-password"
            disabled={loading}
          />
          {withCode && (
            <TextField
              label="Authenticator code or backup code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              fullWidth
              required
              autoComplete="one-time-code"
              disabled={loading}
              sx={{ mt: 2 }}
              slotProps={{ htmlInput: { maxLength: 32 } }}
            />
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={handleClose} disabled={loading}>
            Cancel
          </Button>
          <Button
            type="submit"
            variant="contained"
            disabled={loading || !ready}
          >
            {loading ? <CircularProgress size={20} color="inherit" /> : confirmLabel}
          </Button>
        </DialogActions>
      </Box>
    </Dialog>
  );
};

// ----------------------------------------------------------------
// Main page
// ----------------------------------------------------------------

export const TwoFactorSetup: React.FC = () => {
  const [status, setStatus] = useState<TwoFactorStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [statusError, setStatusError] = useState<string | null>(null);

  // Setup state (after POST /me/2fa/setup)
  const [setupData, setSetupData] = useState<TwoFactorSetupResponse | null>(null);
  const [setupLoading, setSetupLoading] = useState(false);
  const [setupError, setSetupError] = useState<string | null>(null);
  const [enableDialogOpen, setEnableDialogOpen] = useState(false);

  // Verification step (within setup)
  const [verifyCode, setVerifyCode] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  // Disable dialog
  const [disableDialogOpen, setDisableDialogOpen] = useState(false);
  const [disabling, setDisabling] = useState(false);
  const [disableError, setDisableError] = useState<string | null>(null);

  // Regenerate backup codes dialog + result
  const [regenDialogOpen, setRegenDialogOpen] = useState(false);
  const [regening, setRegening] = useState(false);
  const [regenError, setRegenError] = useState<string | null>(null);
  const [newCodes, setNewCodes] = useState<TwoFactorBackupCodesResponse | null>(null);

  // Fetch status on mount.
  const loadStatus = useCallback(async () => {
    setStatusLoading(true);
    setStatusError(null);
    try {
      const s = await twoFactorApi.status();
      setStatus(s);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : 'Failed to load 2FA status.');
    } finally {
      setStatusLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  // --- Enable: confirm with password, then call setup to get
  // provisioning_uri + backup codes. The backend requires the current
  // password before it creates a new secret. ---
  const handleEnableClick = () => {
    setSetupError(null);
    setEnableDialogOpen(true);
  };

  const handleEnableConfirm = async (password: string) => {
    setSetupLoading(true);
    setSetupError(null);
    try {
      const data = await twoFactorApi.setup(password);
      setEnableDialogOpen(false);
      setSetupData(data);
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) {
        setSetupError('Incorrect password. Please try again.');
      } else if (err instanceof ApiError) {
        setSetupError(err.message || 'Failed to generate 2FA secret.');
      } else {
        setSetupError(err instanceof Error ? err.message : 'Failed to generate 2FA secret.');
      }
    } finally {
      setSetupLoading(false);
    }
  };

  // --- Verify: activate 2FA with the code from the authenticator app ---
  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setVerifying(true);
    setVerifyError(null);
    try {
      await twoFactorApi.verify(verifyCode);
      // 2FA is now enabled. Re-fetch status and clear setup state.
      setSetupData(null);
      setVerifyCode('');
      await loadStatus();
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) {
        setVerifyError('Incorrect code. Check your authenticator app and try again.');
      } else {
        setVerifyError(err instanceof Error ? err.message : 'Verification failed.');
      }
    } finally {
      setVerifying(false);
    }
  };

  // --- Disable: confirm with password + second factor, call /me/2fa/disable ---
  const handleDisable = async (password: string, code: string) => {
    setDisabling(true);
    setDisableError(null);
    try {
      await twoFactorApi.disable(password, code);
      setDisableDialogOpen(false);
      await loadStatus();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setDisableError('Incorrect password. Please try again.');
      } else if (err instanceof ApiError && err.status === 400) {
        setDisableError(INCORRECT_CODE_MESSAGE);
      } else {
        setDisableError(err instanceof Error ? err.message : 'Failed to disable 2FA.');
      }
    } finally {
      setDisabling(false);
    }
  };

  // --- Regenerate backup codes ---
  const handleRegen = async (password: string, code: string) => {
    setRegening(true);
    setRegenError(null);
    try {
      const result = await twoFactorApi.regenerateBackupCodes(password, code);
      setNewCodes(result);
      setRegenDialogOpen(false);
      await loadStatus();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setRegenError('Incorrect password. Please try again.');
      } else if (err instanceof ApiError && err.status === 400) {
        setRegenError(INCORRECT_CODE_MESSAGE);
      } else {
        setRegenError(err instanceof Error ? err.message : 'Failed to regenerate backup codes.');
      }
    } finally {
      setRegening(false);
    }
  };

  // ----------------------------------------------------------------
  // Render
  // ----------------------------------------------------------------

  if (statusLoading) {
    return (
      <Box
        sx={{
          display: "flex",
          justifyContent: "center",
          alignItems: "center",
          minHeight: 200
        }}>
        <CircularProgress />
      </Box>
    );
  }

  if (statusError) {
    return (
      <Box sx={{
        p: 3
      }}>
        <Alert severity="error">
          {statusError}
          <Button size="small" onClick={loadStatus} sx={{ ml: 1 }}>
            Retry
          </Button>
        </Alert>
      </Box>
    );
  }

  // --- Setup view: user clicked "Enable 2FA" and setup() returned data ---
  if (setupData) {
    return (
      <Box
        sx={{
          maxWidth: 640,
          mx: "auto",
          p: 3
        }}>
        <Typography variant="h4" component="h1" gutterBottom>
          Set up two-factor authentication
        </Typography>
        <Paper sx={{ p: 3, mb: 3 }}>
          <Typography variant="h6" gutterBottom>
            Step 1 - Add to your authenticator app
          </Typography>
          <Typography
            variant="body2"
            sx={{
              color: "text.secondary",
              mb: 2
            }}>
            Open your authenticator app (Google Authenticator, Authy, etc.) and
            add a new entry by pasting the URI below. Alternatively, manually
            enter the secret key.
          </Typography>

          <Typography variant="subtitle2" gutterBottom>
            Provisioning URI
          </Typography>
          <Box
            sx={{
              bgcolor: 'background.default',
              border: 1,
              borderColor: 'divider',
              borderRadius: 1,
              p: 1.5,
              fontFamily: FONT.mono,
              fontVariantLigatures: 'none',
              fontSize: '0.8125rem',
              wordBreak: 'break-all',
              mb: 1,
            }}
          >
            {setupData.provisioning_uri}
          </Box>
          <Button
            size="small"
            startIcon={<CopyIcon />}
            onClick={() => copyToClipboard(setupData.provisioning_uri)}
            sx={{ mb: 2 }}
          >
            Copy URI
          </Button>

          <Typography variant="subtitle2" gutterBottom>
            Secret key (manual entry)
          </Typography>
          <Box
            sx={{
              bgcolor: 'background.default',
              border: 1,
              borderColor: 'divider',
              borderRadius: 1,
              p: 1.5,
              fontFamily: FONT.mono,
              fontVariantLigatures: 'none',
              fontSize: '0.9rem',
              letterSpacing: 2,
              mb: 1,
            }}
          >
            {setupData.secret}
          </Box>
          <Button
            size="small"
            startIcon={<CopyIcon />}
            onClick={() => copyToClipboard(setupData.secret)}
            sx={{ mb: 2 }}
          >
            Copy secret
          </Button>
        </Paper>
        <Paper sx={{ p: 3, mb: 3, border: 2, borderColor: 'warning.main' }}>
          <Typography variant="h6" gutterBottom sx={{
            color: "warning.main"
          }}>
            Step 2 - Save your backup codes
          </Typography>
          <Alert severity="warning" sx={{ mb: 2 }}>
            These codes are shown ONCE. Save them now in a safe place. Each code
            can only be used once. If you lose access to your authenticator app
            and have no backup codes, you will be locked out.
          </Alert>
          <BackupCodeList codes={setupData.backup_codes} />
        </Paper>
        <Paper sx={{ p: 3 }}>
          <Typography variant="h6" gutterBottom>
            Step 3 - Verify your setup
          </Typography>
          <Typography
            variant="body2"
            sx={{
              color: "text.secondary",
              mb: 2
            }}>
            Enter the 6-digit code from your authenticator app to confirm it is
            working correctly. 2FA will only be activated after this step.
          </Typography>

          {verifyError && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {verifyError}
            </Alert>
          )}

          <Box component="form" onSubmit={handleVerify} noValidate>
            <TextField
              label="6-digit code from your app"
              value={verifyCode}
              onChange={(e) => setVerifyCode(e.target.value.trim())}
              fullWidth
              required
              autoFocus
              autoComplete="one-time-code"
              margin="normal"
              disabled={verifying}
              placeholder="000000"
              slotProps={{
                htmlInput: { maxLength: 6 }
              }}
            />
            <Box
              sx={{
                display: "flex",
                gap: 2,
                mt: 1
              }}>
              <Button
                type="submit"
                variant="contained"
                disabled={verifying || verifyCode.length !== 6}
              >
                {verifying ? <CircularProgress size={20} color="inherit" /> : 'Activate 2FA'}
              </Button>
              <Button
                variant="outlined"
                onClick={() => {
                  setSetupData(null);
                  setVerifyCode('');
                  setVerifyError(null);
                }}
                disabled={verifying}
              >
                Cancel
              </Button>
            </Box>
          </Box>
        </Paper>
      </Box>
    );
  }

  const is2faEnabled = status?.enabled ?? false;

  return (
    <Box
      sx={{
        maxWidth: 640,
        mx: "auto",
        p: 3
      }}>
      <Typography variant="h4" component="h1" gutterBottom>
        Two-factor authentication
      </Typography>
      {/* Newly generated backup codes after regen - shown once */}
      {newCodes && (
        <Paper sx={{ p: 3, mb: 3, border: 2, borderColor: 'warning.main' }}>
          <Alert severity="warning" sx={{ mb: 2 }}>
            New backup codes generated. Save them now - they are shown only once.
          </Alert>
          <BackupCodeList codes={newCodes.backup_codes} />
          <Button
            size="small"
            sx={{ mt: 2 }}
            onClick={() => setNewCodes(null)}
          >
            Dismiss
          </Button>
        </Paper>
      )}
      <Paper sx={{ p: 3 }}>
        {is2faEnabled ? (
          <>
            {/* Enabled state */}
            <Box
              sx={{
                display: "flex",
                alignItems: "center",
                gap: 1.5,
                mb: 2
              }}>
              <CheckCircleIcon color="success" />
              <Typography variant="h6">2FA is active</Typography>
            </Box>
            <Divider sx={{ mb: 2 }} />

            <Typography variant="body2" gutterBottom sx={{
              color: "text.secondary"
            }}>
              Last verified: <strong>{formatTs(status?.verified_at ?? null)}</strong>
            </Typography>
            <Typography variant="body2" gutterBottom sx={{
              color: "text.secondary"
            }}>
              Backup codes remaining: <strong>{status?.backup_codes_remaining ?? '?'}</strong>
            </Typography>

            <Box
              sx={{
                display: "flex",
                gap: 2,
                mt: 3,
                flexWrap: "wrap"
              }}>
              <Tooltip title="Generate 10 new backup codes (old ones are invalidated)">
                <Button
                  variant="outlined"
                  startIcon={<LockIcon />}
                  onClick={() => {
                    setNewCodes(null);
                    setRegenError(null);
                    setRegenDialogOpen(true);
                  }}
                >
                  Regenerate backup codes
                </Button>
              </Tooltip>
              <Tooltip title="Deactivate 2FA (requires your password)">
                <Button
                  variant="outlined"
                  color="error"
                  startIcon={<LockOpenIcon />}
                  onClick={() => {
                    setDisableError(null);
                    setDisableDialogOpen(true);
                  }}
                >
                  Disable 2FA
                </Button>
              </Tooltip>
            </Box>
          </>
        ) : (
          <>
            {/* Disabled state */}
            <Box
              sx={{
                display: "flex",
                alignItems: "center",
                gap: 1.5,
                mb: 2
              }}>
              <LockOpenIcon color="disabled" />
              <Typography variant="h6">2FA is not enabled</Typography>
            </Box>
            <Divider sx={{ mb: 2 }} />

            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 3
              }}>
              Two-factor authentication adds a second layer of security. After
              enabling it, you will need your authenticator app to sign in.
            </Typography>

            {setupError && !enableDialogOpen && (
              <Alert severity="error" sx={{ mb: 2 }}>
                {setupError}
              </Alert>
            )}

            <Button
              variant="contained"
              startIcon={<LockIcon />}
              onClick={handleEnableClick}
              disabled={setupLoading}
            >
              {setupLoading ? <CircularProgress size={20} color="inherit" /> : 'Enable 2FA'}
            </Button>
          </>
        )}
      </Paper>
      {/* Enable confirmation dialog */}
      <PasswordDialog
        open={enableDialogOpen}
        title="Enable two-factor authentication"
        description="Re-enter your account password to start setting up 2FA."
        confirmLabel="Continue"
        loading={setupLoading}
        error={setupError}
        onConfirm={handleEnableConfirm}
        onClose={() => setEnableDialogOpen(false)}
      />
      {/* Disable confirmation dialog */}
      <PasswordDialog
        open={disableDialogOpen}
        title="Disable two-factor authentication"
        description="Enter your account password and a code from your authenticator app (or an unused backup code) to disable 2FA."
        confirmLabel="Disable 2FA"
        loading={disabling}
        error={disableError}
        withCode
        onConfirm={handleDisable}
        onClose={() => setDisableDialogOpen(false)}
      />
      {/* Regenerate backup codes dialog */}
      <PasswordDialog
        open={regenDialogOpen}
        title="Regenerate backup codes"
        description="This will invalidate all existing backup codes and generate 10 new ones. Enter your account password and a code from your authenticator app (or an unused backup code) to confirm."
        confirmLabel="Regenerate"
        loading={regening}
        error={regenError}
        withCode
        onConfirm={handleRegen}
        onClose={() => setRegenDialogOpen(false)}
      />
    </Box>
  );
};
