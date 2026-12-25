// ResetPassword page - self-service password recovery.
//
// Reached via #/auth/reset-password?token=<token> (emailed by the backend).
//
// Flow:
//   1. On mount: extract the token from the hash query string.
//   2. Call GET /auth/reset-password/{token} to validate.
//      - 200 + {username}: show the reset form.
//      - 404: show "invalid/expired link" card.
//   3. On form submit: POST /auth/reset-password with {token, new_password}.
//      - 200: show "password reset" success card.
//      - 422: surface violations[] under the form.
//      - 429: show rate-limit message.
//
// No CSRF required on any of these endpoints (all pre-auth).

import React, { useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Divider,
  IconButton,
  InputAdornment,
  Link,
  Paper,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Visibility as VisibilityIcon,
  VisibilityOff as VisibilityOffIcon,
} from '@mui/icons-material';
import { authApi, ApiError } from '../services/api';
import { useOrganization } from '../hooks/useOrganization';
import { BrandMark } from '../components/BrandMark';
import { OrgLogo } from '../components/OrgLogo';
import { signInCardSx, signInHeroColors, signInHeroSx } from '../components/signInHero';

const APP_VERSION: string = import.meta.env.VITE_APP_VERSION || 'dev';

/** Extract `token` from the current hash query string. */
function extractToken(): string | null {
  const hash = window.location.hash;
  const queryIndex = hash.indexOf('?');
  if (queryIndex === -1) return null;
  const params = new URLSearchParams(hash.slice(queryIndex + 1));
  return params.get('token');
}

interface ResetPasswordProps {
  onNavigate: (page: string) => void;
}

type PageState =
  | { kind: 'validating' }
  | { kind: 'invalid' }
  | { kind: 'form'; username: string }
  | { kind: 'success' };

export const ResetPassword: React.FC<ResetPasswordProps> = ({ onNavigate }) => {
  const [pageState, setPageState] = useState<PageState>({ kind: 'validating' });
  const [token, setToken] = useState<string | null>(null);

  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [clientError, setClientError] = useState<string | null>(null);
  const [serverError, setServerError] = useState<string | null>(null);
  const [violations, setViolations] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);

  const { profile: orgProfile } = useOrganization();

  useEffect(() => {
    const t = extractToken();
    setToken(t);
    if (!t) {
      setPageState({ kind: 'invalid' });
      return;
    }
    authApi
      .validateResetToken(t)
      .then((data) => {
        setPageState({ kind: 'form', username: data.username });
      })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 404) {
          setPageState({ kind: 'invalid' });
        } else {
          // Unexpected error - treat as invalid so the user can request a new link.
          setPageState({ kind: 'invalid' });
        }
      });
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setClientError(null);
    setServerError(null);
    setViolations([]);

    if (newPassword !== confirmPassword) {
      setClientError('Passwords do not match.');
      return;
    }

    if (!token) return;

    setSubmitting(true);
    try {
      await authApi.resetPassword(token, newPassword);
      setPageState({ kind: 'success' });
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setServerError('Too many requests. Wait a minute and try again.');
      } else if (err instanceof ApiError && err.status === 422) {
        // The backend returns either a string detail or { violations: string[] }.
        const data = err.data as { violations?: string[]; detail?: string | { violations?: string[] } } | null;
        if (data) {
          const detail = data.detail;
          if (typeof detail === 'object' && detail !== null && Array.isArray(detail.violations)) {
            setViolations(detail.violations);
          } else if (Array.isArray(data.violations)) {
            setViolations(data.violations);
          } else if (typeof detail === 'string') {
            setServerError(detail);
          } else {
            setServerError(err.message || 'Reset failed. The link may have expired.');
          }
        } else {
          setServerError(err.message || 'Reset failed. The link may have expired.');
        }
      } else if (err instanceof Error) {
        setServerError(err.message || 'Reset failed. Please try again.');
      } else {
        setServerError('Reset failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const renderContent = () => {
    switch (pageState.kind) {
      case 'validating':
        return (
          <Box
            data-testid="validating"
            sx={{
              display: "flex",
              justifyContent: "center",
              mt: 4
            }}>
            <CircularProgress />
          </Box>
        );

      case 'invalid':
        return (
          <Box data-testid="invalid-card">
            <Typography
              variant="h5"
              sx={{
                fontWeight: 600,
                mb: 1
              }}>
              Link invalid or expired
            </Typography>
            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 3
              }}>
              This password reset link is invalid or has already been used.
              Reset links expire after 30 minutes.
            </Typography>
            <Button
              variant="contained"
              onClick={() => onNavigate('auth/forgot-password')}
              data-testid="request-new-link"
            >
              Request a new link
            </Button>
          </Box>
        );

      case 'form': {
        const { username } = pageState;
        return (
          <Box data-testid="reset-form">
            <Typography
              variant="h5"
              sx={{
                fontWeight: 600,
                mb: 1
              }}>
              Set a new password
            </Typography>
            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 3
              }}>
              You are resetting the password for{' '}
              <strong data-testid="username-display">{username}</strong>.
            </Typography>
            {clientError && (
              <Alert severity="error" sx={{ mb: 2 }} data-testid="client-error">
                {clientError}
              </Alert>
            )}
            {serverError && (
              <Alert severity="error" sx={{ mb: 2 }} data-testid="server-error">
                {serverError}
              </Alert>
            )}
            {violations.length > 0 && (
              <Alert severity="error" sx={{ mb: 2 }} data-testid="violations">
                <Typography
                  variant="body2"
                  sx={{
                    fontWeight: 600,
                    mb: 0.5
                  }}>
                  Password does not meet policy requirements:
                </Typography>
                <Box component="ul" sx={{ m: 0, pl: 2 }}>
                  {violations.map((v, i) => (
                    <li key={i}>
                      <Typography variant="body2">{v}</Typography>
                    </li>
                  ))}
                </Box>
              </Alert>
            )}
            <Box component="form" onSubmit={handleSubmit} noValidate>
              <TextField
                label="New password"
                type={showPassword ? 'text' : 'password'}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                fullWidth
                required
                autoFocus
                autoComplete="new-password"
                margin="normal"
                disabled={submitting}
                data-testid="new-password-field"
                slotProps={{
                  input: {
                    endAdornment: (
                      <InputAdornment position="end">
                        <Tooltip title={showPassword ? 'Hide password' : 'Show password'}>
                          <IconButton
                            onClick={() => setShowPassword((v) => !v)}
                            edge="end"
                            size="small"
                            aria-label={showPassword ? 'Hide password' : 'Show password'}
                          >
                            {showPassword ? <VisibilityOffIcon /> : <VisibilityIcon />}
                          </IconButton>
                        </Tooltip>
                      </InputAdornment>
                    ),
                  },

                  htmlInput: { spellCheck: false }
                }} />
              <TextField
                label="Confirm new password"
                type={showPassword ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                fullWidth
                required
                autoComplete="new-password"
                margin="normal"
                disabled={submitting}
                data-testid="confirm-password-field"
                slotProps={{
                  htmlInput: { spellCheck: false }
                }}
              />
              <Button
                type="submit"
                variant="contained"
                fullWidth
                size="large"
                sx={{ mt: 2, py: 1.2 }}
                disabled={submitting || !newPassword || !confirmPassword}
                data-testid="submit-button"
              >
                {submitting ? (
                  <CircularProgress size={24} color="inherit" />
                ) : (
                  'Reset password'
                )}
              </Button>
            </Box>
          </Box>
        );
      }

      case 'success':
        return (
          <Box data-testid="success-card">
            <Typography
              variant="h5"
              sx={{
                fontWeight: 600,
                mb: 1
              }}>
              Password reset!
            </Typography>
            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 3
              }}>
              Your password has been changed. You can now sign in with your
              new password.
            </Typography>
            <Button
              variant="contained"
              onClick={() => onNavigate('login')}
              data-testid="sign-in-button"
            >
              Sign in
            </Button>
          </Box>
        );
    }
  };

  return (
    <Box
      sx={{
        minHeight: '100vh',
        width: '100vw',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        p: { xs: 2, md: 4 },
        bgcolor: 'background.default',
        boxSizing: 'border-box',
      }}
    >
      <Paper
        variant="outlined"
        sx={[signInCardSx, { width: '100%', maxWidth: 460, mx: 'auto' }]}
      >
        {/* Logo / org branding in the hero band: navy in light mode, the
            band in dark mode (signInHero.ts). */}
        <Box
          data-testid="signin-hero"
          sx={[
            signInHeroSx,
            {
              display: 'flex',
              alignItems: 'center',
              gap: 1.5,
              px: { xs: 3, md: 5 },
              py: 2.5,
            },
          ]}
        >
          <OrgLogo
            logoUrl={orgProfile?.logo_url}
            alt={orgProfile?.name || 'NETMapper'}
            size={36}
            imgSx={{ borderRadius: 1 }}
            markSx={(theme) => ({ color: signInHeroColors(theme).mark })}
          />
          <Typography variant="h6" sx={{ color: 'inherit' }}>
            {orgProfile?.name || 'NETMapper'}
          </Typography>
        </Box>
        <Box sx={{ p: { xs: 3, md: 5 } }}>

          {renderContent()}

          <Box
            sx={{
              mt: 3,
              pt: 2,
              borderTop: 1,
              borderColor: 'divider'
            }}>
            <Link
              component="button"
              variant="body2"
              underline="hover"
              color="text.secondary"
              onClick={() => onNavigate('login')}
              data-testid="back-to-login"
            >
              Back to sign in
            </Link>
          </Box>

          {/* Product mark */}
          <Divider sx={{ mt: 2.5 }} />
          <Box
            sx={{
              mt: 1.5,
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: 0.75
            }}>
            <BrandMark size={20} />
            <Typography variant="caption" sx={{
              color: "text.secondary"
            }}>
              Powered by NETMapper v{APP_VERSION}
            </Typography>
          </Box>
        </Box>
      </Paper>
    </Box>
  );
};
