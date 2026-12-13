// ForgotPassword page - self-service password recovery.
//
// Unauthenticated surface - renders outside the Layout wrapper, matching
// the Login screen's visual weight. Calls POST /auth/forgot-password with
// { username_or_email } and always shows a success card regardless of
// whether a matching user was found (enumeration safety).
//
// Rate-limited by the backend at 3/minute. On 429 we surface a friendly
// message without retrying.

import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Divider,
  Link,
  Paper,
  TextField,
  Typography,
} from '@mui/material';
import { authApi, ApiError } from '../services/api';
import { useOrganization } from '../hooks/useOrganization';

const APP_VERSION: string = import.meta.env.VITE_APP_VERSION || 'dev';

interface ForgotPasswordProps {
  onNavigate: (page: string) => void;
}

export const ForgotPassword: React.FC<ForgotPasswordProps> = ({ onNavigate }) => {
  const [value, setValue] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const { profile: orgProfile } = useOrganization();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!value.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      await authApi.forgotPassword(value.trim());
      setSubmitted(true);
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setError('Too many requests. Wait a minute and try again.');
      } else if (err instanceof Error) {
        setError(err.message || 'Request failed. Please try again.');
      } else {
        setError('Request failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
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
        elevation={4}
        sx={{
          width: '100%',
          maxWidth: 460,
          mx: 'auto',
          borderRadius: 2,
          overflow: 'hidden',
        }}
      >
        <Box sx={{ p: { xs: 3, md: 5 } }}>
          {/* Logo / org branding */}
          <Box
            sx={{
              display: "flex",
              alignItems: "center",
              gap: 1.5,
              mb: 3
            }}>
            <Box
              component="img"
              src={orgProfile?.logo_url || '/logo.svg'}
              alt={orgProfile?.name || 'NETMapper'}
              onError={(e) => {
                (e.currentTarget as HTMLImageElement).src = '/logo.svg';
              }}
              sx={{ width: 36, height: 36, borderRadius: 1 }}
            />
            <Typography variant="h6" sx={{
              fontWeight: 700
            }}>
              {orgProfile?.name || 'NETMapper'}
            </Typography>
          </Box>

          {submitted ? (
            // Success card - always shown regardless of whether email was found.
            // Avoids leaking whether the username/email exists (enumeration safety).
            (<Box data-testid="success-card">
              <Typography
                variant="h5"
                sx={{
                  fontWeight: 600,
                  mb: 1
                }}>
                Check your inbox
              </Typography>
              <Typography
                variant="body2"
                sx={{
                  color: "text.secondary",
                  mb: 3
                }}>
                If an account with that username or email exists, a password
                reset link has been sent. Check your inbox and spam folder.
                The link expires in 30 minutes.
              </Typography>
              <Link
                component="button"
                variant="body2"
                underline="hover"
                onClick={() => onNavigate('login')}
                data-testid="back-to-login"
              >
                Back to sign in
              </Link>
            </Box>)
          ) : (
            <>
              <Typography
                variant="h5"
                sx={{
                  fontWeight: 600,
                  mb: 1
                }}>
                Forgot your password?
              </Typography>
              <Typography
                variant="body2"
                sx={{
                  color: "text.secondary",
                  mb: 3
                }}>
                Enter your username or email address and we will send you a
                reset link.
              </Typography>

              {error && (
                <Alert severity="error" sx={{ mb: 2 }}>
                  {error}
                </Alert>
              )}

              <Box component="form" onSubmit={handleSubmit} noValidate>
                <TextField
                  label="Username or email"
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  fullWidth
                  required
                  autoFocus
                  autoComplete="username email"
                  margin="normal"
                  disabled={submitting}
                  data-testid="username-or-email-field"
                  slotProps={{
                    htmlInput: { maxLength: 256 }
                  }}
                />
                <Button
                  type="submit"
                  variant="contained"
                  fullWidth
                  size="large"
                  sx={{ mt: 2, py: 1.2 }}
                  disabled={submitting || !value.trim()}
                  data-testid="submit-button"
                >
                  {submitting ? (
                    <CircularProgress size={24} color="inherit" />
                  ) : (
                    'Send reset link'
                  )}
                </Button>
              </Box>
            </>
          )}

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
              data-testid="back-to-login-footer"
            >
              Back to sign in
            </Link>
          </Box>

          {/* Product mark */}
          <Divider sx={{ mt: 2.5 }} />
          <Box
            data-testid="powered-by-netmapper"
            sx={{
              mt: 1.5,
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: 0.75
            }}>
            <img src="/logo.svg" alt="NETMapper" height={20} width={20} />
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
