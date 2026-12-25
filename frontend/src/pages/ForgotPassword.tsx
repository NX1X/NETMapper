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
import { BrandMark } from '../components/BrandMark';
import { OrgLogo } from '../components/OrgLogo';
import { signInCardSx, signInHeroColors, signInHeroSx } from '../components/signInHero';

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
