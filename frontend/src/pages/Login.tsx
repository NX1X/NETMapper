// Login page - username/password against POST /auth/login/json.
//
// C2: On success the backend sets the access_token (HttpOnly) and
// csrf_token cookies. The frontend does not store or read the access_token.
// onAuthenticated() triggers App.tsx to call GET /auth/me, which succeeds
// because the browser sends the fresh cookie automatically.
//
// Split layout. Left panel is a product hero (logo, blurb,
// feature bullets) so first-time visitors land on something that explains
// what NETMapper is, not just an empty form. Right panel is the form with
// a show-password toggle and a clearer footer (version, support email,
// docs link). On phone widths the hero collapses above the form via the
// MUI responsive `flexDirection`.
//
// 2FA TOTP second step. When the backend returns
// login_state="totp_required" (2FA user) instead of setting the access
// cookie, the form switches to a TOTP code input. On 429 (5 failed attempts
// in 5 min) we show a rate-limit message and stop retrying.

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
  Stack,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Visibility as VisibilityIcon,
  VisibilityOff as VisibilityOffIcon,
  CheckCircleOutlined as FeatureIcon,
} from '@mui/icons-material';
import { ApiError, authApi, totpLoginApi } from '../services/api';
import { useOrganization } from '../hooks/useOrganization';
import { BrandMark } from '../components/BrandMark';
import { OrgLogo } from '../components/OrgLogo';
import { signInCardSx, signInHeroColors, signInHeroSx } from '../components/signInHero';
import { WEBSITE_URL, supportHref, supportLabel } from '../branding';
import { WELCOME_GUIDE_LINKS } from '../data/page-help';
import type { TotpRequiredResponse } from '../types';

interface LoginProps {
  onAuthenticated: () => void;
  // Optional navigate callback so the Forgot password link can
  // route to the recovery page. When absent the link renders as an anchor
  // pointing to the hash directly (graceful degradation for tests that
  // don't pass onNavigate).
  onNavigate?: (page: string) => void;
}

// Product blurb + three feature bullets. Sourced from README intent: read-
// only inventory + alerts + topology, vendor-agnostic SSH scanners,
// self-hosted. Kept short so the panel doesn't dominate at small sizes.
const PRODUCT_BLURB =
  'NETMapper discovers every device on your switched network, tracks ' +
  'who appeared where, and alerts you when the topology drifts. Self-hosted, ' +
  'vendor-agnostic, open source (AGPL-3.0).';

const FEATURE_BULLETS: string[] = [
  'Multi-vendor SSH discovery (Cisco, Aruba, Juniper, Dell, Nokia, SONiC)',
  'Change-event history per device with LLDP/CDP topology',
  'Built-in alerting with email / Slack / Teams / webhooks',
];

// Footer build identity: VITE_APP_VERSION is injected at build time when
// set; we fall back to a sensible label so dev builds don't show "undefined".
const APP_VERSION: string = import.meta.env.VITE_APP_VERSION || 'dev';

// Type guard: a successful login vs a "totp_required" challenge response.
// The backend sets login_state="totp_required" when the account has 2FA
// enabled; in that case the access cookie is NOT set yet.
function isTotpRequired(data: unknown): data is TotpRequiredResponse {
  return (
    typeof data === 'object' &&
    data !== null &&
    (data as TotpRequiredResponse).login_state === 'totp_required'
  );
}

export const Login: React.FC<LoginProps> = ({ onAuthenticated, onNavigate }) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Org profile for hero branding (resolves gracefully on 401).
  const { profile: orgProfile } = useOrganization();
  // Only the operator-configured support email is ever shown; otherwise the
  // footer links to the public contact form.
  const supportEmail = orgProfile?.support_email;
  const supportLink = supportHref(supportEmail);
  const supportText = supportEmail ? supportLabel(supportEmail) : 'Contact';

  // TOTP second step state.
  // totpToken is non-null when the backend returned login_state=totp_required.
  const [totpToken, setTotpToken] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [useBackupCode, setUseBackupCode] = useState(false);

  // First-run bootstrap.
  //   null  -> still probing GET /auth/bootstrap-status
  //   true  -> zero users in DB, show the "create first admin" form
  //   false -> at least one user exists, show the normal login form
  const [bootstrapMode, setBootstrapMode] = useState<boolean | null>(null);
  const [confirmPassword, setConfirmPassword] = useState('');
  // One-time setup code. The backend prints it to its log at startup
  // while no user exists, in a line that starts with "NETMAPPER SETUP CODE:".
  const [setupCode, setSetupCode] = useState('');

  useEffect(() => {
    // Fire-and-forget: if the check fails (network, backend down) we
    // default to the login form and let the user try to sign in. The
    // Login form's own error handling will surface the real problem.
    authApi
      .getBootstrapStatus()
      .then((s) => setBootstrapMode(s.needs_bootstrap))
      .catch(() => setBootstrapMode(false));
  }, []);

  const handleBootstrapSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (password !== confirmPassword) {
      setError('The two passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      await authApi.bootstrapFirstAdmin({
        username,
        password,
        setup_code: setupCode.trim(),
      });
      // On success the backend has set the access + csrf cookies; the
      // outer App re-fetches /auth/me via onAuthenticated().
      onAuthenticated();
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        setError(
          'The setup code is missing or wrong. Copy it again from the backend ' +
            'log. It changes each time the backend restarts.'
        );
      } else if (err instanceof ApiError && err.status === 409) {
        // Someone raced us to bootstrap; fall back to the login form.
        setBootstrapMode(false);
        setError(
          'A user already exists on this deployment. Please sign in instead.'
        );
      } else if (err instanceof ApiError && err.status === 422) {
        // Password / username policy failure. The detail may be a
        // structured object with a `message` field.
        const detail = err.data as
          | { detail?: { message?: string; violations?: string[] } | string }
          | undefined;
        const inner = detail?.detail;
        if (typeof inner === 'object' && inner?.message) {
          setError(inner.message);
        } else if (typeof inner === 'string') {
          setError(inner);
        } else {
          setError('The username or password does not meet the policy.');
        }
      } else if (err instanceof ApiError && err.status === 429) {
        setError('Too many attempts. Try again in a moment.');
      } else if (err instanceof Error) {
        setError(err.message || 'Bootstrap failed. Please try again.');
      } else {
        setError('Bootstrap failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const response = await authApi.login({ username, password });
      // If the backend issued a totp_required challenge, switch
      // to the TOTP code step. The backend has NOT set the access cookie yet.
      if (isTotpRequired(response)) {
        setTotpToken(response.totp_token);
      } else {
        // Normal path: access cookie + csrf_token cookie already set.
        onAuthenticated();
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setError('Incorrect username or password.');
      } else if (err instanceof Error) {
        setError(err.message || 'Login failed. Please try again.');
      } else {
        setError('Login failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  // Submit the TOTP/backup code to complete the 2FA login.
  const handleTotpSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpToken) return;
    setSubmitting(true);
    setError(null);
    try {
      await totpLoginApi.complete(totpToken, totpCode);
      onAuthenticated();
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setError('Too many failed attempts. Try again in 5 minutes.');
      } else if (err instanceof ApiError && err.status === 401) {
        setError('Incorrect verification code. Try again.');
      } else if (err instanceof Error) {
        setError(err.message || 'Verification failed. Please try again.');
      } else {
        setError('Verification failed. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  // First-run bootstrap form (renders when the DB has zero users).
  // The Login page hits GET /auth/bootstrap-status on mount; if the answer
  // is needs_bootstrap=true this form asks for admin credentials and posts
  // to POST /auth/bootstrap. On 201 the backend has set the login cookies
  // and onAuthenticated() takes the user straight to the dashboard.
  //
  // Layout: a small "First-time setup" label, the serif title, one line of
  // intro, a quiet note on where the setup code is, the fields with the
  // password rules under the password, an outlined (calm) error, then the
  // button. Colours come from the theme palette, so dark mode follows.
  const renderBootstrapStep = () => (
    <Box
      sx={{
        flex: 1,
        p: { xs: 3, md: 5 },
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
      }}
      data-testid="bootstrap-panel"
    >
      <Typography variant="overline" component="p" sx={{ color: 'text.secondary', mb: 0.5 }}>
        First-time setup
      </Typography>
      {/* h4 is the theme's serif page-title style (navy, or light navy in
          dark mode). */}
      <Typography variant="h4" component="h1" sx={{ fontSize: '1.625rem', mb: 1 }}>
        Set up your admin account
      </Typography>
      <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2.5 }}>
        This NETMapper has no users yet. Create the first administrator.
        You can add more users later in Settings, under Admin.
      </Typography>

      <Box
        data-testid="bootstrap-setup-code-help"
        sx={{
          mb: 3,
          px: 2,
          py: 1.5,
          border: 1,
          borderColor: 'divider',
          borderRadius: 1,
          bgcolor: 'background.default',
        }}
      >
        <Typography variant="subtitle2" component="h2" sx={{ mb: 0.5 }}>
          Where is the setup code?
        </Typography>
        <Typography variant="body2" sx={{ color: 'text.secondary' }}>
          The Docker installer (install.sh) prints it when it finishes. The
          backend also writes it to its log at each start, on a line that
          begins with
          &quot;NETMAPPER SETUP CODE:&quot;. To read it on the server, run{' '}
          <Box
            component="code"
            sx={{ typography: 'mono', color: 'text.primary', wordBreak: 'break-word' }}
          >
            docker compose logs backend | grep &quot;SETUP CODE&quot;
          </Box>
          . The code works once, and a backend restart makes a new one.{' '}
          <Link
            href={WELCOME_GUIDE_LINKS.setupCode.url}
            target="_blank"
            rel="noopener noreferrer"
            underline="always"
          >
            {WELCOME_GUIDE_LINKS.setupCode.label}
          </Link>
        </Typography>
      </Box>

      <Box component="form" onSubmit={handleBootstrapSubmit} noValidate>
        <TextField
          label="Setup code"
          value={setupCode}
          onChange={(e) => setSetupCode(e.target.value)}
          fullWidth
          required
          autoFocus
          autoComplete="off"
          sx={{ mb: 2 }}
          slotProps={{
            htmlInput: {
              'aria-label': 'Setup code',
              'data-testid': 'bootstrap-setup-code',
              maxLength: 128,
              spellCheck: false,
            }
          }}
        />
        <TextField
          label="Admin username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          fullWidth
          required
          autoComplete="username"
          sx={{ mb: 2 }}
          slotProps={{
            htmlInput: {
              'aria-label': 'Admin username',
              'data-testid': 'bootstrap-username',
              maxLength: 64,
            }
          }}
        />
        <TextField
          label="Password"
          type={showPassword ? 'text' : 'password'}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          fullWidth
          required
          autoComplete="new-password"
          // The backend policy on a new install: the length floor (12,
          // NETMAPPER_PASSWORD_MIN_LENGTH can raise it), upper, lower and a
          // digit (organization defaults), no common or breached password,
          // not the username. A 422 shows the exact rules that failed.
          helperText="At least 12 characters, with an uppercase letter, a lowercase letter and a digit. Not a common or leaked password, and not the username."
          sx={{ mb: 2 }}
          slotProps={{
            input: {
              endAdornment: (
                <InputAdornment position="end">
                  <Tooltip title={showPassword ? 'Hide password' : 'Show password'}>
                    <IconButton
                      onClick={() => setShowPassword((v) => !v)}
                      edge="end"
                      size="small"
                      aria-label="Toggle password visibility"
                    >
                      {showPassword ? <VisibilityOffIcon /> : <VisibilityIcon />}
                    </IconButton>
                  </Tooltip>
                </InputAdornment>
              ),
            },

            htmlInput: {
              'aria-label': 'Password',
              'data-testid': 'bootstrap-password',
            }
          }} />
        <TextField
          label="Confirm password"
          type={showPassword ? 'text' : 'password'}
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          fullWidth
          required
          autoComplete="new-password"
          sx={{ mb: 2.5 }}
          slotProps={{
            htmlInput: {
              'aria-label': 'Confirm password',
              'data-testid': 'bootstrap-confirm-password',
            }
          }}
        />

        {/* Outlined alert: a thin rule and the raised surface, not a
            filled red block. It sits next to the button it is about. */}
        {error && (
          <Alert
            severity="error"
            variant="outlined"
            sx={{ mb: 2 }}
            data-testid="bootstrap-error"
          >
            {error}
          </Alert>
        )}

        <Button
          type="submit"
          variant="contained"
          fullWidth
          size="large"
          sx={{ py: 1.2 }}
          disabled={
            submitting ||
            !setupCode.trim() ||
            !username.trim() ||
            !password ||
            !confirmPassword
          }
          startIcon={
            submitting ? <CircularProgress size={18} color="inherit" /> : null
          }
          data-testid="bootstrap-submit"
        >
          {submitting ? 'Creating administrator...' : 'Create administrator'}
        </Button>
      </Box>
    </Box>
  );

  // TOTP code entry form (second step when 2FA is enabled).
  const renderTotpStep = () => (
    <Box
      sx={{
        flex: 1,
        p: { xs: 3, md: 5 },
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
      }}
    >
      <Typography
        variant="h5"
        component="h1"
        sx={{
          fontWeight: 600,
          mb: 1
        }}>
        Two-factor authentication
      </Typography>
      <Typography
        variant="body2"
        sx={{
          color: "text.secondary",
          mb: 3
        }}>
        {useBackupCode
          ? 'Enter one of your saved backup codes.'
          : 'Open your authenticator app and enter the 6-digit code.'}
      </Typography>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}

      <Box component="form" onSubmit={handleTotpSubmit} noValidate>
        <TextField
          label={useBackupCode ? 'Backup code' : '6-digit code'}
          value={totpCode}
          onChange={(e) => setTotpCode(e.target.value.trim())}
          fullWidth
          required
          autoFocus
          autoComplete="one-time-code"
          margin="normal"
          disabled={submitting}
          placeholder={useBackupCode ? 'xxxxxxxx-xxxx' : '000000'}
          slotProps={{
            htmlInput: { maxLength: useBackupCode ? 16 : 6 }
          }}
        />
        <Button
          type="submit"
          variant="contained"
          fullWidth
          size="large"
          sx={{ mt: 2, py: 1.2 }}
          disabled={submitting || !totpCode}
        >
          {submitting ? <CircularProgress size={24} color="inherit" /> : 'Verify'}
        </Button>
      </Box>

      <Box
        sx={{
          mt: 2,
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 1
        }}>
        <Link
          component="button"
          variant="body2"
          underline="hover"
          onClick={() => {
            setUseBackupCode((v) => !v);
            setTotpCode('');
            setError(null);
          }}
        >
          {useBackupCode ? 'Use authenticator app instead' : 'Use a backup code instead'}
        </Link>
        <Link
          component="button"
          variant="body2"
          underline="hover"
          color="text.secondary"
          onClick={() => {
            // Go back to username/password step.
            setTotpToken(null);
            setTotpCode('');
            setUseBackupCode(false);
            setError(null);
          }}
        >
          Back to sign in
        </Link>
      </Box>
    </Box>
  );

  return (
    // Lock the outer container to the full viewport so the
    // Paper centres correctly. The previous version relied on implicit Box
    // sizing which left the card flushed against the left edge on some
    // browser/profile combos. `width: '100vw'` + `mx: 'auto'` belt-and-
    // suspenders centres the Paper horizontally on every viewport width.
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
        sx={[
          signInCardSx,
          {
            display: 'flex',
            flexDirection: { xs: 'column', md: 'row' },
            width: '100%',
            maxWidth: 920,
            mx: 'auto',
            minHeight: { xs: 'auto', md: 500 },
          },
        ]}
      >
        {/* Hero panel (left on md+, top on xs/sm): navy in light mode, the
            band in dark mode (signInHero.ts). Text colours are set
            explicitly, not with opacity, so each pair keeps AA contrast. */}
        <Box
          data-testid="login-hero"
          sx={[
            signInHeroSx,
            {
              flex: 1,
              p: { xs: 3, md: 5 },
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
              minHeight: { xs: 220, md: 'auto' },
            },
          ]}
        >
          <Box>
            <Box
              sx={{
                display: "flex",
                alignItems: "center",
                gap: 1.5,
                mb: 2
              }}>
              <OrgLogo
                logoUrl={orgProfile?.logo_url}
                alt={orgProfile?.name || 'NETMapper'}
                size={56}
                imgSx={{ borderRadius: 1 }}
                markSx={(theme) => ({ color: signInHeroColors(theme).mark })}
                data-testid="login-hero-logo"
              />
              <Box>
                {/* h4 is navy by default; the hero sets its own ink. */}
                <Typography
                  variant="h4"
                  sx={{
                    color: 'inherit',
                    lineHeight: 1
                  }}>
                  {orgProfile?.name || 'NETMapper'}
                </Typography>
                <Typography
                  variant="caption"
                  sx={(theme) => ({ color: signInHeroColors(theme).muted })}
                >
                  Network discovery and inventory
                </Typography>
              </Box>
            </Box>
            <Typography variant="body2" sx={{ mb: 3 }}>
              {PRODUCT_BLURB}
            </Typography>
            <Stack spacing={1.2}>
              {FEATURE_BULLETS.map((bullet) => (
                <Box
                  key={bullet}
                  sx={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: 1
                  }}>
                  <FeatureIcon
                    fontSize="small"
                    sx={(theme) => ({ mt: 0.3, color: signInHeroColors(theme).muted })}
                  />
                  <Typography variant="body2">
                    {bullet}
                  </Typography>
                </Box>
              ))}
            </Stack>
          </Box>
          <Typography
            variant="caption"
            sx={(theme) => ({ color: signInHeroColors(theme).muted, mt: 3 })}
          >
            v{APP_VERSION} - self-hosted - AGPL-3.0 -{' '}
            <a
              href={WEBSITE_URL}
              target="_blank"
              rel="noopener noreferrer"
              style={{ color: 'inherit' }}
            >
              netmapper.nx1xlab.dev
            </a>
          </Typography>
        </Box>

        {/* Render TOTP step when the backend requested 2FA.
            Render bootstrap step when the DB has no users yet.
            Otherwise render the normal username/password form. */}
        {totpToken !== null ? (
          renderTotpStep()
        ) : bootstrapMode === true ? (
          renderBootstrapStep()
        ) : bootstrapMode === null ? (
          <Box
            sx={{
              flex: 1,
              p: { xs: 3, md: 5 },
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
            data-testid="bootstrap-loading"
          >
            <CircularProgress size={28} />
          </Box>
        ) : (
          <Box
            sx={{
              flex: 1,
              p: { xs: 3, md: 5 },
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'center',
            }}
          >
            <Typography
              variant="h5"
              component="h1"
              sx={{
                fontWeight: 600,
                mb: 1
              }}>
              Welcome back
            </Typography>
            <Typography
              variant="body2"
              sx={{
                color: "text.secondary",
                mb: 3
              }}>
              Sign in with your NETMapper account.
            </Typography>

            {error && (
              <Alert severity="error" sx={{ mb: 2 }}>
                {error}
              </Alert>
            )}

            <Box component="form" onSubmit={handleSubmit} noValidate>
              <TextField
                label="Username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                fullWidth
                required
                autoFocus
                autoComplete="username"
                margin="normal"
                disabled={submitting}
              />
              <TextField
                label="Password"
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                fullWidth
                required
                autoComplete="current-password"
                margin="normal"
                disabled={submitting}
                slotProps={{
                  input: {
                    endAdornment: (
                      <InputAdornment position="end">
                        <Tooltip title={showPassword ? 'Hide password' : 'Show password'}>
                          <IconButton
                            onClick={() => setShowPassword((v) => !v)}
                            edge="end"
                            size="small"
                            aria-label={
                              showPassword ? 'Hide password' : 'Show password'
                            }
                          >
                            {showPassword ? <VisibilityOffIcon /> : <VisibilityIcon />}
                          </IconButton>
                        </Tooltip>
                      </InputAdornment>
                    ),
                  }
                }}
              />
              <Tooltip title="Sign in to NETMapper">
                <span style={{ display: 'block' }}>
                  <Button
                    type="submit"
                    variant="contained"
                    fullWidth
                    size="large"
                    sx={{ mt: 3, py: 1.2 }}
                    disabled={submitting || !username || !password}
                  >
                    {submitting ? (
                      <CircularProgress size={24} color="inherit" />
                    ) : (
                      'Sign In'
                    )}
                  </Button>
                </span>
              </Tooltip>
              {/* Self-service password recovery link */}
              <Box
                sx={{
                  mt: 1.5,
                  display: "flex",
                  justifyContent: "flex-end"
                }}>
                <Link
                  component="button"
                  variant="body2"
                  underline="hover"
                  onClick={() => {
                    if (onNavigate) {
                      onNavigate('auth/forgot-password');
                    } else {
                      window.location.hash = '#/auth/forgot-password';
                    }
                  }}
                  data-testid="forgot-password-link"
                >
                  Forgot password?
                </Link>
              </Box>
            </Box>

            <Box
              sx={{
                mt: 4,
                pt: 2,
                display: "flex",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 1,
                borderTop: 1,
                borderColor: 'divider'
              }}>
              <Typography variant="caption" sx={{
                color: "text.secondary"
              }}>
                <Link
                  href={orgProfile?.support_url || 'https://github.com/NX1X/NETMapper'}
                  target="_blank"
                  rel="noopener noreferrer"
                  underline="hover"
                  color="inherit"
                >
                  Documentation
                </Link>
                {' - '}
                <Link
                  href={supportLink}
                  underline="hover"
                  color="inherit"
                  {...(supportEmail ? {} : { target: '_blank', rel: 'noopener noreferrer' })}
                >
                  {supportText}
                </Link>
              </Typography>
              <Typography variant="caption" sx={{
                color: "text.secondary"
              }}>
                v{APP_VERSION}
              </Typography>
            </Box>

            {/* NETMapper product mark - always visible per brand rules. */}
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
              <BrandMark size={20} data-testid="powered-by-netmapper-mark" />
              <Typography variant="caption" sx={{
                color: "text.secondary"
              }}>
                Powered by NETMapper
              </Typography>
            </Box>
          </Box>
        )}
      </Paper>
    </Box>
  );
};
