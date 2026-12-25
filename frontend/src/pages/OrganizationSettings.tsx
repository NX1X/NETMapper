// OrganizationSettings - Settings > Organization sub-tab.
//
// Lets admins edit the org profile and management extension fields.
// PUT /organization is admin + CSRF; POST/DELETE /organization/logo likewise.
// Non-admin users see the form but every field is disabled.
//
// Branding is always expanded.
// Security / Operations / Compliance are collapsible Accordions.

import React, { useEffect, useRef, useState } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  FormControl,
  FormControlLabel,
  Grid,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  Delete as DeleteIcon,
  ExpandMore as ExpandMoreIcon,
  HelpOutlined as HelpOutlineIcon,
  UploadFile as UploadIcon,
} from '@mui/icons-material';
import { organizationApi, orgWebhookSecretApi } from '../services/api';
import { useOrganization } from '../hooks/useOrganization';
import { useToast } from '../hooks/useToast';
import type { OrganizationUpdate } from '../types';
import { RelativeDate } from '../components/RelativeDate';
import { DEFAULT_ACCENT, isUnsetAccent, resolveAccent } from '../theme';

// The picker's starting value: the stored accent, or the brand amber when
// none is set (an old saved default blue counts as none).
function pickerAccent(stored: string | null | undefined): string {
  return isUnsetAccent(stored) ? DEFAULT_ACCENT : (stored as string);
}

// Curated locale list ("more on request" note in the UI).
const LOCALES: { value: string; label: string }[] = [
  { value: 'en-US', label: 'English (US)' },
  { value: 'en-GB', label: 'English (UK)' },
  { value: 'he-IL', label: 'Hebrew (Israel)' },
  { value: 'es-ES', label: 'Spanish (Spain)' },
  { value: 'de-DE', label: 'German (Germany)' },
  { value: 'fr-FR', label: 'French (France)' },
];

const COMPLIANCE_MODES = [
  { value: 'none', label: 'None' },
  { value: 'hipaa', label: 'HIPAA' },
  { value: 'sox', label: 'SOX' },
  { value: 'pci', label: 'PCI-DSS' },
];

const DATA_EXPORT_FORMATS = [
  { value: 'json', label: 'JSON' },
  { value: 'csv', label: 'CSV' },
  { value: 'parquet', label: 'Parquet' },
];

// Max logo file size enforced client-side (backend enforces the same).
const MAX_LOGO_BYTES = 200 * 1024;

// Convert an array of strings to newline-separated text for multiline fields.
function arrToText(arr: string[] | null | undefined): string {
  if (!arr || arr.length === 0) return '';
  return arr.join('\n');
}

// Parse a multiline / comma-separated text field to a string array.
// Empty lines are ignored.
function textToArr(text: string): string[] {
  return text
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// Return the parsed array, or null when the result is empty.
// Used for list fields where null means "no restriction" vs [] meaning "block all".
function textToArrOrNull(text: string): string[] | null {
  const arr = textToArr(text);
  return arr.length > 0 ? arr : null;
}

interface OrganizationSettingsProps {
  userRole?: string;
}

const OrganizationSettingsPage: React.FC<OrganizationSettingsProps> = ({ userRole }) => {
  const { profile, loading, refresh } = useOrganization();
  const pushToast = useToast();
  const isAdmin = userRole === 'admin';

  // All timezones from the Intl API, computed once.
  const timezones: string[] = React.useMemo(() => {
    try {
      return (Intl as unknown as { supportedValuesOf?: (k: string) => string[] })
        .supportedValuesOf?.('timeZone') ?? [];
    } catch {
      return [];
    }
  }, []);

  // Form state, initialised from profile when it loads.
  const [form, setForm] = useState<OrganizationUpdate>({});
  // CIDR / tag fields held as text for the textarea; converted on save.
  const [adminAllowlistText, setAdminAllowlistText] = useState('');
  const [defaultTagsText, setDefaultTagsText] = useState('');

  // AI suggest-action toggle (separate from the main form to allow
  // instant save on toggle; avoids requiring admin to hit "Save changes" for a
  // feature-flag that should take effect immediately).
  const [aiSuggestEnabled, setAiSuggestEnabled] = useState(false);
  const [aiSuggestSaving, setAiSuggestSaving] = useState(false);

  const [saving, setSaving] = useState(false);
  const [logoUploading, setLogoUploading] = useState(false);
  const [logoError, setLogoError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // ----- Webhook secret rotation state -----
  const [rotateDialogOpen, setRotateDialogOpen] = useState(false);
  const [newWebhookSecret, setNewWebhookSecret] = useState('');
  const [rotateError, setRotateError] = useState<string | null>(null);
  const [rotating, setRotating] = useState(false);

  const [revokeDialogOpen, setRevokeDialogOpen] = useState(false);
  const [revoking, setRevoking] = useState(false);

  // Sync AI suggest-action toggle from profile when it loads.
  useEffect(() => {
    if (!profile) return;
    setAiSuggestEnabled(profile.ai_suggest_action_enabled ?? false);
  }, [profile]);

  // Sync form when profile loads for the first time.
  useEffect(() => {
    if (!profile) return;
    setForm({
      name: profile.name ?? '',
      support_email: profile.support_email ?? '',
      support_url: profile.support_url ?? '',
      address: profile.address ?? '',
      timezone: profile.timezone ?? '',
      locale: profile.locale ?? 'en-US',
      accent_color: pickerAccent(profile.accent_color),
      // Security
      password_min_length: profile.password_min_length ?? 12,
      password_require_uppercase: profile.password_require_uppercase ?? true,
      password_require_lowercase: profile.password_require_lowercase ?? true,
      password_require_digit: profile.password_require_digit ?? true,
      password_require_symbol: profile.password_require_symbol ?? false,
      // Operations
      notifications_per_hour_cap: profile.notifications_per_hour_cap ?? 0,
      outbound_email_signature_md: profile.outbound_email_signature_md ?? '',
      // Compliance
      compliance_mode: profile.compliance_mode ?? 'none',
      // Compliance fields
      legal_hold_active: profile.legal_hold_active ?? false,
      data_residency_region: profile.data_residency_region ?? '',
      audit_log_external_archive_url: profile.audit_log_external_archive_url ?? '',
      data_export_format: profile.data_export_format ?? 'json',
    });
    setAdminAllowlistText(arrToText(profile.admin_ip_allowlist));
    setDefaultTagsText(arrToText(profile.default_device_tags));
  }, [profile]);

  const handleChange = (field: keyof OrganizationUpdate) => (
    e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>
  ) => {
    setForm((prev) => ({ ...prev, [field]: e.target.value }));
  };

  const handleNumberChange = (field: keyof OrganizationUpdate) => (
    e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>
  ) => {
    const v = parseInt(e.target.value, 10);
    setForm((prev) => ({ ...prev, [field]: Number.isNaN(v) ? 0 : v }));
  };

  const handleBoolChange = (field: keyof OrganizationUpdate) => (
    _e: React.ChangeEvent<HTMLInputElement>,
    checked: boolean
  ) => {
    setForm((prev) => ({ ...prev, [field]: checked }));
  };

  // Toggle the AI suggest-action flag immediately (no "Save changes" required).
  const handleAiSuggestToggle = async (
    _e: React.ChangeEvent<HTMLInputElement>,
    checked: boolean,
  ) => {
    setAiSuggestSaving(true);
    try {
      await organizationApi.update({ ai_suggest_action_enabled: checked });
      setAiSuggestEnabled(checked);
      refresh();
      pushToast(
        checked
          ? 'AI write-action suggestions enabled.'
          : 'AI write-action suggestions disabled.',
        'success',
      );
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'Failed to update AI setting.',
        'error',
      );
    } finally {
      setAiSuggestSaving(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const payload: OrganizationUpdate = {
        ...form,
        // For list fields: send null (no restriction) when empty rather than []
        // (empty array would block all admin access for admin_ip_allowlist).
        admin_ip_allowlist: textToArrOrNull(adminAllowlistText),
        default_device_tags: textToArrOrNull(defaultTagsText),
        // Send null when these optional string fields are empty
        // so the backend treats them as unset rather than failing validation.
        data_residency_region: form.data_residency_region || null,
        audit_log_external_archive_url: form.audit_log_external_archive_url || null,
      };
      await organizationApi.update(payload);
      refresh();
      pushToast('Organization settings saved.', 'success');
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'Failed to save settings.',
        'error'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleLogoFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setLogoError(null);

    if (file.size > MAX_LOGO_BYTES) {
      setLogoError(`File too large (${Math.round(file.size / 1024)} KB). Maximum is 200 KB.`);
      e.target.value = '';
      return;
    }
    if (!['image/png', 'image/svg+xml'].includes(file.type)) {
      setLogoError('Only PNG and SVG files are accepted.');
      e.target.value = '';
      return;
    }

    setLogoUploading(true);
    try {
      await organizationApi.uploadLogo(file);
      refresh();
      pushToast('Logo uploaded successfully.', 'success');
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'Logo upload failed.',
        'error'
      );
    } finally {
      setLogoUploading(false);
      e.target.value = '';
    }
  };

  const handleClearLogo = async () => {
    try {
      await organizationApi.clearLogo();
      refresh();
      pushToast('Logo removed.', 'success');
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'Failed to remove logo.',
        'error'
      );
    }
  };

  // Perform webhook secret rotation via the existing organizationApi.update().
  const handleRotateWebhookSecret = async () => {
    if (!newWebhookSecret.trim()) {
      setRotateError('New secret is required.');
      return;
    }
    setRotating(true);
    setRotateError(null);
    try {
      await organizationApi.update({ org_webhook_secret: newWebhookSecret.trim() });
      refresh();
      setRotateDialogOpen(false);
      setNewWebhookSecret('');
      pushToast('Webhook secret rotated. Update downstream consumers within 24h.', 'success');
    } catch (err) {
      setRotateError(err instanceof Error ? err.message : 'Failed to rotate secret.');
    } finally {
      setRotating(false);
    }
  };

  // Revoke the previous (backup) webhook secret.
  const handleRevokePreviousSecret = async () => {
    setRevoking(true);
    try {
      await orgWebhookSecretApi.revokePrevious();
      refresh();
      setRevokeDialogOpen(false);
      pushToast('Previous webhook secret revoked. Old signatures will now be rejected.', 'success');
    } catch (err) {
      pushToast(
        err instanceof Error ? err.message : 'Failed to revoke previous secret.',
        'error'
      );
    } finally {
      setRevoking(false);
    }
  };

  if (loading) {
    return (
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 2,
          p: 2
        }}>
        <CircularProgress size={20} />
        <Typography variant="body2">Loading organization profile...</Typography>
      </Box>
    );
  }

  return (
    <Box>
      <Typography variant="h5" gutterBottom>
        Organization
      </Typography>
      <Typography variant="body2" gutterBottom sx={{
        color: "text.secondary"
      }}>
        White-label settings for this NETMapper deployment. Changes here affect
        the AppBar title, login screen branding, and contact information shown
        throughout the app.
      </Typography>
      {!isAdmin && (
        <Alert severity="info" sx={{ mb: 2, maxWidth: 720 }} data-testid="read-only-alert">
          Read-only - admin role required to edit.
        </Alert>
      )}
      <Stack spacing={2} sx={{ maxWidth: 720, mt: 2 }}>

        {/* ---------------------------------------------------------- */}
        {/* Branding (always expanded)                                  */}
        {/* ---------------------------------------------------------- */}
        <Accordion defaultExpanded disableGutters>
          <AccordionSummary expandIcon={<ExpandMoreIcon />}>
            <Typography variant="subtitle1" sx={{
              fontWeight: 600
            }}>Branding</Typography>
          </AccordionSummary>
          <AccordionDetails>
            <Stack spacing={3}>
              <TextField
                label="Organization name"
                value={form.name ?? ''}
                onChange={handleChange('name')}
                fullWidth
                disabled={!isAdmin}
                helperText="Shown in the AppBar and login screen instead of 'NETMapper'."
                slotProps={{
                  htmlInput: { 'data-testid': 'org-name-input' }
                }}
              />

              <Grid container spacing={2}>
                <Grid size={{ xs: 12, sm: 6 }}>
                  <TextField
                    label="Support email"
                    type="email"
                    value={form.support_email ?? ''}
                    onChange={handleChange('support_email')}
                    fullWidth
                    disabled={!isAdmin}
                    helperText="Contact email shown in Help and error screens."
                  />
                </Grid>
                <Grid size={{ xs: 12, sm: 6 }}>
                  <TextField
                    label="Support URL"
                    type="url"
                    value={form.support_url ?? ''}
                    onChange={handleChange('support_url')}
                    fullWidth
                    disabled={!isAdmin}
                    helperText="Link to your support portal or docs."
                  />
                </Grid>
              </Grid>

              <TextField
                label="Address"
                multiline
                minRows={2}
                maxRows={5}
                value={form.address ?? ''}
                onChange={handleChange('address')}
                fullWidth
                disabled={!isAdmin}
              />

              <FormControl fullWidth disabled={!isAdmin}>
                <InputLabel id="org-timezone-label">Timezone</InputLabel>
                <Select
                  labelId="org-timezone-label"
                  label="Timezone"
                  value={form.timezone ?? ''}
                  onChange={(e) => setForm((prev) => ({ ...prev, timezone: e.target.value }))}
                  inputProps={{ 'data-testid': 'org-timezone-select' }}
                >
                  <MenuItem value="">
                    <em>None (server default)</em>
                  </MenuItem>
                  {timezones.map((tz) => (
                    <MenuItem key={tz} value={tz}>
                      {tz}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>

              <FormControl fullWidth disabled={!isAdmin}>
                <InputLabel id="org-locale-label">Locale</InputLabel>
                <Select
                  labelId="org-locale-label"
                  label="Locale"
                  value={form.locale ?? 'en-US'}
                  onChange={(e) => setForm((prev) => ({ ...prev, locale: e.target.value }))}
                  inputProps={{ 'data-testid': 'org-locale-select' }}
                >
                  {LOCALES.map((l) => (
                    <MenuItem key={l.value} value={l.value}>
                      {l.label}
                    </MenuItem>
                  ))}
                </Select>
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    mt: 0.5
                  }}>
                  More locales available on request.
                </Typography>
              </FormControl>

              <Box>
                <Typography variant="body2" gutterBottom>
                  Accent colour
                </Typography>
                <Box
                  sx={{
                    display: "flex",
                    alignItems: "center",
                    gap: 2
                  }}>
                  <input
                    type="color"
                    value={form.accent_color ?? DEFAULT_ACCENT}
                    disabled={!isAdmin}
                    onChange={(e) => setForm((prev) => ({ ...prev, accent_color: e.target.value }))}
                    aria-label="Accent colour picker"
                    aria-describedby="accent-colour-help"
                    data-testid="accent-color-input"
                    style={{ width: 48, height: 40, cursor: isAdmin ? 'pointer' : 'not-allowed', border: 'none', borderRadius: 4 }}
                  />
                  <Typography variant="body2" sx={{
                    color: "text.secondary"
                  }}>
                    {form.accent_color ?? DEFAULT_ACCENT}
                  </Typography>
                </Box>
                <Typography id="accent-colour-help" variant="caption" component="p" sx={{
                  color: "text.secondary"
                }}>
                  Marks the active page and items that need attention.
                </Typography>
                {(() => {
                  // The accent must clear 3:1 on the page ground. Show the
                  // admin the colour each mode really uses when it differs.
                  const light = resolveAccent('light', form.accent_color);
                  const dark = resolveAccent('dark', form.accent_color);
                  if (!light.adjusted && !dark.adjusted) return null;
                  const parts = [
                    light.adjusted ? `${light.color} in light mode` : null,
                    dark.adjusted ? `${dark.color} in dark mode` : null,
                  ].filter(Boolean);
                  return (
                    <Typography
                      variant="caption"
                      component="p"
                      data-testid="accent-adjusted-note"
                      sx={{ color: 'text.secondary', mt: 0.5 }}
                    >
                      Adjusted for contrast: shown as {parts.join(' and ')}, so
                      it stays visible on the page background.
                    </Typography>
                  );
                })()}
              </Box>

              <Divider />

              {/* Logo management */}
              <Box>
                <Typography variant="subtitle2" gutterBottom>
                  Organization logo
                </Typography>
                <Box
                  sx={{
                    display: "flex",
                    alignItems: "center",
                    gap: 2,
                    mb: 1
                  }}>
                  {profile?.logo_url ? (
                    <img
                      src={profile.logo_url}
                      alt="Organization logo"
                      style={{ width: 48, height: 48, objectFit: 'contain', borderRadius: 4 }}
                      data-testid="org-logo-thumbnail"
                    />
                  ) : (
                    <Typography variant="body2" data-testid="org-logo-default" sx={{
                      color: "text.secondary"
                    }}>
                      NETMapper default
                    </Typography>
                  )}
                </Box>
                {logoError && (
                  <Alert severity="error" sx={{ mb: 1 }}>
                    {logoError}
                  </Alert>
                )}
                {isAdmin && (
                  <Box
                    sx={{
                      display: "flex",
                      gap: 1,
                      flexWrap: "wrap"
                    }}>
                    <Button
                      variant="outlined"
                      size="small"
                      startIcon={logoUploading ? <CircularProgress size={14} /> : <UploadIcon />}
                      disabled={logoUploading}
                      onClick={() => fileInputRef.current?.click()}
                      data-testid="upload-logo-button"
                    >
                      {logoUploading ? 'Uploading...' : 'Upload logo'}
                    </Button>
                    {profile?.logo_url && (
                      <Button
                        variant="outlined"
                        size="small"
                        color="error"
                        startIcon={<DeleteIcon />}
                        onClick={handleClearLogo}
                        data-testid="remove-logo-button"
                      >
                        Remove logo
                      </Button>
                    )}
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".png,.svg,image/png,image/svg+xml"
                      style={{ display: 'none' }}
                      onChange={handleLogoFileChange}
                      aria-label="Choose logo file"
                      data-testid="logo-file-input"
                    />
                  </Box>
                )}
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    mt: 0.5,
                    display: "block"
                  }}>
                  Accepted: PNG or SVG. Maximum 200 KB.
                </Typography>
              </Box>
            </Stack>
          </AccordionDetails>
        </Accordion>

        {/* ---------------------------------------------------------- */}
        {/* AI capabilities                                             */}
        {/* ---------------------------------------------------------- */}
        <Accordion disableGutters>
          <AccordionSummary expandIcon={<ExpandMoreIcon />} data-testid="ai-capabilities-accordion-summary">
            <Typography variant="subtitle1" sx={{
              fontWeight: 600
            }}>AI capabilities</Typography>
          </AccordionSummary>
          <AccordionDetails>
            <Stack spacing={2}>
              <Alert severity="info" data-testid="ai-suggest-info-alert">
                When enabled, the AI assistant may include{' '}
                <code>```recommendation</code> code blocks in answers. The operator
                copies the command manually; nothing is auto-executed.
              </Alert>

              <Box data-testid="ai-suggest-action-box">
                <FormControlLabel
                  control={
                    <Switch
                      checked={aiSuggestEnabled}
                      onChange={handleAiSuggestToggle}
                      disabled={!isAdmin || aiSuggestSaving}
                      data-testid="ai-suggest-action-switch"
                      slotProps={{
                        input: { 'aria-label': 'Allow AI to suggest write actions' }
                      }}
                    />
                  }
                  label="Allow AI to suggest write actions (operator copies manually)"
                />
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    display: "block"
                  }}>
                  Requires the user's AI scope to be set to{' '}
                  <code>suggest-action</code>. The backend assembles a system-prompt
                  addendum that instructs the model to wrap recommended commands in{' '}
                  <code>```recommendation</code> blocks.
                </Typography>
              </Box>
            </Stack>
          </AccordionDetails>
        </Accordion>

        {/* ---------------------------------------------------------- */}
        {/* Security                                                    */}
        {/* ---------------------------------------------------------- */}
        <Accordion disableGutters>
          <AccordionSummary expandIcon={<ExpandMoreIcon />} data-testid="security-accordion-summary">
            <Typography variant="subtitle1" sx={{
              fontWeight: 600
            }}>Security</Typography>
          </AccordionSummary>
          <AccordionDetails>
            <Stack spacing={3}>
              <TextField
                label="Minimum password length"
                type="number"
                value={form.password_min_length ?? 12}
                onChange={handleNumberChange('password_min_length')}
                fullWidth
                disabled={!isAdmin}
                helperText="Minimum 8, maximum 256 characters."
                slotProps={{
                  htmlInput: { min: 8, max: 256, 'data-testid': 'password-min-length-input' }
                }}
              />

              <Box data-testid="password-require-uppercase-switch">
                <FormControlLabel
                  control={
                    <Switch
                      checked={form.password_require_uppercase ?? true}
                      onChange={handleBoolChange('password_require_uppercase')}
                      disabled={!isAdmin}
                    />
                  }
                  label="Require uppercase letter"
                />
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    display: "block"
                  }}>
                  At least one A-Z character required in new passwords.
                </Typography>
              </Box>

              <Box data-testid="password-require-lowercase-switch">
                <FormControlLabel
                  control={
                    <Switch
                      checked={form.password_require_lowercase ?? true}
                      onChange={handleBoolChange('password_require_lowercase')}
                      disabled={!isAdmin}
                    />
                  }
                  label="Require lowercase letter"
                />
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    display: "block"
                  }}>
                  At least one a-z character required in new passwords.
                </Typography>
              </Box>

              <Box data-testid="password-require-digit-switch">
                <FormControlLabel
                  control={
                    <Switch
                      checked={form.password_require_digit ?? true}
                      onChange={handleBoolChange('password_require_digit')}
                      disabled={!isAdmin}
                    />
                  }
                  label="Require digit"
                />
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    display: "block"
                  }}>
                  At least one 0-9 character required in new passwords.
                </Typography>
              </Box>

              <Box data-testid="password-require-symbol-switch">
                <FormControlLabel
                  control={
                    <Switch
                      checked={form.password_require_symbol ?? false}
                      onChange={handleBoolChange('password_require_symbol')}
                      disabled={!isAdmin}
                    />
                  }
                  label="Require symbol"
                />
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    display: "block"
                  }}>
                  At least one special character required in new passwords.
                </Typography>
              </Box>

              {/* Password max age, password history and the session idle and
                  absolute timeouts are not shown: the backend stores them
                  but does not enforce them yet. A control that promises a
                  security setting must not appear until it works. */}

              <Box
                sx={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 1
                }}>
                <TextField
                  label="Admin IP allowlist"
                  multiline
                  minRows={3}
                  value={adminAllowlistText}
                  onChange={(e) => setAdminAllowlistText(e.target.value)}
                  fullWidth
                  disabled={!isAdmin}
                  helperText="One CIDR per line or comma-separated. Example: 10.0.0.0/8, 192.168.0.0/16. Leave empty for no restriction."
                  slotProps={{
                    htmlInput: { 'data-testid': 'admin-ip-allowlist-input' }
                  }}
                />
                <Tooltip title="When set, only requests from these CIDRs can access /admin/* routes. Requests from other IPs receive 403.">
                  <HelpOutlineIcon sx={{ mt: 2, color: 'text.secondary', cursor: 'help' }} />
                </Tooltip>
              </Box>
            </Stack>
          </AccordionDetails>
        </Accordion>

        {/* ---------------------------------------------------------- */}
        {/* Webhook Secret Rotation                                    */}
        {/* ---------------------------------------------------------- */}
        <Accordion disableGutters>
          <AccordionSummary expandIcon={<ExpandMoreIcon />} data-testid="webhook-accordion-summary">
            <Typography variant="subtitle1" sx={{
              fontWeight: 600
            }}>Webhook Secret</Typography>
          </AccordionSummary>
          <AccordionDetails>
            <Stack spacing={2}>
              <Typography variant="body2" sx={{
                color: "text.secondary"
              }}>
                A webhook signing secret enables downstream consumers to verify that
                outbound webhook deliveries originate from NETMapper (
                <code>X-NETMapper-Signature</code> header).
              </Typography>

              <Box>
                <Typography variant="body2">
                  <strong>Webhook secret configured:</strong>{' '}
                  {profile?.has_org_webhook_secret ? 'Yes' : 'No'}
                </Typography>
                {profile?.org_webhook_secret_rotated_at && (
                  <Typography variant="body2">
                    <strong>Last rotated:</strong>{' '}
                    <RelativeDate value={profile.org_webhook_secret_rotated_at} />
                  </Typography>
                )}
              </Box>

              {isAdmin && (
                <Box
                  sx={{
                    display: "flex",
                    gap: 1,
                    flexWrap: "wrap"
                  }}>
                  <Button
                    variant="contained"
                    size="small"
                    onClick={() => {
                      setNewWebhookSecret('');
                      setRotateError(null);
                      setRotateDialogOpen(true);
                    }}
                    data-testid="rotate-webhook-secret-btn"
                  >
                    Rotate now
                  </Button>
                  <Tooltip
                    title={
                      profile?.has_org_webhook_secret
                        ? 'Clear the previous (backup) secret so old-signature requests are rejected immediately.'
                        : 'No active secret - nothing to revoke.'
                    }
                  >
                    <span>
                      <Button
                        variant="outlined"
                        size="small"
                        color="error"
                        disabled={!profile?.has_org_webhook_secret}
                        onClick={() => setRevokeDialogOpen(true)}
                        data-testid="revoke-previous-secret-btn"
                      >
                        Revoke previous secret
                      </Button>
                    </span>
                  </Tooltip>
                </Box>
              )}
            </Stack>
          </AccordionDetails>
        </Accordion>

        {/* ---------------------------------------------------------- */}
        {/* Operations                                                  */}
        {/* ---------------------------------------------------------- */}
        <Accordion disableGutters>
          <AccordionSummary expandIcon={<ExpandMoreIcon />} data-testid="operations-accordion-summary">
            <Typography variant="subtitle1" sx={{
              fontWeight: 600
            }}>Operations</Typography>
          </AccordionSummary>
          <AccordionDetails>
            <Stack spacing={3}>
              {/* The discovery subnet allowlist and blocklist are not shown:
                  the backend stores them but scans do not apply them yet. */}
              <Box
                sx={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 1
                }}>
                <TextField
                  label="Notifications per hour cap"
                  type="number"
                  value={form.notifications_per_hour_cap ?? 0}
                  onChange={handleNumberChange('notifications_per_hour_cap')}
                  fullWidth
                  disabled={!isAdmin}
                  slotProps={{
                    htmlInput: { min: 0, 'data-testid': 'notifications-cap-input' }
                  }}
                />
                <Tooltip title="0 = uncapped. When set, limits the total number of alert notifications dispatched per hour across all channels.">
                  <HelpOutlineIcon sx={{ mt: 2, color: 'text.secondary', cursor: 'help' }} />
                </Tooltip>
              </Box>

              <TextField
                label="Outbound email signature"
                multiline
                rows={4}
                value={form.outbound_email_signature_md ?? ''}
                onChange={handleChange('outbound_email_signature_md')}
                fullWidth
                disabled={!isAdmin}
                helperText="Markdown. Appended to the footer of all outbound notification emails."
                slotProps={{
                  htmlInput: { 'data-testid': 'email-signature-input' }
                }}
              />

              <Box
                sx={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 1
                }}>
                <TextField
                  label="Default device tags"
                  multiline
                  minRows={2}
                  value={defaultTagsText}
                  onChange={(e) => setDefaultTagsText(e.target.value)}
                  fullWidth
                  disabled={!isAdmin}
                  helperText="One tag per line or comma-separated. Applied to newly discovered devices automatically."
                  slotProps={{
                    htmlInput: { 'data-testid': 'default-device-tags-input' }
                  }}
                />
                <Tooltip title="Tags must be 1-40 alphanumeric characters, hyphens or underscores.">
                  <HelpOutlineIcon sx={{ mt: 2, color: 'text.secondary', cursor: 'help' }} />
                </Tooltip>
              </Box>
            </Stack>
          </AccordionDetails>
        </Accordion>

        {/* ---------------------------------------------------------- */}
        {/* Compliance                                                  */}
        {/* ---------------------------------------------------------- */}
        <Accordion disableGutters>
          <AccordionSummary expandIcon={<ExpandMoreIcon />} data-testid="compliance-accordion-summary">
            <Typography variant="subtitle1" sx={{
              fontWeight: 600
            }}>Compliance</Typography>
          </AccordionSummary>
          <AccordionDetails>
            <Stack spacing={3}>
              <FormControl fullWidth disabled={!isAdmin}>
                <InputLabel id="compliance-mode-label">Compliance mode</InputLabel>
                <Select
                  labelId="compliance-mode-label"
                  label="Compliance mode"
                  value={form.compliance_mode ?? 'none'}
                  onChange={(e) => setForm((prev) => ({ ...prev, compliance_mode: e.target.value }))}
                  inputProps={{ 'data-testid': 'compliance-mode-select' }}
                >
                  {COMPLIANCE_MODES.map((m) => (
                    <MenuItem key={m.value} value={m.value}>
                      {m.label}
                    </MenuItem>
                  ))}
                </Select>
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    mt: 0.5
                  }}>
                  Enables compliance-specific audit retention and report settings.
                </Typography>
              </FormControl>

              {/* Legal hold */}
              <Box data-testid="legal-hold-box">
                <FormControlLabel
                  control={
                    <Switch
                      checked={form.legal_hold_active ?? false}
                      onChange={handleBoolChange('legal_hold_active')}
                      disabled={!isAdmin}
                    />
                  }
                  label="Legal hold active"
                />
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    display: "block"
                  }}>
                  When on, audit log retention pruning is suspended.
                </Typography>
                {form.legal_hold_active && (
                  <Alert
                    severity="warning"
                    sx={{ mt: 1 }}
                    data-testid="legal-hold-alert"
                  >
                    Legal hold is active. Audit log retention pruning is suspended.
                    Disable to resume normal retention.
                  </Alert>
                )}
              </Box>

              {/* Data residency region */}
              <Box
                sx={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 1
                }}>
                <TextField
                  label="Data residency region"
                  value={form.data_residency_region ?? ''}
                  onChange={handleChange('data_residency_region')}
                  fullWidth
                  disabled={!isAdmin}
                  placeholder="us, eu, us-east, eu-west"
                  helperText="IANA-style region tag. Examples: us, eu, us-east, eu-west."
                  slotProps={{
                    htmlInput: { 'data-testid': 'data-residency-region-input' }
                  }}
                />
                <Tooltip title="Display field only. Records the intended data residency region for compliance documentation. No data routing enforcement is applied in v1.">
                  <HelpOutlineIcon sx={{ mt: 2, color: 'text.secondary', cursor: 'help' }} />
                </Tooltip>
              </Box>

              {/* Audit log external archive URL */}
              <Box
                sx={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 1
                }}>
                <TextField
                  label="Audit log external archive URL"
                  value={form.audit_log_external_archive_url ?? ''}
                  onChange={handleChange('audit_log_external_archive_url')}
                  fullWidth
                  disabled={!isAdmin}
                  placeholder="s3://my-bucket/archives/ or https://archive.example.com/audit"
                  helperText="Accepted schemes: s3://, sftp://, https://. Maximum 500 characters."
                  slotProps={{
                    htmlInput: { 'data-testid': 'archive-url-input' }
                  }}
                />
                <Tooltip title="v1 stores this URL for reference only. Automated log-push integration is planned for a future sprint.">
                  <HelpOutlineIcon sx={{ mt: 2, color: 'text.secondary', cursor: 'help' }} />
                </Tooltip>
              </Box>

              {/* Default data export format */}
              <Box
                sx={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: 1
                }}>
                <FormControl fullWidth disabled={!isAdmin}>
                  <InputLabel id="data-export-format-label">Default data export format</InputLabel>
                  <Select
                    labelId="data-export-format-label"
                    label="Default data export format"
                    value={form.data_export_format ?? 'json'}
                    onChange={(e) => setForm((prev) => ({ ...prev, data_export_format: e.target.value }))}
                    inputProps={{ 'data-testid': 'data-export-format-select' }}
                  >
                    {DATA_EXPORT_FORMATS.map((f) => (
                      <MenuItem key={f.value} value={f.value}>
                        {f.label}
                      </MenuItem>
                    ))}
                  </Select>
                  <Typography
                    variant="caption"
                    sx={{
                      color: "text.secondary",
                      mt: 0.5
                    }}>
                    Used as the default format for audit log exports. Note: Parquet falls back to CSV in v1 - Parquet generation is not yet wired.
                  </Typography>
                </FormControl>
                <Tooltip title="Sets the preferred export format for audit log downloads. Parquet selection is stored but falls back to CSV until the Parquet export pipeline is implemented.">
                  <HelpOutlineIcon sx={{ mt: 2, color: 'text.secondary', cursor: 'help' }} />
                </Tooltip>
              </Box>
            </Stack>
          </AccordionDetails>
        </Accordion>

        {/* Save button */}
        {isAdmin && (
          <Box>
            <Button
              variant="contained"
              onClick={handleSave}
              disabled={saving}
              data-testid="save-org-settings"
            >
              {saving ? <CircularProgress size={20} color="inherit" /> : 'Save changes'}
            </Button>
          </Box>
        )}
      </Stack>
      {/* Rotate webhook secret dialog */}
      <Dialog
        open={rotateDialogOpen}
        onClose={() => { if (!rotating) setRotateDialogOpen(false); }}
        maxWidth="xs"
        fullWidth
        data-testid="rotate-webhook-dialog"
      >
        <DialogTitle>Rotate webhook secret</DialogTitle>
        <DialogContent>
          {rotateError && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {rotateError}
            </Alert>
          )}
          <Typography
            variant="body2"
            sx={{
              color: "text.secondary",
              mb: 2
            }}>
            This will replace the active secret. Downstream consumers must update their
            secret within 24 h - the old secret remains valid until you revoke it.
          </Typography>
          <TextField
            label="New secret"
            type="password"
            autoComplete="new-password"
            fullWidth
            value={newWebhookSecret}
            onChange={(e) => setNewWebhookSecret(e.target.value)}
            disabled={rotating}
            slotProps={{
              htmlInput: { 'data-testid': 'new-webhook-secret-input' }
            }}
          />
        </DialogContent>
        <DialogActions>
          <Button
            onClick={() => setRotateDialogOpen(false)}
            disabled={rotating}
          >
            Cancel
          </Button>
          <Button
            variant="contained"
            onClick={handleRotateWebhookSecret}
            disabled={rotating}
            data-testid="confirm-rotate-btn"
          >
            {rotating ? <CircularProgress size={18} color="inherit" /> : 'Rotate'}
          </Button>
        </DialogActions>
      </Dialog>
      {/* Revoke previous webhook secret dialog */}
      <Dialog
        open={revokeDialogOpen}
        onClose={() => { if (!revoking) setRevokeDialogOpen(false); }}
        maxWidth="xs"
        fullWidth
        data-testid="revoke-webhook-dialog"
      >
        <DialogTitle>Revoke previous webhook secret</DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{
            color: "text.secondary"
          }}>
            Downstream consumers using the old secret will start being rejected
            immediately. This action cannot be undone.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button
            onClick={() => setRevokeDialogOpen(false)}
            disabled={revoking}
          >
            Cancel
          </Button>
          <Button
            variant="contained"
            color="error"
            onClick={handleRevokePreviousSecret}
            disabled={revoking}
            data-testid="confirm-revoke-btn"
          >
            {revoking ? <CircularProgress size={18} color="inherit" /> : 'Revoke'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default OrganizationSettingsPage;
