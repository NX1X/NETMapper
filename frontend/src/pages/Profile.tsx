// Self-service Profile page.
//
// Hash route: #/profile
//
// Any authenticated user can edit their own profile. Backing endpoints
// are GET/PUT /me/profile (userProfileApi in services/api.ts). No admin
// gate; the admin console at Settings > Admin > Users edits other users.

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Avatar,
  Box,
  Button,
  CircularProgress,
  Divider,
  FormControl,
  Grid,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import { userProfileApi, ApiError } from '../services/api';
import { useToast } from '../hooks/useToast';
import type { UserProfile, UserProfileUpdateInput } from '../types';

const THEMES: Array<{ value: string; label: string }> = [
  { value: 'system', label: 'Match system' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
];

// Small curated locale list. Anything BCP-47-shaped is accepted by the
// backend; this list is just the UI dropdown so we don't ship 350 rows.
const LOCALES: Array<{ value: string; label: string }> = [
  { value: 'en-US', label: 'English (United States)' },
  { value: 'en-GB', label: 'English (United Kingdom)' },
  { value: 'he-IL', label: 'עברית (ישראל)' },
  { value: 'fr-FR', label: 'Français (France)' },
  { value: 'de-DE', label: 'Deutsch (Deutschland)' },
  { value: 'es-ES', label: 'Español (España)' },
  { value: 'ja-JP', label: '日本語 (日本)' },
  { value: 'zh-CN', label: '中文 (简体)' },
];

// Common timezones. Users can still type any IANA name via the free-text
// input (see the TextField below the Select).
const TIMEZONES: string[] = [
  'Asia/Jerusalem',
  'Europe/London',
  'Europe/Berlin',
  'Europe/Paris',
  'UTC',
  'America/New_York',
  'America/Los_Angeles',
  'Asia/Tokyo',
  'Asia/Shanghai',
  'Australia/Sydney',
];

interface EditableField {
  key: keyof UserProfileUpdateInput;
  label: string;
  helperText?: string;
  maxLength?: number;
}

const IDENTITY_FIELDS: EditableField[] = [
  { key: 'first_name', label: 'First name', maxLength: 64 },
  { key: 'last_name', label: 'Last name', maxLength: 64 },
  { key: 'email', label: 'Email', maxLength: 254 },
  {
    key: 'phone',
    label: 'Phone',
    helperText: 'Digits, spaces, and + - . ( )',
    maxLength: 32,
  },
  {
    key: 'avatar_url',
    label: 'Avatar URL',
    helperText: 'Must start with http:// or https://',
    maxLength: 1024,
  },
];

const ORG_FIELDS: EditableField[] = [
  { key: 'job_title', label: 'Job title', maxLength: 128 },
  { key: 'department', label: 'Department', maxLength: 128 },
  { key: 'team', label: 'Team', maxLength: 128 },
  { key: 'location', label: 'Location', maxLength: 128 },
  { key: 'employee_id', label: 'Employee ID', maxLength: 64 },
];

export const Profile: React.FC = () => {
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [form, setForm] = useState<UserProfileUpdateInput>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pushToast = useToast();

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const p = await userProfileApi.get();
      setProfile(p);
      setForm({
        email: p.email ?? '',
        first_name: p.first_name ?? '',
        last_name: p.last_name ?? '',
        avatar_url: p.avatar_url ?? '',
        job_title: p.job_title ?? '',
        phone: p.phone ?? '',
        department: p.department ?? '',
        team: p.team ?? '',
        location: p.location ?? '',
        employee_id: p.employee_id ?? '',
        timezone: p.timezone ?? '',
        locale: p.locale ?? '',
        theme: p.theme ?? '',
      });
    } catch (err: unknown) {
      const msg =
        err instanceof ApiError ? err.message : 'Could not load your profile.';
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const isDirty = useMemo(() => {
    if (!profile) return false;
    return (
      (form.email ?? '') !== (profile.email ?? '') ||
      (form.first_name ?? '') !== (profile.first_name ?? '') ||
      (form.last_name ?? '') !== (profile.last_name ?? '') ||
      (form.avatar_url ?? '') !== (profile.avatar_url ?? '') ||
      (form.job_title ?? '') !== (profile.job_title ?? '') ||
      (form.phone ?? '') !== (profile.phone ?? '') ||
      (form.department ?? '') !== (profile.department ?? '') ||
      (form.team ?? '') !== (profile.team ?? '') ||
      (form.location ?? '') !== (profile.location ?? '') ||
      (form.employee_id ?? '') !== (profile.employee_id ?? '') ||
      (form.timezone ?? '') !== (profile.timezone ?? '') ||
      (form.locale ?? '') !== (profile.locale ?? '') ||
      (form.theme ?? '') !== (profile.theme ?? '')
    );
  }, [form, profile]);

  const handleField = (key: keyof UserProfileUpdateInput, value: string) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  };

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    try {
      // Send everything the user could see, letting the backend
      // treat empty strings as clears (which it does).
      const updated = await userProfileApi.update(form);
      setProfile(updated);
      pushToast('Profile saved.', 'success');
    } catch (err: unknown) {
      let msg = 'Could not save profile.';
      if (err instanceof ApiError) {
        // Backend returns 422 { detail: { field, message } } for validation.
        const detail = (err.data as { detail?: { field?: string; message?: string } | string } | null)
          ?.detail;
        if (typeof detail === 'string') {
          msg = detail;
        } else if (detail && typeof detail === 'object' && detail.message) {
          msg = `${detail.field ?? 'field'}: ${detail.message}`;
        } else {
          msg = err.message;
        }
      } else if (err instanceof Error) {
        msg = err.message;
      }
      setError(msg);
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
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

  if (error && !profile) {
    return <Alert severity="error">{error}</Alert>;
  }

  if (!profile) {
    return null;
  }

  return (
    <Box sx={{ p: { xs: 2, sm: 3 }, maxWidth: 960, mx: 'auto' }}>
      <Typography variant="h4" component="h1" gutterBottom data-testid="profile-page-title">
        My profile
      </Typography>
      <Typography
        variant="body2"
        sx={{
          color: "text.secondary",
          mb: 3
        }}>
        Update your personal details, preferences, and how you appear to admins.
        Nothing here changes your password or role - use Settings for those.
      </Typography>
      {/* Identity card + avatar preview */}
      <Paper variant="outlined" sx={{ p: 3, mb: 3 }}>
        <Stack direction={{ xs: 'column', sm: 'row' }} spacing={3} sx={{
          alignItems: "center"
        }}>
          <Avatar
            src={form.avatar_url || undefined}
            alt={profile.display_name ?? profile.username}
            sx={{ width: 80, height: 80, fontSize: 32 }}
            data-testid="profile-avatar"
          >
            {(profile.display_name ?? profile.username).slice(0, 1).toUpperCase()}
          </Avatar>
          <Box>
            <Typography variant="h6" data-testid="profile-display-name">
              {profile.display_name ?? profile.username}
            </Typography>
            <Typography variant="body2" sx={{
              color: "text.secondary"
            }}>
              username: {profile.username}
            </Typography>
          </Box>
        </Stack>
      </Paper>
      {error && (
        <Alert severity="error" sx={{ mb: 2 }} data-testid="profile-error">
          {error}
        </Alert>
      )}
      {/* Identity */}
      <Paper variant="outlined" sx={{ p: 3, mb: 3 }}>
        <Typography variant="h6" gutterBottom>
          Identity
        </Typography>
        <Grid container spacing={2}>
          {IDENTITY_FIELDS.map((field) => (
            <Grid size={{ xs: 12, sm: 6 }} key={field.key}>
              <TextField
                label={field.label}
                value={form[field.key] ?? ''}
                onChange={(e) => handleField(field.key, e.target.value)}
                fullWidth
                helperText={field.helperText}
                data-testid={`profile-field-${field.key}`}
                slotProps={{
                  htmlInput: { maxLength: field.maxLength }
                }}
              />
            </Grid>
          ))}
        </Grid>
      </Paper>
      {/* Organisation context */}
      <Paper variant="outlined" sx={{ p: 3, mb: 3 }}>
        <Typography variant="h6" gutterBottom>
          Organisation
        </Typography>
        <Grid container spacing={2}>
          {ORG_FIELDS.map((field) => (
            <Grid size={{ xs: 12, sm: 6 }} key={field.key}>
              <TextField
                label={field.label}
                value={form[field.key] ?? ''}
                onChange={(e) => handleField(field.key, e.target.value)}
                fullWidth
                helperText={field.helperText}
                data-testid={`profile-field-${field.key}`}
                slotProps={{
                  htmlInput: { maxLength: field.maxLength }
                }}
              />
            </Grid>
          ))}
        </Grid>
      </Paper>
      {/* Preferences */}
      <Paper variant="outlined" sx={{ p: 3, mb: 3 }}>
        <Typography variant="h6" gutterBottom>
          Preferences
        </Typography>
        <Grid container spacing={2}>
          <Grid size={{ xs: 12, sm: 6 }}>
            <FormControl fullWidth>
              <InputLabel>Timezone</InputLabel>
              <Select
                label="Timezone"
                value={
                  TIMEZONES.includes(form.timezone ?? '') ? form.timezone ?? '' : ''
                }
                onChange={(e) => handleField('timezone', e.target.value)}
                data-testid="profile-field-timezone"
              >
                <MenuItem value="">(inherit from browser)</MenuItem>
                {TIMEZONES.map((tz) => (
                  <MenuItem key={tz} value={tz}>
                    {tz}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            {form.timezone !== undefined &&
              form.timezone !== '' &&
              !TIMEZONES.includes(form.timezone) && (
                <Typography
                  variant="caption"
                  sx={{
                    color: "text.secondary",
                    mt: 0.5,
                    display: 'block'
                  }}>
                  Custom IANA: <code>{form.timezone}</code>
                </Typography>
              )}
          </Grid>
          <Grid size={{ xs: 12, sm: 6 }}>
            <FormControl fullWidth>
              <InputLabel>Locale</InputLabel>
              <Select
                label="Locale"
                value={form.locale ?? ''}
                onChange={(e) => handleField('locale', e.target.value)}
                data-testid="profile-field-locale"
              >
                <MenuItem value="">(inherit from browser)</MenuItem>
                {LOCALES.map((l) => (
                  <MenuItem key={l.value} value={l.value}>
                    {l.label}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
          </Grid>
          <Grid size={{ xs: 12, sm: 6 }}>
            <FormControl fullWidth>
              <InputLabel>Theme</InputLabel>
              <Select
                label="Theme"
                value={form.theme ?? ''}
                onChange={(e) => handleField('theme', e.target.value)}
                data-testid="profile-field-theme"
              >
                <MenuItem value="">(inherit from browser)</MenuItem>
                {THEMES.map((t) => (
                  <MenuItem key={t.value} value={t.value}>
                    {t.label}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
          </Grid>
        </Grid>
      </Paper>
      <Divider sx={{ my: 2 }} />
      <Stack direction="row" spacing={2} sx={{
        justifyContent: "flex-end"
      }}>
        <Button
          variant="outlined"
          onClick={load}
          disabled={saving || !isDirty}
          data-testid="profile-cancel-btn"
        >
          Discard changes
        </Button>
        <Button
          variant="contained"
          onClick={handleSave}
          disabled={saving || !isDirty}
          data-testid="profile-save-btn"
        >
          {saving ? <CircularProgress size={20} /> : 'Save changes'}
        </Button>
      </Stack>
    </Box>
  );
};

export default Profile;
