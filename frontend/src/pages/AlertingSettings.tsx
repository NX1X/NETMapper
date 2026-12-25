// Alerting Settings Page: manage Notification Channels and Alert Rules
// Features:
//   - Pre-built alert rule templates dialog
//   - Channel <-> rule association UI (chips + "Used by N rules" counts)
//   - Per-rule throttling field
//   - Quiet hours per channel (both-or-neither, cross-midnight OK)
//   - HMAC webhook signing hint (already present, verified)
//   - Edit Channel dialog (PATCH /notification-channels/{id})

import React, { useState } from 'react';
import {
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  InputAdornment,
  ListItemText,
  MenuItem,
  OutlinedInput,
  Paper,
  Popover,
  Select,
  type SelectChangeEvent,
  Snackbar,
  Stack,
  TextField,
  Typography,
  Alert,
  Tooltip,
  Checkbox,
  FormControl,
  FormControlLabel,
  InputLabel,
  List,
  ListItem,
  CircularProgress,
} from '@mui/material';
import {
  Add as AddIcon,
  Delete as DeleteIcon,
  Edit as EditIcon,
  Refresh as RefreshIcon,
  CheckCircle as ActiveIcon,
  Cancel as InactiveIcon,
  Send as SendIcon,
  Visibility as VisibilityIcon,
  VisibilityOff as VisibilityOffIcon,
  BugReport as TestFireIcon,
  AutoAwesome as TemplateIcon,
  WarningAmber as WarningIcon,
} from '@mui/icons-material';
import { DataGrid, type GridColDef } from '@mui/x-data-grid';
import { notificationChannelApi, alertRuleApi } from '../services/api';
import { usePolling } from '../hooks/usePolling';
import { usePermissions } from '../hooks/usePermissions';
import { EmptyState } from '../components/EmptyState';
import type {
  NotificationChannel,
  NotificationChannelInput,
  AlertRule,
  AlertRuleInput,
  AlertRuleTemplate,
} from '../types';
import { ALERT_SEVERITIES, NOTIFICATION_CHANNEL_TYPES } from '../types';
import { formatDistanceToNow } from 'date-fns';
import { AlertRuleDryRunDialog } from '../components/AlertRuleDryRunDialog';
import { FeatureHint } from '../components/FeatureHint';
import {
  SUPPORTED_ALERT_RULE_TYPES,
  UNSUPPORTED_RULE_NOTE,
  alertTypeLabel,
  canonicalAlertType,
  isRuleSupported,
} from './alertRuleTypes';
import {
  buildEmailChannelConfig,
  emailFieldsFromConfig,
  recipientsError,
  type EmailChannelFields,
} from '../utils/emailChannel';

// ---------------------------------------------------------------------------
// Severity colour map (task 9)
// ---------------------------------------------------------------------------
// eslint-disable-next-line react-refresh/only-export-components
export const SEVERITY_COLORS: Record<
  string,
  'default' | 'info' | 'warning' | 'error'
> = {
  info: 'info',
  warning: 'warning',
  critical: 'error',
  error: 'error',
};

/** Derive a severity colour from an alert_type string when no severity field exists. */
const alertTypeSeverity = (alertType: string): 'default' | 'info' | 'warning' | 'error' => {
  const t = alertType.toLowerCase();
  if (t.includes('fail') || t.includes('critical') || t.includes('error')) return 'error';
  if (t.includes('offline') || t.includes('warning') || t.includes('warn')) return 'warning';
  if (t.includes('info') || t.includes('new') || t.includes('online')) return 'info';
  return 'default';
};

// ---------------------------------------------------------------------------
// Per-channel-type config form (task 8)
// ---------------------------------------------------------------------------

// Email channel fields use the canonical key set shared with the
// first-run wizard (utils/emailChannel).
type EmailConfig = EmailChannelFields;
interface WebhookUrlConfig {
  webhook_url: string;
}
interface TelegramConfig {
  bot_token: string;
  chat_id: string;
}
interface WebhookConfig {
  url: string;
  hmac_secret: string;
}

type ChannelConfigState =
  | { type: 'email'; fields: EmailConfig }
  | { type: 'slack'; fields: WebhookUrlConfig }
  | { type: 'teams'; fields: WebhookUrlConfig }
  | { type: 'telegram'; fields: TelegramConfig }
  | { type: 'webhook'; fields: WebhookConfig };

const defaultConfigForType = (type: string): ChannelConfigState => {
  switch (type) {
    case 'email':
      return {
        type: 'email',
        fields: {
          smtp_host: '',
          smtp_port: 587,
          smtp_from: '',
          to: '',
          use_tls: true,
          username: '',
          password: '',
        },
      };
    case 'slack':
      return { type: 'slack', fields: { webhook_url: '' } };
    case 'teams':
      return { type: 'teams', fields: { webhook_url: '' } };
    case 'telegram':
      return { type: 'telegram', fields: { bot_token: '', chat_id: '' } };
    case 'webhook':
    default:
      return { type: 'webhook', fields: { url: '', hmac_secret: '' } };
  }
};

/** Assemble the typed form fields back into the config JSON object the backend expects. */
const configFromState = (state: ChannelConfigState): Record<string, unknown> => {
  switch (state.type) {
    case 'email':
      return buildEmailChannelConfig(state.fields);
    case 'slack':
    case 'teams':
      return { webhook_url: state.fields.webhook_url };
    case 'telegram': {
      const f = state.fields;
      return { bot_token: f.bot_token, chat_id: f.chat_id };
    }
    case 'webhook': {
      const f = state.fields;
      const obj: Record<string, unknown> = { url: f.url };
      if (f.hmac_secret) obj.hmac_secret = f.hmac_secret;
      return obj;
    }
  }
};

// ---------------------------------------------------------------------------
// Typed config form component
// ---------------------------------------------------------------------------

interface ChannelConfigFormProps {
  state: ChannelConfigState;
  onChange: (next: ChannelConfigState) => void;
  errors: Record<string, string>;
}

// Quiet hours fields rendered inside the channel add/edit dialog.
interface QuietHoursFieldsProps {
  start: string;
  end: string;
  onStart: (v: string) => void;
  onEnd: (v: string) => void;
  error: string | undefined;
}

const QuietHoursFields: React.FC<QuietHoursFieldsProps> = ({
  start, end, onStart, onEnd, error,
}) => (
  <Box>
    <Typography variant="body2" color="textSecondary" sx={{
      mb: 1
    }}>
      Quiet hours (optional)
    </Typography>
    <Box
      sx={{
        display: "flex",
        gap: 2
      }}>
      <TextField
        label="Start (HH:MM)"
        placeholder="22:00"
        value={start}
        onChange={(e) => onStart(e.target.value)}
        helperText="24-hour time"
        size="small"
        sx={{ flex: 1 }}
        slotProps={{
          htmlInput: { pattern: '^([01]\\d|2[0-3]):[0-5]\\d$' }
        }}
      />
      <TextField
        label="End (HH:MM)"
        placeholder="08:00"
        value={end}
        onChange={(e) => onEnd(e.target.value)}
        helperText="24-hour time"
        size="small"
        sx={{ flex: 1 }}
        slotProps={{
          htmlInput: { pattern: '^([01]\\d|2[0-3]):[0-5]\\d$' }
        }}
      />
    </Box>
    {error && (
      <Typography
        variant="caption"
        color="error"
        sx={{
          mt: 0.5,
          display: "block"
        }}>
        {error}
      </Typography>
    )}
    <Typography
      variant="caption"
      color="textSecondary"
      sx={{
        display: "block",
        mt: 0.5
      }}>
      Notifications via this channel are skipped between these server-local times.
      Cross-midnight ranges supported (e.g. 22:00-08:00). Both must be set or both left blank.
    </Typography>
  </Box>
);

const ChannelConfigForm: React.FC<ChannelConfigFormProps> = ({ state, onChange, errors }) => {
  const [showPassword, setShowPassword] = useState(false);
  const [showSecret, setShowSecret] = useState(false);

  const setField = <K extends string>(key: K, value: unknown) => {
    onChange({ ...state, fields: { ...state.fields, [key]: value } } as ChannelConfigState);
  };

  if (state.type === 'email') {
    const f = state.fields;
    return (
      <>
        <TextField
          fullWidth
          label="SMTP Host"
          value={f.smtp_host}
          onChange={(e) => setField('smtp_host', e.target.value)}
          error={!!errors.smtp_host}
          helperText={errors.smtp_host}
          required
        />
        <TextField
          fullWidth
          label="SMTP Port"
          type="number"
          value={f.smtp_port}
          onChange={(e) => setField('smtp_port', Number(e.target.value))}
          error={!!errors.smtp_port}
          helperText={errors.smtp_port}
          required
          slotProps={{
            htmlInput: { min: 1, max: 65535 }
          }}
        />
        <TextField
          fullWidth
          label="From Address"
          value={f.smtp_from}
          onChange={(e) => setField('smtp_from', e.target.value)}
          error={!!errors.smtp_from}
          helperText={errors.smtp_from}
          required
        />
        <TextField
          fullWidth
          label="Recipients"
          placeholder="ops@example.com, noc@example.com"
          value={f.to}
          onChange={(e) => setField('to', e.target.value)}
          error={!!errors.to}
          helperText={errors.to ?? 'Separate addresses with commas'}
          required
        />
        <FormControlLabel
          control={
            <Checkbox
              checked={f.use_tls}
              onChange={(e) => setField('use_tls', e.target.checked)}
            />
          }
          label="Use TLS"
        />
        <TextField
          fullWidth
          label="Username (optional)"
          value={f.username}
          onChange={(e) => setField('username', e.target.value)}
        />
        <TextField
          fullWidth
          label="Password (optional)"
          type={showPassword ? 'text' : 'password'}
          value={f.password}
          onChange={(e) => setField('password', e.target.value)}
          autoComplete="new-password"
          slotProps={{
            input: {
              endAdornment: (
                <InputAdornment position="end">
                  <IconButton onClick={() => setShowPassword((v) => !v)} size="small">
                    {showPassword ? <VisibilityOffIcon /> : <VisibilityIcon />}
                  </IconButton>
                </InputAdornment>
              ),
            }
          }}
        />
      </>
    );
  }

  if (state.type === 'slack') {
    const f = state.fields;
    return (
      <TextField
        fullWidth
        label="Webhook URL"
        value={f.webhook_url}
        onChange={(e) => setField('webhook_url', e.target.value)}
        placeholder="https://hooks.slack.com/services/..."
        error={!!errors.webhook_url}
        helperText={errors.webhook_url}
        required
      />
    );
  }

  if (state.type === 'teams') {
    const f = state.fields;
    return (
      <TextField
        fullWidth
        label="Webhook URL"
        value={f.webhook_url}
        onChange={(e) => setField('webhook_url', e.target.value)}
        placeholder="https://outlook.office.com/webhook/..."
        error={!!errors.webhook_url}
        helperText={errors.webhook_url}
        required
      />
    );
  }

  if (state.type === 'telegram') {
    const f = state.fields;
    return (
      <>
        <TextField
          fullWidth
          label="Bot Token"
          type={showPassword ? 'text' : 'password'}
          value={f.bot_token}
          onChange={(e) => setField('bot_token', e.target.value)}
          error={!!errors.bot_token}
          helperText={errors.bot_token}
          required
          autoComplete="new-password"
          slotProps={{
            input: {
              endAdornment: (
                <InputAdornment position="end">
                  <IconButton onClick={() => setShowPassword((v) => !v)} size="small">
                    {showPassword ? <VisibilityOffIcon /> : <VisibilityIcon />}
                  </IconButton>
                </InputAdornment>
              ),
            }
          }}
        />
        <TextField
          fullWidth
          label="Chat ID"
          value={f.chat_id}
          onChange={(e) => setField('chat_id', e.target.value)}
          error={!!errors.chat_id}
          helperText={
            errors.chat_id ||
            'Use @username for a channel, -1001234... for a group, or a numeric user id'
          }
          required
        />
      </>
    );
  }

  // webhook
  const f = state.fields as WebhookConfig;
  return (
    <>
      <TextField
        fullWidth
        label="URL"
        value={f.url}
        onChange={(e) => setField('url', e.target.value)}
        error={!!errors.url}
        helperText={errors.url}
        required
      />
      <TextField
        fullWidth
        label="HMAC Secret (optional)"
        type={showSecret ? 'text' : 'password'}
        value={f.hmac_secret}
        onChange={(e) => setField('hmac_secret', e.target.value)}
        helperText={
          'Optional shared secret. If set, outbound webhooks include ' +
          '`X-NETMapper-Signature: sha256=...` for downstream verification.'
        }
        autoComplete="new-password"
        slotProps={{
          input: {
            endAdornment: (
              <InputAdornment position="end">
                <IconButton onClick={() => setShowSecret((v) => !v)} size="small">
                  {showSecret ? <VisibilityOffIcon /> : <VisibilityIcon />}
                </IconButton>
              </InputAdornment>
            ),
          }
        }}
      />
    </>
  );
};

// ---------------------------------------------------------------------------
// Validate channel config fields (returns error map)
// ---------------------------------------------------------------------------

const validateChannelConfig = (
  state: ChannelConfigState
): Record<string, string> => {
  const errors: Record<string, string> = {};
  if (state.type === 'email') {
    if (!state.fields.smtp_host.trim()) errors.smtp_host = 'SMTP host is required';
    if (!state.fields.smtp_from.trim()) errors.smtp_from = 'From address is required';
    if (!state.fields.smtp_port) errors.smtp_port = 'SMTP port is required';
    const toError = recipientsError(state.fields.to);
    if (toError) errors.to = toError;
  }
  if (state.type === 'slack' || state.type === 'teams') {
    if (!state.fields.webhook_url.trim()) errors.webhook_url = 'Webhook URL is required';
  }
  if (state.type === 'telegram') {
    if (!state.fields.bot_token.trim()) errors.bot_token = 'Bot token is required';
    if (!state.fields.chat_id.trim()) errors.chat_id = 'Chat ID is required';
  }
  if (state.type === 'webhook') {
    if (!state.fields.url.trim()) errors.url = 'URL is required';
  }
  return errors;
};

/** Validate HH:MM format. Returns true if the string is a valid 24-hour time. */
const isValidHHMM = (val: string): boolean =>
  /^([01]\d|2[0-3]):[0-5]\d$/.test(val);

// ---------------------------------------------------------------------------
// Misc helpers
// ---------------------------------------------------------------------------

const emptyChannel: NotificationChannelInput = {
  name: '',
  type: 'email',
  config: {},
  is_active: true,
};

const emptyRule: AlertRuleInput = {
  name: '',
  alert_type: '',
  notification_channel_ids: [],
  severity: 'info',
  description: null,
  is_active: true,
  conditions: null,
};

type SnackbarState = {
  open: boolean;
  message: string;
  severity: 'success' | 'error' | 'warning' | 'info';
};

const SNACKBAR_CLOSED: SnackbarState = {
  open: false,
  message: '',
  severity: 'info',
};

const parseJsonField = (
  raw: string
): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } => {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: {} };
  try {
    const parsed = JSON.parse(trimmed);
    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      Array.isArray(parsed)
    ) {
      return { ok: false, error: 'Must be a JSON object' };
    }
    return { ok: true, value: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, error: 'Invalid JSON' };
  }
};

// ---------------------------------------------------------------------------
// Template dialog
// ---------------------------------------------------------------------------

interface TemplateDialogProps {
  open: boolean;
  onClose: () => void;
  templates: AlertRuleTemplate[];
  loading: boolean;
  onSelect: (tpl: AlertRuleTemplate) => void;
}

const TemplateDialog: React.FC<TemplateDialogProps> = ({
  open, onClose, templates, loading, onSelect,
}) => (
  <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
    <DialogTitle>Use a template</DialogTitle>
    <DialogContent>
      {loading && (
        <Box
          sx={{
            display: "flex",
            justifyContent: "center",
            py: 4
          }}>
          <CircularProgress size={32} />
        </Box>
      )}
      {!loading && templates.length === 0 && (
        <Typography color="textSecondary">No templates available.</Typography>
      )}
      {!loading && templates.length > 0 && (
        <List disablePadding>
          {templates.filter((tpl) => tpl.supported !== false).map((tpl) => (
            <ListItem
              key={tpl.rule_type}
              disablePadding
              sx={{
                border: '1px solid',
                borderColor: 'divider',
                borderRadius: 1,
                mb: 1,
                px: 2,
                py: 1,
                cursor: 'pointer',
                '&:hover': { bgcolor: 'action.hover' },
              }}
              onClick={() => { onSelect(tpl); onClose(); }}
            >
              <Box sx={{
                width: "100%"
              }}>
                <Box
                  sx={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 1
                  }}>
                  <Typography variant="body2" sx={{
                    fontWeight: "medium"
                  }}>
                    {tpl.name}
                  </Typography>
                  <Chip
                    size="small"
                    label={tpl.severity}
                    color={SEVERITY_COLORS[tpl.severity] ?? 'default'}
                  />
                </Box>
                {tpl.description && (
                  <Typography
                    variant="caption"
                    color="textSecondary"
                    sx={{
                      display: "block",
                      mt: 0.5
                    }}>
                    {tpl.description}
                  </Typography>
                )}
              </Box>
            </ListItem>
          ))}
        </List>
      )}
    </DialogContent>
    <DialogActions>
      <Button onClick={onClose}>Cancel</Button>
    </DialogActions>
  </Dialog>
);

// ---------------------------------------------------------------------------
// Main component
// ---------------------------------------------------------------------------

export const AlertingSettings: React.FC = () => {
  // Channel changes need notifications:manage, rule changes alert_rules:write.
  // Dry run and test fire stay: the API allows them for every reader.
  const { can } = usePermissions();
  const canManageChannels = can('notifications:manage');
  const canWriteRules = can('alert_rules:write');
  const {
    data: channels,
    loading: channelsLoading,
    error: channelsError,
    refetch: refetchChannels,
  } = usePolling<NotificationChannel[]>(notificationChannelApi.getAll, {
    interval: 15000,
    enabled: true,
  });

  const {
    data: rules,
    loading: rulesLoading,
    error: rulesError,
    refetch: refetchRules,
  } = usePolling<AlertRule[]>(alertRuleApi.getAll, {
    interval: 15000,
    enabled: true,
  });

  // ----- Notification channel dialog state -----
  const [channelDialogOpen, setChannelDialogOpen] = useState(false);
  const [channelForm, setChannelForm] =
    useState<NotificationChannelInput>(emptyChannel);
  const [channelConfigState, setChannelConfigState] = useState<ChannelConfigState>(
    defaultConfigForType('email')
  );
  const [channelErrors, setChannelErrors] = useState<
    Record<string, string>
  >({});
  // Quiet hours per channel
  const [quietStart, setQuietStart] = useState('');
  const [quietEnd, setQuietEnd] = useState('');

  // ----- Edit Channel dialog state -----
  const [editChannelId, setEditChannelId] = useState<number | null>(null);
  const [editChannelDialogOpen, setEditChannelDialogOpen] = useState(false);
  const [editChannelForm, setEditChannelForm] = useState<NotificationChannelInput>(emptyChannel);
  const [editChannelConfigState, setEditChannelConfigState] = useState<ChannelConfigState>(
    defaultConfigForType('email')
  );
  const [editChannelErrors, setEditChannelErrors] = useState<Record<string, string>>({});
  const [editQuietStart, setEditQuietStart] = useState('');
  const [editQuietEnd, setEditQuietEnd] = useState('');

  // ----- Alert rule dialog state -----
  const [ruleDialogOpen, setRuleDialogOpen] = useState(false);
  const [ruleForm, setRuleForm] = useState<AlertRuleInput>(emptyRule);
  const [ruleConditionsText, setRuleConditionsText] = useState('');
  const [ruleErrors, setRuleErrors] = useState<Record<string, string>>({});
  // Throttle per rule
  const [throttleText, setThrottleText] = useState('');

  // ----- Test notification state -----
  const [testingId, setTestingId] = useState<number | null>(null);
  const [snackbar, setSnackbar] = useState<SnackbarState>(SNACKBAR_CLOSED);

  // ----- Template dialog state -----
  const [templateDialogOpen, setTemplateDialogOpen] = useState(false);
  const [templates, setTemplates] = useState<AlertRuleTemplate[]>([]);
  const [templatesLoading, setTemplatesLoading] = useState(false);

  // ----- "Used by N rules" popover -----
  const [rulesPopoverAnchor, setRulesPopoverAnchor] = useState<HTMLElement | null>(null);
  const [popoverChannelId, setPopoverChannelId] = useState<number | null>(null);

  // ----- "Test rule" confirmation -----
  const [testRuleId, setTestRuleId] = useState<number | null>(null);
  const [testRuleFiring, setTestRuleFiring] = useState(false);

  // ----- "Dry run" dialog state -----
  const [dryRunRule, setDryRunRule] = useState<{ id: number; name: string } | null>(null);

  const openChannelDialog = () => {
    setChannelForm(emptyChannel);
    setChannelConfigState(defaultConfigForType('email'));
    setChannelErrors({});
    setQuietStart('');
    setQuietEnd('');
    setChannelDialogOpen(true);
  };

  /** Open the Edit Channel dialog pre-populated from an existing channel. */
  const openEditChannelDialog = (channel: NotificationChannel) => {
    setEditChannelId(channel.id);
    setEditChannelForm({
      name: channel.name,
      type: channel.type,
      config: channel.config,
      is_active: channel.is_active,
      quiet_hours_start: channel.quiet_hours_start ?? undefined,
      quiet_hours_end: channel.quiet_hours_end ?? undefined,
    });
    // Reconstruct a ChannelConfigState from the (redacted) config.
    // Since secrets are redacted by the backend, we initialise with the
    // default state for the type - the user must re-enter secrets to change them.
    // Email has no secret besides the password, so its other fields
    // (including the recipients) are filled in from the stored config.
    const cfg: ChannelConfigState =
      channel.type === 'email'
        ? { type: 'email', fields: emailFieldsFromConfig(channel.config) }
        : defaultConfigForType(channel.type);
    setEditChannelConfigState(cfg);
    setEditChannelErrors({});
    setEditQuietStart(channel.quiet_hours_start ?? '');
    setEditQuietEnd(channel.quiet_hours_end ?? '');
    setEditChannelDialogOpen(true);
  };

  /** Submit PATCH /notification-channels/{id} with edited values. */
  const handleUpdateChannel = async () => {
    const errors: Record<string, string> = {};
    if (!editChannelForm.name.trim()) errors.name = 'Name is required';

    const configErrors = validateChannelConfig(editChannelConfigState);
    Object.assign(errors, configErrors);

    const qs = editQuietStart.trim();
    const qe = editQuietEnd.trim();
    if ((qs && !qe) || (!qs && qe)) {
      errors.quiet_hours = 'Both start and end must be set, or both left blank';
    } else if (qs && qe) {
      if (!isValidHHMM(qs)) errors.quiet_hours = 'Start must be HH:MM (24-hour)';
      else if (!isValidHHMM(qe)) errors.quiet_hours = 'End must be HH:MM (24-hour)';
    }

    setEditChannelErrors(errors);
    if (Object.keys(errors).length > 0) return;

    if (editChannelId === null) return;

    const config = configFromState(editChannelConfigState);

    try {
      await notificationChannelApi.update(editChannelId, {
        name: editChannelForm.name,
        type: editChannelForm.type,
        config,
        is_active: editChannelForm.is_active,
        quiet_hours_start: qs || null,
        quiet_hours_end: qe || null,
      });
      setEditChannelDialogOpen(false);
      setEditChannelId(null);
      refetchChannels();
      setSnackbar({ open: true, message: 'Channel updated successfully.', severity: 'success' });
    } catch (err) {
      setEditChannelErrors({
        submit: err instanceof Error ? err.message : 'Failed to update channel',
      });
    }
  };

  const openRuleDialog = () => {
    setRuleForm(emptyRule);
    setRuleConditionsText('');
    setRuleErrors({});
    setThrottleText('');
    setRuleDialogOpen(true);
  };

  /** Open the template picker, lazily fetching templates once. */
  const openTemplateDialog = async () => {
    setTemplateDialogOpen(true);
    if (templates.length === 0) {
      setTemplatesLoading(true);
      try {
        const tpls = await alertRuleApi.listTemplates();
        setTemplates(tpls);
      } catch {
        setSnackbar({ open: true, message: 'Failed to load templates', severity: 'error' });
      } finally {
        setTemplatesLoading(false);
      }
    }
  };

  /** Pre-fill the Add Rule form from a template. */
  const handleSelectTemplate = (tpl: AlertRuleTemplate) => {
    setRuleForm({
      ...emptyRule,
      name: tpl.name,
      alert_type: canonicalAlertType(tpl.rule_type) ?? tpl.rule_type,
      severity: tpl.severity,
      conditions: null,
    });
    setRuleConditionsText(tpl.condition_default && tpl.condition_default !== '{}' ? tpl.condition_default : '');
    setRuleErrors({});
    setThrottleText('');
    setRuleDialogOpen(true);
  };

  /** When type changes, switch form fields and clear irrelevant values. */
  const handleChannelTypeChange = (newType: string) => {
    setChannelForm({ ...channelForm, type: newType });
    setChannelConfigState(defaultConfigForType(newType));
    setChannelErrors((prev) => {
      const next: Record<string, string> = {};
      if (prev.name) next.name = prev.name;
      if (prev.submit) next.submit = prev.submit;
      return next;
    });
  };

  const handleCreateChannel = async () => {
    const errors: Record<string, string> = {};
    if (!channelForm.name.trim()) errors.name = 'Name is required';
    if (!channelForm.type.trim()) errors.type = 'Type is required';

    const configErrors = validateChannelConfig(channelConfigState);
    Object.assign(errors, configErrors);

    // Quiet hours validation: both present or both absent
    const qs = quietStart.trim();
    const qe = quietEnd.trim();
    if ((qs && !qe) || (!qs && qe)) {
      errors.quiet_hours = 'Both start and end must be set, or both left blank';
    } else if (qs && qe) {
      if (!isValidHHMM(qs)) errors.quiet_hours = 'Start must be HH:MM (24-hour)';
      else if (!isValidHHMM(qe)) errors.quiet_hours = 'End must be HH:MM (24-hour)';
    }

    setChannelErrors(errors);
    if (Object.keys(errors).length > 0) return;

    const config = configFromState(channelConfigState);

    try {
      await notificationChannelApi.create({
        ...channelForm,
        config,
        quiet_hours_start: qs || null,
        quiet_hours_end: qe || null,
      });
      setChannelDialogOpen(false);
      refetchChannels();
    } catch (err) {
      setChannelErrors({
        submit:
          err instanceof Error ? err.message : 'Failed to create channel',
      });
    }
  };

  const handleDeleteChannel = async (id: number) => {
    if (confirm('Delete this notification channel?')) {
      try {
        await notificationChannelApi.delete(id);
        refetchChannels();
      } catch (err) {
        alert(
          'Failed to delete channel: ' +
            (err instanceof Error ? err.message : 'Unknown error')
        );
      }
    }
  };

  const handleTestChannel = async (id: number, channelType: string) => {
    setTestingId(id);
    try {
      const result = await notificationChannelApi.test(id);
      if (result.delivered) {
        setSnackbar({
          open: true,
          message: `Test notification delivered via ${channelType}.`,
          severity: 'success',
        });
      } else {
        setSnackbar({
          open: true,
          message: 'Channel returned a non-2xx response; check the channel config.',
          severity: 'warning',
        });
      }
    } catch (err) {
      setSnackbar({
        open: true,
        message: `Test failed: ${err instanceof Error ? err.message : 'Unknown error'}`,
        severity: 'error',
      });
    } finally {
      setTestingId(null);
    }
  };

  const handleCreateRule = async () => {
    const errors: Record<string, string> = {};
    if (!ruleForm.name.trim()) errors.name = 'Name is required';
    if (!ruleForm.alert_type.trim())
      errors.alert_type = 'Alert type is required';

    let conditions: Record<string, unknown> | null = null;
    if (ruleConditionsText.trim()) {
      const parsed = parseJsonField(ruleConditionsText);
      if (!parsed.ok) {
        errors.conditions = parsed.error;
      } else {
        conditions = parsed.value;
      }
    }

    // Throttle validation
    let throttlePerMinute: number | null = null;
    if (throttleText.trim()) {
      const n = Number(throttleText.trim());
      if (!Number.isInteger(n) || n < 1) {
        errors.throttle_per_minute = 'Must be an integer >= 1';
      } else {
        throttlePerMinute = n;
      }
    }

    setRuleErrors(errors);
    if (Object.keys(errors).length > 0) return;

    try {
      await alertRuleApi.create({
        ...ruleForm,
        description: ruleForm.description?.trim() || null,
        conditions,
        throttle_per_minute: throttlePerMinute,
      });
      setRuleDialogOpen(false);
      refetchRules();
    } catch (err) {
      setRuleErrors({
        submit: err instanceof Error ? err.message : 'Failed to create rule',
      });
    }
  };

  const handleDeleteRule = async (id: number) => {
    if (confirm('Delete this alert rule?')) {
      try {
        await alertRuleApi.delete(id);
        refetchRules();
      } catch (err) {
        alert(
          'Failed to delete rule: ' +
            (err instanceof Error ? err.message : 'Unknown error')
        );
      }
    }
  };

  /** Fire the test-rule action. */
  const handleTestRuleFire = async (ruleId: number) => {
    setTestRuleFiring(true);
    try {
      await alertRuleApi.triggerTest(ruleId);
      setSnackbar({ open: true, message: 'Test alert fired for this rule.', severity: 'success' });
    } catch (err) {
      const status = (err as { status?: number }).status;
      if (status === 404) {
        setSnackbar({
          open: true,
          message: 'Backend not ready for this action (endpoint not yet implemented).',
          severity: 'warning',
        });
      } else {
        setSnackbar({
          open: true,
          message: `Test fire failed: ${err instanceof Error ? err.message : 'Unknown error'}`,
          severity: 'error',
        });
      }
    } finally {
      setTestRuleFiring(false);
      setTestRuleId(null);
    }
  };

  const channelName = (id: number): string => {
    const ch = channels?.find((c) => c.id === id);
    return ch ? ch.name : `Channel #${id}`;
  };

  /** How many rules reference a given channel id. */
  // Rules whose type the backend cannot fire (older rows with odd types).
  const unsupportedRules = (rules || []).filter((r) => !isRuleSupported(r));

  const rulesUsingChannel = (channelId: number): AlertRule[] =>
    (rules || []).filter((r) => r.notification_channel_ids.includes(channelId));

  const allChannelColumns: GridColDef<NotificationChannel>[] = [
    {
      field: 'is_active',
      headerName: 'Status',
      width: 90,
      renderCell: (params) => (
        <Chip
          icon={params.value ? <ActiveIcon /> : <InactiveIcon />}
          label={params.value ? 'Active' : 'Inactive'}
          color={params.value ? 'success' : 'default'}
          size="small"
        />
      ),
    },
    { field: 'name', headerName: 'Name', width: 180, filterable: true },
    { field: 'type', headerName: 'Type', width: 110, filterable: true },
    {
      // Quiet hours chip
      field: 'quiet_hours_start',
      headerName: 'Quiet Hours',
      width: 160,
      sortable: false,
      renderCell: (params) => {
        const qs: string | null = params.value;
        const qe: string | null = params.row.quiet_hours_end;
        if (!qs || !qe) return <Typography color="textSecondary" variant="caption">-</Typography>;
        return (
          <Tooltip title="Notifications are suppressed in this window">
            <Chip size="small" label={`quiet ${qs}-${qe}`} />
          </Tooltip>
        );
      },
    },
    {
      // "Used by N rules" count
      field: 'id',
      headerName: 'Used by',
      width: 120,
      sortable: false,
      renderCell: (params) => {
        const used = rulesUsingChannel(params.value as number);
        if (used.length === 0) {
          return <Typography variant="caption" color="textSecondary">0 rules</Typography>;
        }
        return (
          <Tooltip title="Click to see which rules use this channel">
            <Chip
              size="small"
              label={`${used.length} rule${used.length > 1 ? 's' : ''}`}
              color="primary"
              variant="outlined"
              onClick={(e) => {
                setPopoverChannelId(params.value as number);
                setRulesPopoverAnchor(e.currentTarget);
              }}
            />
          </Tooltip>
        );
      },
    },
    {
      field: 'created_at',
      headerName: 'Created',
      width: 160,
      renderCell: (params) => {
        try {
          return formatDistanceToNow(new Date(params.value), {
            addSuffix: true,
          });
        } catch {
          return params.value;
        }
      },
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 260,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Box
          sx={{
            display: "flex",
            gap: 1,
            alignItems: "center"
          }}>
          <Tooltip title="Send a test notification via this channel">
            <span>
              <Button
                variant="outlined"
                size="small"
                startIcon={<SendIcon />}
                disabled={testingId !== null}
                onClick={() => handleTestChannel(params.row.id, params.row.type)}
              >
                {testingId === params.row.id ? 'Sending...' : 'Send test'}
              </Button>
            </span>
          </Tooltip>
          {/* Edit channel button */}
          <Tooltip title="Edit channel">
            <IconButton
              color="primary"
              size="small"
              onClick={() => openEditChannelDialog(params.row)}
              aria-label={`Edit channel ${params.row.name}`}
            >
              <EditIcon />
            </IconButton>
          </Tooltip>
          <Tooltip title="Delete channel">
            <IconButton
              color="error"
              size="small"
              onClick={() => handleDeleteChannel(params.row.id)}
            >
              <DeleteIcon />
            </IconButton>
          </Tooltip>
        </Box>
      ),
    },
  ];
  // Send test, edit and delete all need notifications:manage.
  const channelColumns = canManageChannels
    ? allChannelColumns
    : allChannelColumns.filter((col) => col.field !== 'actions');

  const ruleColumns: GridColDef<AlertRule>[] = [
    {
      field: 'is_active',
      headerName: 'Status',
      width: 90,
      renderCell: (params) => (
        <Chip
          icon={params.value ? <ActiveIcon /> : <InactiveIcon />}
          label={params.value ? 'Active' : 'Inactive'}
          color={params.value ? 'success' : 'default'}
          size="small"
        />
      ),
    },
    { field: 'name', headerName: 'Name', width: 160, filterable: true },
    {
      field: 'alert_type',
      headerName: 'Alert Type',
      width: 230,
      filterable: true,
      renderCell: (params) => {
        const type = (params.value as string) || '';
        if (isRuleSupported(params.row)) {
          return (
            <Tooltip title={type}>
              <span>{alertTypeLabel(type)}</span>
            </Tooltip>
          );
        }
        return (
          <Box sx={{ display: 'flex', gap: 0.5, alignItems: 'center' }}>
            <span>{type}</span>
            <Tooltip title={UNSUPPORTED_RULE_NOTE}>
              <Chip
                size="small"
                color="warning"
                variant="outlined"
                icon={<WarningIcon />}
                label="Never fires"
                aria-label={UNSUPPORTED_RULE_NOTE}
                data-testid={`rule-unsupported-${params.row.id}`}
              />
            </Tooltip>
          </Box>
        );
      },
    },
    {
      field: 'severity',
      headerName: 'Severity',
      width: 110,
      filterable: true,
      renderCell: (params) => {
        const sev: string =
          params.value || alertTypeSeverity(params.row.alert_type as string);
        return (
          <Chip
            size="small"
            label={sev || (params.row.alert_type as string) || 'unknown'}
            color={SEVERITY_COLORS[sev] ?? 'default'}
          />
        );
      },
    },
    {
      // Throttle chip
      field: 'throttle_per_minute',
      headerName: 'Throttle',
      width: 100,
      sortable: false,
      renderCell: (params) => {
        const val: number | null = params.value;
        if (!val) return <Typography variant="caption" color="textSecondary">-</Typography>;
        return (
          <Tooltip title="Maximum deliveries per minute">
            <Chip size="small" label={`${val}/min`} variant="outlined" />
          </Tooltip>
        );
      },
    },
    {
      // Channel chips (max 3 + overflow)
      field: 'notification_channel_ids',
      headerName: 'Channels',
      width: 220,
      sortable: false,
      renderCell: (params) => {
        const ids: number[] = params.value || [];
        if (ids.length === 0) {
          return <Typography color="textSecondary" variant="caption">-</Typography>;
        }
        const visible = ids.slice(0, 3);
        const overflow = ids.length - 3;
        return (
          <Box
            sx={{
              display: "flex",
              gap: 0.5,
              flexWrap: "wrap",
              alignItems: "center"
            }}>
            {visible.map((id) => (
              <Chip key={id} label={channelName(id)} size="small" />
            ))}
            {overflow > 0 && (
              <Chip size="small" label={`+${overflow} more`} variant="outlined" />
            )}
          </Box>
        );
      },
    },
    {
      field: 'created_at',
      headerName: 'Created',
      width: 155,
      renderCell: (params) => {
        try {
          return formatDistanceToNow(new Date(params.value), {
            addSuffix: true,
          });
        } catch {
          return params.value;
        }
      },
    },
    {
      field: 'actions',
      headerName: 'Actions',
      width: 220,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Box
          sx={{
            display: "flex",
            gap: 0.5,
            alignItems: "center"
          }}>
          {/* Dry run button */}
          <Tooltip title="Preview which channels would fire (no side-effects)">
            <Button
              size="small"
              variant="outlined"
              onClick={() => setDryRunRule({ id: params.row.id, name: params.row.name })}
              data-testid={`dry-run-btn-${params.row.id}`}
            >
              Dry run
            </Button>
          </Tooltip>
          {/* Test rule button */}
          <Tooltip title="Fire a test alert for this rule">
            <span>
              <IconButton
                size="small"
                color="primary"
                onClick={() => setTestRuleId(params.row.id)}
              >
                <TestFireIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
          {canWriteRules && (
            <Tooltip title="Delete rule">
              <IconButton
                color="error"
                size="small"
                onClick={() => handleDeleteRule(params.row.id)}
              >
                <DeleteIcon />
              </IconButton>
            </Tooltip>
          )}
        </Box>
      ),
    },
  ];

  const handleChannelMultiSelect = (
    event: SelectChangeEvent<number[]>
  ) => {
    const value = event.target.value;
    setRuleForm({
      ...ruleForm,
      notification_channel_ids:
        typeof value === 'string'
          ? value.split(',').map(Number)
          : (value as number[]),
    });
  };

  return (
    <Box>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mb: 3 }}>
        <Typography variant="h4" component="h1">
          Alerting Settings
        </Typography>
        <FeatureHint hint="alerting-settings" />
      </Box>
      {/* Notification Channels */}
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h5" component="h2">
          Notification Channels
        </Typography>
        <Box
          sx={{
            display: "flex",
            gap: 2
          }}>
          {canManageChannels && (
            <Tooltip title="Add a new notification channel">
              <Button
                variant="contained"
                startIcon={<AddIcon />}
                onClick={openChannelDialog}
              >
                Add Channel
              </Button>
            </Tooltip>
          )}
          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={() => refetchChannels()}
            disabled={channelsLoading}
          >
            Refresh
          </Button>
        </Box>
      </Box>
      {channelsError ? (
        <Alert severity="error" sx={{ mb: 4 }}>
          Failed to load notification channels: {channelsError.message}
        </Alert>
      ) : !channelsLoading && (channels?.length ?? 0) === 0 ? (
        <Paper sx={{ width: '100%', mb: 4 }}>
          <EmptyState
            drawing="channel"
            title="No notification channels"
            description={
              canManageChannels
                ? 'Add a channel so alert rules can send email, Slack, Teams, webhook or Telegram messages.'
                : 'Ask an administrator to add a notification channel.'
            }
            action={
              canManageChannels
                ? { label: 'Add your first channel', onClick: openChannelDialog }
                : undefined
            }
          />
        </Paper>
      ) : (
        <Paper sx={{ height: 360, width: '100%', mb: 4 }}>
          <DataGrid
            rows={channels || []}
            columns={channelColumns}
            loading={channelsLoading}
            disableRowSelectionOnClick
            initialState={{
              pagination: { paginationModel: { pageSize: 10 } },
              sorting: { sortModel: [{ field: 'name', sort: 'asc' }] },
            }}
            pageSizeOptions={[10, 25, 50]}
          />
        </Paper>
      )}
      {/* Alert Rules */}
      <Box
        sx={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          mb: 2
        }}>
        <Typography variant="h5" component="h2">
          Alert Rules
        </Typography>
        <Box
          sx={{
            display: "flex",
            gap: 2
          }}>
          {/* Use template button */}
          {canWriteRules && (
            <Tooltip title="Pre-fill the rule form from a template">
              <Button
                variant="outlined"
                startIcon={<TemplateIcon />}
                onClick={openTemplateDialog}
              >
                Use template...
              </Button>
            </Tooltip>
          )}
          {canWriteRules && (
            <Tooltip title="Add a new alert rule">
              <Button
                variant="contained"
                startIcon={<AddIcon />}
                onClick={openRuleDialog}
              >
                Add Rule
              </Button>
            </Tooltip>
          )}
          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={() => refetchRules()}
            disabled={rulesLoading}
          >
            Refresh
          </Button>
        </Box>
      </Box>
      <Typography variant="body2" color="textSecondary" sx={{ mb: 2 }}>
        Rules are checked after every scan. Offline rules with minutes_offline are
        also checked every minute.
      </Typography>
      {unsupportedRules.length > 0 && (
        <Alert severity="warning" sx={{ mb: 2 }} data-testid="unsupported-rules-note">
          {UNSUPPORTED_RULE_NOTE}: {unsupportedRules.map((r) => r.name).join(', ')}.
          Delete {unsupportedRules.length === 1 ? 'it' : 'them'} and add a rule with a
          supported type.
        </Alert>
      )}
      {rulesError ? (
        <Alert severity="error">
          Failed to load alert rules: {rulesError.message}
        </Alert>
      ) : !rulesLoading && (rules?.length ?? 0) === 0 ? (
        <Paper sx={{ width: '100%' }}>
          <EmptyState
            drawing="rule"
            title="No alert rules"
            description={
              canWriteRules
                ? 'Add a rule to decide which changes NETMapper reports as alerts.'
                : 'Ask an administrator to add an alert rule.'
            }
            action={
              canWriteRules ? { label: 'Add your first rule', onClick: openRuleDialog } : undefined
            }
          />
        </Paper>
      ) : (
        <Paper sx={{ height: 360, width: '100%' }}>
          <DataGrid
            rows={rules || []}
            columns={ruleColumns}
            loading={rulesLoading}
            disableRowSelectionOnClick
            initialState={{
              pagination: { paginationModel: { pageSize: 10 } },
              sorting: { sortModel: [{ field: 'name', sort: 'asc' }] },
            }}
            pageSizeOptions={[10, 25, 50]}
          />
        </Paper>
      )}
      {/* "Used by N rules" popover */}
      <Popover
        open={Boolean(rulesPopoverAnchor)}
        anchorEl={rulesPopoverAnchor}
        onClose={() => { setRulesPopoverAnchor(null); setPopoverChannelId(null); }}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'left' }}
      >
        <Box sx={{ p: 2, minWidth: 180 }}>
          <Typography variant="subtitle2" sx={{
            mb: 1
          }}>
            Rules using this channel
          </Typography>
          {popoverChannelId !== null && rulesUsingChannel(popoverChannelId).map((r) => (
            <Typography key={r.id} variant="body2">{r.name}</Typography>
          ))}
          {popoverChannelId !== null && rulesUsingChannel(popoverChannelId).length === 0 && (
            <Typography variant="body2" color="textSecondary">None</Typography>
          )}
        </Box>
      </Popover>
      {/* Add Channel Dialog */}
      <Dialog
        open={channelDialogOpen}
        onClose={() => setChannelDialogOpen(false)}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle>Add Notification Channel</DialogTitle>
        <DialogContent>
          {channelErrors.submit && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {channelErrors.submit}
            </Alert>
          )}
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField
              fullWidth
              label="Name"
              value={channelForm.name}
              onChange={(e) =>
                setChannelForm({ ...channelForm, name: e.target.value })
              }
              error={!!channelErrors.name}
              helperText={channelErrors.name}
              required
            />
            <TextField
              fullWidth
              select
              label="Type"
              value={channelForm.type}
              onChange={(e) => handleChannelTypeChange(e.target.value)}
              error={!!channelErrors.type}
              helperText={channelErrors.type}
              required
            >
              {NOTIFICATION_CHANNEL_TYPES.map((t) => (
                <MenuItem key={t} value={t}>
                  {t}
                </MenuItem>
              ))}
            </TextField>
            {/* Per-type config fields */}
            <ChannelConfigForm
              state={channelConfigState}
              onChange={setChannelConfigState}
              errors={channelErrors}
            />
            {/* Quiet hours */}
            <QuietHoursFields
              start={quietStart}
              end={quietEnd}
              onStart={setQuietStart}
              onEnd={setQuietEnd}
              error={channelErrors.quiet_hours}
            />
            <FormControlLabel
              control={
                <Checkbox
                  checked={channelForm.is_active}
                  onChange={(e) =>
                    setChannelForm({
                      ...channelForm,
                      is_active: e.target.checked,
                    })
                  }
                />
              }
              label="Active"
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setChannelDialogOpen(false)}>Cancel</Button>
          <Button onClick={handleCreateChannel} variant="contained">
            Add
          </Button>
        </DialogActions>
      </Dialog>
      {/* Test notification feedback snackbar */}
      <Snackbar
        open={snackbar.open}
        autoHideDuration={6000}
        onClose={() => setSnackbar(SNACKBAR_CLOSED)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
      >
        <Alert
          onClose={() => setSnackbar(SNACKBAR_CLOSED)}
          severity={snackbar.severity}
          sx={{ width: '100%' }}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
      {/* Template picker dialog */}
      <TemplateDialog
        open={templateDialogOpen}
        onClose={() => setTemplateDialogOpen(false)}
        templates={templates}
        loading={templatesLoading}
        onSelect={handleSelectTemplate}
      />
      {/* Add Rule Dialog */}
      <Dialog
        open={ruleDialogOpen}
        onClose={() => setRuleDialogOpen(false)}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle>Add Alert Rule</DialogTitle>
        <DialogContent>
          {ruleErrors.submit && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {ruleErrors.submit}
            </Alert>
          )}
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField
              fullWidth
              label="Name"
              value={ruleForm.name}
              onChange={(e) =>
                setRuleForm({ ...ruleForm, name: e.target.value })
              }
              error={!!ruleErrors.name}
              helperText={ruleErrors.name}
              required
            />
            <TextField
              fullWidth
              select
              label="Alert Type"
              value={ruleForm.alert_type}
              onChange={(e) =>
                setRuleForm({ ...ruleForm, alert_type: e.target.value })
              }
              error={!!ruleErrors.alert_type}
              helperText={
                ruleErrors.alert_type ||
                SUPPORTED_ALERT_RULE_TYPES.find((o) => o.type === ruleForm.alert_type)
                  ?.description ||
                'What the rule reacts to.'
              }
              slotProps={{
                select: {
                  renderValue: (value) => alertTypeLabel(String(value)),
                },
              }}
              required
            >
              {SUPPORTED_ALERT_RULE_TYPES.map((opt) => (
                <MenuItem key={opt.type} value={opt.type}>
                  <ListItemText primary={opt.label} secondary={opt.description} />
                </MenuItem>
              ))}
            </TextField>
            <TextField
              fullWidth
              select
              label="Severity"
              value={ruleForm.severity}
              onChange={(e) =>
                setRuleForm({ ...ruleForm, severity: e.target.value })
              }
              required
            >
              {ALERT_SEVERITIES.map((s) => (
                <MenuItem key={s} value={s}>
                  {s}
                </MenuItem>
              ))}
            </TextField>
            <TextField
              fullWidth
              label="Description"
              value={ruleForm.description || ''}
              onChange={(e) =>
                setRuleForm({ ...ruleForm, description: e.target.value })
              }
            />
            <FormControl fullWidth>
              <InputLabel id="rule-channels-label">
                Notification Channels
              </InputLabel>
              <Select
                labelId="rule-channels-label"
                multiple
                value={ruleForm.notification_channel_ids}
                onChange={handleChannelMultiSelect}
                input={<OutlinedInput label="Notification Channels" />}
                renderValue={(selected) =>
                  (selected as number[])
                    .map((id) => channelName(id))
                    .join(', ')
                }
              >
                {(channels || []).map((ch) => (
                  <MenuItem key={ch.id} value={ch.id}>
                    <Checkbox
                      checked={ruleForm.notification_channel_ids.includes(
                        ch.id
                      )}
                    />
                    <ListItemText primary={`${ch.name} (${ch.type})`} />
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            {/* Throttle field */}
            <TextField
              fullWidth
              label="Max deliveries per minute (optional)"
              type="number"
              value={throttleText}
              onChange={(e) => setThrottleText(e.target.value)}
              error={!!ruleErrors.throttle_per_minute}
              helperText={
                ruleErrors.throttle_per_minute ||
                'Maximum deliveries per minute. Leave blank for no limit. Example: 5'
              }
              slotProps={{
                htmlInput: { min: 1 }
              }}
            />
            <TextField
              fullWidth
              multiline
              minRows={3}
              label="Conditions (JSON, optional)"
              value={ruleConditionsText}
              onChange={(e) => setRuleConditionsText(e.target.value)}
              error={!!ruleErrors.conditions}
              helperText={
                ruleErrors.conditions ||
                'Optional JSON object of match conditions'
              }
            />
            <FormControlLabel
              control={
                <Checkbox
                  checked={ruleForm.is_active}
                  onChange={(e) =>
                    setRuleForm({
                      ...ruleForm,
                      is_active: e.target.checked,
                    })
                  }
                />
              }
              label="Active"
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRuleDialogOpen(false)}>Cancel</Button>
          <Button onClick={handleCreateRule} variant="contained">
            Add
          </Button>
        </DialogActions>
      </Dialog>
      {/* Test rule confirmation dialog */}
      <Dialog
        open={testRuleId !== null}
        onClose={() => { if (!testRuleFiring) setTestRuleId(null); }}
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle>Test alert rule</DialogTitle>
        <DialogContent>
          <Typography>
            This will fire a test alert for this rule through all configured channels.
            Continue?
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button
            onClick={() => setTestRuleId(null)}
            disabled={testRuleFiring}
          >
            Cancel
          </Button>
          <Button
            variant="contained"
            disabled={testRuleFiring}
            onClick={() => testRuleId !== null && handleTestRuleFire(testRuleId)}
          >
            {testRuleFiring ? 'Firing...' : 'Fire test'}
          </Button>
        </DialogActions>
      </Dialog>
      {/* Dry run dialog */}
      {dryRunRule !== null && (
        <AlertRuleDryRunDialog
          open={true}
          ruleId={dryRunRule.id}
          ruleName={dryRunRule.name}
          onClose={() => setDryRunRule(null)}
        />
      )}
      {/* Edit Channel Dialog */}
      <Dialog
        open={editChannelDialogOpen}
        onClose={() => { setEditChannelDialogOpen(false); setEditChannelId(null); }}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle>Edit Notification Channel</DialogTitle>
        <DialogContent>
          {editChannelErrors.submit && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {editChannelErrors.submit}
            </Alert>
          )}
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField
              fullWidth
              label="Name"
              value={editChannelForm.name}
              onChange={(e) => setEditChannelForm({ ...editChannelForm, name: e.target.value })}
              error={!!editChannelErrors.name}
              helperText={editChannelErrors.name}
              required
            />
            <TextField
              fullWidth
              select
              label="Type"
              value={editChannelForm.type}
              onChange={(e) => {
                const newType = e.target.value;
                setEditChannelForm({ ...editChannelForm, type: newType });
                setEditChannelConfigState(defaultConfigForType(newType));
              }}
              required
            >
              {NOTIFICATION_CHANNEL_TYPES.map((t) => (
                <MenuItem key={t} value={t}>
                  {t}
                </MenuItem>
              ))}
            </TextField>
            <Alert severity="info" sx={{ py: 0 }}>
              Secrets (passwords, tokens, webhook URLs) are stored encrypted on the server
              and are not shown. Re-enter them below only if you want to change them.
            </Alert>
            <ChannelConfigForm
              state={editChannelConfigState}
              onChange={setEditChannelConfigState}
              errors={editChannelErrors}
            />
            <QuietHoursFields
              start={editQuietStart}
              end={editQuietEnd}
              onStart={setEditQuietStart}
              onEnd={setEditQuietEnd}
              error={editChannelErrors.quiet_hours}
            />
            <FormControlLabel
              control={
                <Checkbox
                  checked={editChannelForm.is_active}
                  onChange={(e) => setEditChannelForm({ ...editChannelForm, is_active: e.target.checked })}
                />
              }
              label="Active"
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => { setEditChannelDialogOpen(false); setEditChannelId(null); }}>
            Cancel
          </Button>
          <Button onClick={handleUpdateChannel} variant="contained">
            Save
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};
