// FirstRunWizard - Multi-step onboarding dialog for first-time users.
//
// Opens automatically when: switchCount === 0 AND deviceCount === 0 (derived
// from bootstrapApi.getStatus) AND the user has NOT previously dismissed the
// wizard (checked via localStorage key "netmapper.first_run_dismissed" AND
// /me/welcome-seen).
//
// The wizard is skippable at every step (Esc closes, each step has "Skip").
// Steps are independent - the user may leave gaps and return later via the
// SetupStatusWidget on the Dashboard.
//
// Steps:
//   1. Welcome          - static intro text, no API call.
//   2. Create switch    - inline form, calls switchApi.create. Skip is safe.
//   3. Configure SMTP   - inline form, calls notificationChannelApi.create. Skip is safe.
//   4. Connect AI       - provider + API key, calls aiConfigApi.create. Skip is safe.
//   5. Done             - "Add starter alert rules" button bulk-creates 3 rules.
//                         Finish marks dismissed (localStorage + POST /me/welcome-seen).
//
// Security: no user-supplied content is rendered as HTML. All static strings
// come from this module. Secrets (passwords, API keys) are never logged or
// stored locally - they go directly to the backend via the API.

import React, { useEffect, useState } from 'react';
import {
  Box,
  Button,
  Checkbox,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  Step,
  StepLabel,
  Stepper,
  TextField,
  Typography,
  Alert,
} from '@mui/material';
import RouterIcon from '@mui/icons-material/Router';
import EmailIcon from '@mui/icons-material/Email';
import PsychologyIcon from '@mui/icons-material/Psychology';
import CheckCircleIcon from '@mui/icons-material/CheckCircle';
import RocketLaunchIcon from '@mui/icons-material/RocketLaunch';
import { switchApi, notificationChannelApi, aiConfigApi, welcomeApi, sampleAlertRulesApi } from '../services/api';
import type { AIProvider, PermissionKey } from '../types';
import { usePermissions } from '../hooks/usePermissions';
import { DEVICE_TYPES } from '../types';
import { buildEmailChannelConfig, recipientsError } from '../utils/emailChannel';

// localStorage key used to persist the dismissed state client-side.
// The server-side flag (/me/welcome-seen) is the source of truth; this key
// lets us skip the network round-trip on subsequent loads.
const DISMISSED_KEY = 'netmapper.first_run_dismissed';

type WizardStepId = 'welcome' | 'switch' | 'email' | 'ai' | 'done';

// Each form step needs the permission of the API it calls. The wizard
// leaves out the steps the user cannot do (App.tsx opens it only for
// users with switches:write).
const STEPS: Array<{ id: WizardStepId; label: string; requires?: PermissionKey }> = [
  { id: 'welcome', label: 'Welcome' },
  { id: 'switch', label: 'Add a switch', requires: 'switches:write' },
  { id: 'email', label: 'Configure email', requires: 'notifications:manage' },
  { id: 'ai', label: 'Connect AI', requires: 'ai:query' },
  { id: 'done', label: 'Done' },
];

const AI_PROVIDERS: Array<{ value: AIProvider; label: string }> = [
  { value: 'openai', label: 'OpenAI' },
  { value: 'anthropic', label: 'Anthropic' },
  { value: 'gemini', label: 'Google Gemini' },
  { value: 'groq', label: 'Groq Cloud' },
  { value: 'openrouter', label: 'OpenRouter' },
  { value: 'local', label: 'Local / self-hosted' },
];

export interface FirstRunWizardProps {
  /**
   * When true the wizard is visible. Controlled by App.tsx after the
   * bootstrap-status heuristic fires.
   */
  open: boolean;
  /** Called when the wizard should close (dismissed or finished). */
  onClose: () => void;
}

// ---- Step 1: Welcome --------------------------------------------------------

const StepWelcome: React.FC = () => (
  <Box>
    <Box
      sx={{
        display: "flex",
        alignItems: "center",
        gap: 1,
        mb: 2
      }}>
      <RocketLaunchIcon color="primary" />
      <Typography variant="h6">Welcome to NETMapper</Typography>
    </Box>
    <Typography
      variant="body2"
      sx={{
        color: "text.secondary",
        marginBottom: "16px"
      }}>
      NETMapper discovers and tracks every device on your network. Connect a
      managed switch, run a scan, and NETMapper builds a live inventory of MAC
      addresses, VLANs, ports, vendors, and hostnames - with full change-event
      history so you can see when devices appeared, moved, or disappeared.
    </Typography>
    <Typography variant="body2" sx={{
      color: "text.secondary"
    }}>
      This quick setup walks you through a few optional steps to get the most
      out of NETMapper. You can skip any step and come back later from the
      Dashboard.
    </Typography>
  </Box>
);

// ---- Step 2: Create switch --------------------------------------------------

interface SwitchFormState {
  name: string;
  ip_address: string;
  username: string;
  password: string;
  device_type: string;
}

interface StepCreateSwitchProps {
  onCreated: () => void;
}

const StepCreateSwitch: React.FC<StepCreateSwitchProps> = ({ onCreated }) => {
  const [form, setForm] = useState<SwitchFormState>({
    name: '',
    ip_address: '',
    username: '',
    password: '',
    device_type: '',
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const handleChange = (field: keyof SwitchFormState) => (
    e: React.ChangeEvent<HTMLInputElement>
  ) => setForm((f) => ({ ...f, [field]: e.target.value }));

  const handleSubmit = async () => {
    if (!form.name || !form.ip_address || !form.username || !form.password) {
      setError('Name, IP address, username, and password are required.');
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await switchApi.create({
        name: form.name,
        ip_address: form.ip_address,
        username: form.username,
        password: form.password,
        device_type: form.device_type || null,
      });
      setDone(true);
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create switch.');
    } finally {
      setSaving(false);
    }
  };

  if (done) {
    return (
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 1
        }}>
        <CheckCircleIcon color="success" />
        <Typography variant="body2" sx={{
          color: "success.main"
        }}>
          Switch added successfully.
        </Typography>
      </Box>
    );
  }

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 1,
          mb: 2
        }}>
        <RouterIcon color="primary" />
        <Typography variant="h6">Add your first switch</Typography>
      </Box>
      <Typography variant="body2" gutterBottom sx={{
        color: "text.secondary"
      }}>
        Supply the management IP, SSH credentials, and optionally pick the
        vendor (leave blank to let NETMapper auto-detect it). You can skip this
        step and add switches from the Switches page.
      </Typography>
      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}
      <Box
        sx={{
          display: "flex",
          flexDirection: "column",
          gap: 2,
          mt: 1
        }}>
        <TextField
          label="Switch name"
          value={form.name}
          onChange={handleChange('name')}
          size="small"
          fullWidth
        />
        <TextField
          label="Management IP address"
          value={form.ip_address}
          onChange={handleChange('ip_address')}
          size="small"
          fullWidth
        />
        <TextField
          label="SSH username"
          value={form.username}
          onChange={handleChange('username')}
          size="small"
          fullWidth
        />
        <TextField
          label="SSH password"
          type="password"
          value={form.password}
          onChange={handleChange('password')}
          size="small"
          fullWidth
        />
        <FormControl size="small" fullWidth>
          <InputLabel id="device-type-label">Device type (optional)</InputLabel>
          <Select
            labelId="device-type-label"
            label="Device type (optional)"
            value={form.device_type}
            onChange={(e) =>
              setForm((f) => ({ ...f, device_type: e.target.value }))
            }
          >
            <MenuItem value="">Auto-detect</MenuItem>
            {DEVICE_TYPES.map((dt) => (
              <MenuItem key={dt.value} value={dt.value}>
                {dt.label}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        <Button
          variant="contained"
          onClick={handleSubmit}
          disabled={saving}
          startIcon={saving ? <CircularProgress size={18} color="inherit" /> : <RouterIcon />}
        >
          {saving ? 'Adding switch...' : 'Add switch'}
        </Button>
      </Box>
    </Box>
  );
};

// ---- Step 3: Configure SMTP -------------------------------------------------

// Same keys as the channel settings page (utils/emailChannel). The port is
// kept as text while typing and converted on submit.
interface SmtpFormState {
  smtp_host: string;
  smtp_port: string;
  username: string;
  password: string;
  smtp_from: string;
  to: string;
  use_tls: boolean;
}

interface StepConfigureSmtpProps {
  onCreated: () => void;
}

const StepConfigureSmtp: React.FC<StepConfigureSmtpProps> = ({ onCreated }) => {
  const [form, setForm] = useState<SmtpFormState>({
    smtp_host: '',
    smtp_port: '587',
    username: '',
    password: '',
    smtp_from: '',
    to: '',
    use_tls: true,
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  type SmtpTextKey = Exclude<keyof SmtpFormState, 'use_tls'>;
  const handleChange = (field: SmtpTextKey) => (
    e: React.ChangeEvent<HTMLInputElement>
  ) => setForm((f) => ({ ...f, [field]: e.target.value }));

  const handleSubmit = async () => {
    if (!form.smtp_host.trim() || !form.smtp_from.trim()) {
      setError('Host and from address are required.');
      return;
    }
    const toError = recipientsError(form.to);
    if (toError) {
      setError(toError);
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await notificationChannelApi.create({
        name: 'Email notifications',
        type: 'email',
        is_active: true,
        config: buildEmailChannelConfig({
          ...form,
          smtp_port: parseInt(form.smtp_port, 10) || 587,
        }),
      });
      setDone(true);
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create email channel.');
    } finally {
      setSaving(false);
    }
  };

  if (done) {
    return (
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 1
        }}>
        <CheckCircleIcon color="success" />
        <Typography variant="body2" sx={{
          color: "success.main"
        }}>
          Email channel created.
        </Typography>
      </Box>
    );
  }

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 1,
          mb: 2
        }}>
        <EmailIcon color="primary" />
        <Typography variant="h6">Configure email notifications (optional)</Typography>
      </Box>
      <Typography variant="body2" gutterBottom sx={{
        color: "text.secondary"
      }}>
        Enter your SMTP server details to receive alert emails. You can skip
        this step and configure notification channels later from Settings.
      </Typography>
      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}
      <Box
        sx={{
          display: "flex",
          flexDirection: "column",
          gap: 2,
          mt: 1
        }}>
        <TextField
          label="SMTP host"
          value={form.smtp_host}
          onChange={handleChange('smtp_host')}
          size="small"
          fullWidth
        />
        <TextField
          label="SMTP port"
          value={form.smtp_port}
          onChange={handleChange('smtp_port')}
          size="small"
          fullWidth
          type="number"
        />
        <FormControlLabel
          control={
            <Checkbox
              checked={form.use_tls}
              onChange={(e) => setForm((f) => ({ ...f, use_tls: e.target.checked }))}
            />
          }
          label="Use TLS (STARTTLS)"
        />
        <TextField
          label="SMTP username"
          value={form.username}
          onChange={handleChange('username')}
          size="small"
          fullWidth
        />
        <TextField
          label="SMTP password"
          type="password"
          value={form.password}
          onChange={handleChange('password')}
          size="small"
          fullWidth
        />
        <TextField
          label="From address"
          value={form.smtp_from}
          onChange={handleChange('smtp_from')}
          size="small"
          fullWidth
        />
        <TextField
          label="Recipients"
          placeholder="ops@example.com, noc@example.com"
          helperText="Separate addresses with commas"
          value={form.to}
          onChange={handleChange('to')}
          size="small"
          fullWidth
        />
        <Button
          variant="contained"
          onClick={handleSubmit}
          disabled={saving}
          startIcon={saving ? <CircularProgress size={18} color="inherit" /> : <EmailIcon />}
        >
          {saving ? 'Saving...' : 'Save email settings'}
        </Button>
      </Box>
    </Box>
  );
};

// ---- Step 4: Connect AI provider --------------------------------------------

interface AIFormState {
  provider: AIProvider;
  api_key: string;
  model: string;
}

interface StepConnectAIProps {
  onCreated: () => void;
}

const StepConnectAI: React.FC<StepConnectAIProps> = ({ onCreated }) => {
  const [form, setForm] = useState<AIFormState>({
    provider: 'openai',
    api_key: '',
    model: '',
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const handleSubmit = async () => {
    if (!form.api_key) {
      setError('API key is required.');
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await aiConfigApi.create({
        provider: form.provider,
        api_key: form.api_key,
        model: form.model || undefined,
      });
      setDone(true);
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save AI config.');
    } finally {
      setSaving(false);
    }
  };

  if (done) {
    return (
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 1
        }}>
        <CheckCircleIcon color="success" />
        <Typography variant="body2" sx={{
          color: "success.main"
        }}>
          AI provider connected.
        </Typography>
      </Box>
    );
  }

  return (
    <Box>
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          gap: 1,
          mb: 2
        }}>
        <PsychologyIcon color="secondary" />
        <Typography variant="h6">Connect an AI provider (optional)</Typography>
      </Box>
      <Typography variant="body2" gutterBottom sx={{
        color: "text.secondary"
      }}>
        Add an API key to enable the AI Chat feature - ask questions about your
        network inventory in plain language. You can skip this step and add
        credentials later from Settings.
      </Typography>
      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}
      <Box
        sx={{
          display: "flex",
          flexDirection: "column",
          gap: 2,
          mt: 1
        }}>
        <FormControl size="small" fullWidth>
          <InputLabel id="ai-provider-label">AI provider</InputLabel>
          <Select
            labelId="ai-provider-label"
            label="AI provider"
            value={form.provider}
            onChange={(e) =>
              setForm((f) => ({ ...f, provider: e.target.value as AIProvider }))
            }
          >
            {AI_PROVIDERS.map((p) => (
              <MenuItem key={p.value} value={p.value}>
                {p.label}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        <TextField
          label="API key"
          type="password"
          value={form.api_key}
          onChange={(e) => setForm((f) => ({ ...f, api_key: e.target.value }))}
          size="small"
          fullWidth
        />
        <TextField
          label="Model (optional)"
          value={form.model}
          onChange={(e) => setForm((f) => ({ ...f, model: e.target.value }))}
          size="small"
          fullWidth
          placeholder="e.g. gpt-4o, claude-3-5-sonnet-20241022"
        />
        <Button
          variant="contained"
          onClick={handleSubmit}
          disabled={saving}
          startIcon={saving ? <CircularProgress size={18} color="inherit" /> : <PsychologyIcon />}
        >
          {saving ? 'Connecting...' : 'Connect AI provider'}
        </Button>
      </Box>
    </Box>
  );
};

// ---- Step 5: Done -----------------------------------------------------------

interface StepDoneProps {
  onAddAlertRules: () => Promise<void>;
  alertRulesAdded: boolean;
  alertRulesLoading: boolean;
  alertRulesError: string | null;
  /** False hides the starter-rules offer (no `alert_rules:write`). */
  canAddAlertRules: boolean;
}

const StepDone: React.FC<StepDoneProps> = ({
  onAddAlertRules,
  alertRulesAdded,
  alertRulesLoading,
  alertRulesError,
  canAddAlertRules,
}) => (
  <Box>
    <Box
      sx={{
        display: "flex",
        alignItems: "center",
        gap: 1,
        mb: 2
      }}>
      <CheckCircleIcon color="success" />
      <Typography variant="h6">You're all set</Typography>
    </Box>
    <Typography variant="body2" gutterBottom sx={{
      color: "text.secondary"
    }}>
      Click <strong>Finish</strong> to start using NETMapper. You can revisit
      any setup step via the setup status card on your Dashboard.
    </Typography>
    {canAddAlertRules && (
    <Box sx={{
      mt: 2
    }}>
      <Typography variant="body2" gutterBottom sx={{
        color: "text.secondary"
      }}>
        <strong>Optional:</strong> add three starter alert rules to your account
        (switch unreachable, scan failure, device count spike). You can always
        configure custom rules from Settings.
      </Typography>
      {alertRulesAdded ? (
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1,
            mt: 1
          }}>
          <CheckCircleIcon color="success" fontSize="small" />
          <Typography variant="body2" sx={{
            color: "success.main"
          }}>
            Starter alert rules added.
          </Typography>
        </Box>
      ) : (
        <>
          {alertRulesError && (
            <Alert severity="error" sx={{ mb: 1 }}>
              {alertRulesError}
            </Alert>
          )}
          <Button
            variant="outlined"
            size="small"
            onClick={onAddAlertRules}
            disabled={alertRulesLoading}
            startIcon={
              alertRulesLoading ? (
                <CircularProgress size={16} color="inherit" />
              ) : undefined
            }
            sx={{ mt: 1 }}
          >
            {alertRulesLoading ? 'Adding rules...' : 'Add starter alert rules'}
          </Button>
        </>
      )}
    </Box>
    )}
  </Box>
);

// ---- Main wizard component --------------------------------------------------

export const FirstRunWizard: React.FC<FirstRunWizardProps> = ({ open, onClose }) => {
  const [activeStep, setActiveStep] = useState(0);
  const [alertRulesAdded, setAlertRulesAdded] = useState(false);
  const [alertRulesLoading, setAlertRulesLoading] = useState(false);
  const [alertRulesError, setAlertRulesError] = useState<string | null>(null);
  const { can } = usePermissions();
  const steps = STEPS.filter((s) => !s.requires || can(s.requires));
  const lastIndex = steps.length - 1;

  // Bug fix 2026-07-04: previously Next and Skip were literally identical
  // (both incremented the step). Now:
  //   - handleNext is called by embedded step-content buttons AFTER the
  //     step's action succeeds (e.g. StepCreateSwitch calls it on 201).
  //     It is the "I did the thing, move forward" path.
  //   - handleSkip is the wizard-chrome "Skip this step without doing
  //     anything" path. Same mechanic (advance the step) but the
  //     semantics are visible to the user.
  //   - handleBack is new - lets the user return to a prior step to
  //     review or redo.
  const handleNext = () => setActiveStep((s) => Math.min(s + 1, lastIndex));
  const handleSkip = () => setActiveStep((s) => Math.min(s + 1, lastIndex));
  const handleBack = () => setActiveStep((s) => Math.max(s - 1, 0));

  const handleFinish = async () => {
    // Persist dismissed state so the wizard never re-opens for this user.
    try {
      localStorage.setItem(DISMISSED_KEY, '1');
    } catch {
      // localStorage may be blocked - non-fatal.
    }
    try {
      await welcomeApi.markSeen();
    } catch {
      // Non-fatal: the wizard will reappear on the next load if the POST
      // fails, which is preferable to silently breaking the dismiss flow.
    }
    onClose();
  };

  const handleAddAlertRules = async () => {
    setAlertRulesLoading(true);
    setAlertRulesError(null);
    try {
      await sampleAlertRulesApi.createStarters();
      setAlertRulesAdded(true);
    } catch (err) {
      setAlertRulesError(
        err instanceof Error ? err.message : 'Failed to add alert rules.'
      );
    } finally {
      setAlertRulesLoading(false);
    }
  };

  // Reset internal state when the wizard is re-opened so a second show
  // after an earlier dismissal starts fresh.
  useEffect(() => {
    if (open) {
      setActiveStep(0);
      setAlertRulesAdded(false);
      setAlertRulesLoading(false);
      setAlertRulesError(null);
    }
  }, [open]);

  const renderStep = () => {
    switch (steps[activeStep]?.id) {
      case 'welcome':
        return <StepWelcome />;
      case 'switch':
        return <StepCreateSwitch onCreated={handleNext} />;
      case 'email':
        return <StepConfigureSmtp onCreated={handleNext} />;
      case 'ai':
        return <StepConnectAI onCreated={handleNext} />;
      case 'done':
        return (
          <StepDone
            onAddAlertRules={handleAddAlertRules}
            alertRulesAdded={alertRulesAdded}
            alertRulesLoading={alertRulesLoading}
            alertRulesError={alertRulesError}
            canAddAlertRules={can('alert_rules:write')}
          />
        );
      default:
        return null;
    }
  };

  const isLastStep = activeStep === lastIndex;

  return (
    <Dialog
      open={open}
      onClose={handleFinish}
      maxWidth="sm"
      fullWidth
      aria-labelledby="first-run-wizard-title"
    >
      <DialogTitle id="first-run-wizard-title">
        <Typography variant="h6" component="span">
          NETMapper Setup
        </Typography>
      </DialogTitle>
      <DialogContent dividers>
        <Stepper activeStep={activeStep} alternativeLabel sx={{ mb: 3 }}>
          {steps.map((step) => (
            <Step key={step.id}>
              <StepLabel>{step.label}</StepLabel>
            </Step>
          ))}
        </Stepper>
        {renderStep()}
      </DialogContent>
      <DialogActions>
        {/* Back: available on every step except the first. */}
        <Button
          onClick={handleBack}
          color="inherit"
          disabled={activeStep === 0}
          data-testid="first-run-back-btn"
        >
          Back
        </Button>
        <Box sx={{ flex: 1 }} />
        {/* Buttons on the right depend on which step we are on. */}
        {activeStep === 0 && (
          /* Welcome step: informational only, no data to enter. Continue
              is a natural "start" affordance. */
          (<Button
            variant="contained"
            onClick={handleNext}
            data-testid="first-run-continue-btn"
          >Continue
                      </Button>)
        )}
        {activeStep > 0 && !isLastStep && (
          /* Form steps (create switch / configure SMTP / connect AI):
              each step has its OWN save button that advances on success
              via handleNext. The wizard chrome button here is "Skip
              this step" - previously mis-labelled "Next" while doing the
              same thing as Skip (bug fix 2026-07-04). */
          (<Button
            onClick={handleSkip}
            color="inherit"
            data-testid="first-run-skip-btn"
          >Skip this step
                      </Button>)
        )}
        {isLastStep && (
          <Button
            variant="contained"
            onClick={handleFinish}
            data-testid="first-run-finish-btn"
          >
            Finish
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
};
