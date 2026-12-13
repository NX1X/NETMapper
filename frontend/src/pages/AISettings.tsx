// AI Settings Page
//
// Per-user MCP/AI credential management. Users manage their own API keys;
// no admin gating. The api_key is NEVER re-displayed after saving.
//
// Endpoints:
//   GET    /me/ai-configs
//   POST   /me/ai-configs          (create)
//   PATCH  /me/ai-configs/{id}     (update)
//   DELETE /me/ai-configs/{id}     (disconnect)
//
// Prompt templates sub-tab below the provider cards.
//   Endpoints consumed by AiPromptTemplateLibrary:
//   GET    /ai/prompt-templates
//   POST   /ai/prompt-templates   (create, CSRF)
//   PUT    /ai/prompt-templates/{id} (update, CSRF)
//   DELETE /ai/prompt-templates/{id} (delete, CSRF)
//
// Security constraints:
//   - api_key input: autocomplete="new-password", spellCheck=false, masked.
//   - api_key field is cleared immediately after submit - never echoed back.
//   - No localStorage usage, no dangerouslySetInnerHTML, no eval.
//
import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Chip,
  CircularProgress,
  Divider,
  Grid,
  MenuItem,
  Select,
  Snackbar,
  Tab,
  Tabs,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import {
  CheckCircle as ConnectedIcon,
  Cancel as DisconnectedIcon,
} from '@mui/icons-material';
import { aiConfigApi, ApiError } from '../services/api';
import type { AIProvider, UserAIConfig } from '../types';
import { AiPromptTemplateLibrary } from '../components/AiPromptTemplateLibrary';

// Props forwarded from App.tsx so the template library can gate org-scope creation.
interface AISettingsProps {
  userRole?: string;
}

// Providers displayed in the UI (includes Copilot, Gemini and Groq).
// Keep in sync with backend `_VALID_AI_PROVIDERS` in main.py.
// `showBaseUrl` controls whether the per-provider form renders the
// optional base URL field (useful for self-hosted / Azure deployments).
// `hint` is shown under the card header to disambiguate similarly-named
// products (e.g. Microsoft 365 Copilot vs GitHub Copilot vs Azure OpenAI).
const AI_PROVIDERS: Array<{
  value: AIProvider;
  label: string;
  hint?: string;
  showBaseUrl: boolean;
}> = [
  { value: 'openai',     label: 'OpenAI (ChatGPT)',             hint: 'api.openai.com - ChatGPT / GPT-4o / o-series',                          showBaseUrl: false },
  { value: 'anthropic',  label: 'Anthropic (Claude)',           hint: 'api.anthropic.com - Claude family',                                     showBaseUrl: false },
  { value: 'openrouter', label: 'OpenRouter',                   hint: 'Multi-model gateway (Llama, Mistral, ...)',                             showBaseUrl: true  },
  { value: 'local',      label: 'Local / Ollama / LM Studio',   hint: 'Self-hosted OpenAI-compatible endpoint',                                showBaseUrl: true  },
  { value: 'copilot',    label: 'Microsoft 365 Copilot',        hint: 'Enterprise/Business chat. Also covers Azure OpenAI - use Base URL.',    showBaseUrl: true  },
  { value: 'gemini',     label: 'Google Gemini',                hint: 'aistudio.google.com - Gemini Pro / Flash',                              showBaseUrl: false },
  { value: 'groq',       label: 'Groq',                         hint: 'api.groq.com - low-latency Llama / Mixtral',                            showBaseUrl: false },
];

// AI scope options. Only 'read-only' is selectable in v0.1.
const AI_SCOPES: Array<{ value: string; label: string; disabled: boolean }> = [
  { value: 'read-only', label: 'Read-only', disabled: false },
  { value: 'suggest-action', label: 'Suggest action', disabled: true },
  { value: 'auto-remediate', label: 'Auto-remediate', disabled: true },
];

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

/** Per-provider form state (not persisted anywhere; cleared on submit). */
type ProviderFormState = {
  apiKey: string;
  model: string;
  baseUrl: string;
  scope: string;
  submitting: boolean;
};

const defaultFormState = (): ProviderFormState => ({
  apiKey: '',
  model: '',
  baseUrl: '',
  scope: 'read-only',
  submitting: false,
});

export const AISettings: React.FC<AISettingsProps> = ({ userRole }) => {
  const [configs, setConfigs] = useState<UserAIConfig[]>([]);
  const [loadingConfigs, setLoadingConfigs] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [snackbar, setSnackbar] = useState<SnackbarState>(SNACKBAR_CLOSED);

  // Sub-tab state (0 = Provider credentials, 1 = Prompt templates)
  const [activeTab, setActiveTab] = useState(0);


  // Per-provider form state keyed by provider value.
  const [forms, setForms] = useState<Record<AIProvider, ProviderFormState>>(
    () =>
      Object.fromEntries(
        AI_PROVIDERS.map((p) => [p.value, defaultFormState()])
      ) as Record<AIProvider, ProviderFormState>
  );

  const loadConfigs = useCallback(async () => {
    setLoadingConfigs(true);
    setLoadError(null);
    try {
      const data = await aiConfigApi.list();
      setConfigs(data);
    } catch (err) {
      setLoadError(
        err instanceof Error ? err.message : 'Failed to load AI configs.'
      );
    } finally {
      setLoadingConfigs(false);
    }
  }, []);

  useEffect(() => {
    loadConfigs();
  }, [loadConfigs]);

  const updateForm = (
    provider: AIProvider,
    patch: Partial<ProviderFormState>
  ) => {
    setForms((prev) => ({
      ...prev,
      [provider]: { ...prev[provider], ...patch },
    }));
  };

  const existingConfig = (provider: AIProvider): UserAIConfig | undefined =>
    configs.find((c) => c.provider === provider);

  const handleSave = async (provider: AIProvider) => {
    const form = forms[provider];
    if (!form.apiKey.trim()) {
      setSnackbar({
        open: true,
        message: 'API key is required.',
        severity: 'warning',
      });
      return;
    }

    updateForm(provider, { submitting: true });
    try {
      const existing = existingConfig(provider);
      if (existing) {
        // PATCH to update key (and optionally model/baseUrl/scope).
        const updated = await aiConfigApi.update(existing.id, {
          api_key: form.apiKey,
          model: form.model || undefined,
          base_url: form.baseUrl || undefined,
          scope: form.scope,
        });
        setConfigs((prev) =>
          prev.map((c) => (c.id === updated.id ? updated : c))
        );
      } else {
        // POST to create.
        const created = await aiConfigApi.create({
          provider,
          api_key: form.apiKey,
          model: form.model || undefined,
          base_url: form.baseUrl || undefined,
          scope: form.scope,
        });
        setConfigs((prev) => [...prev, created]);
      }
      // Clear api_key immediately - never echo back the entered value.
      updateForm(provider, {
        apiKey: '',
        submitting: false,
      });
      setSnackbar({
        open: true,
        message: `${provider} credentials saved.`,
        severity: 'success',
      });
    } catch (err) {
      updateForm(provider, { submitting: false });
      if (err instanceof ApiError) {
        setSnackbar({
          open: true,
          message: err.message,
          severity: 'error',
        });
      } else {
        setSnackbar({
          open: true,
          message: err instanceof Error ? err.message : 'Save failed.',
          severity: 'error',
        });
      }
    }
  };

  const handleDisconnect = async (provider: AIProvider) => {
    const existing = existingConfig(provider);
    if (!existing) return;

    updateForm(provider, { submitting: true });
    try {
      await aiConfigApi.delete(existing.id);
      setConfigs((prev) => prev.filter((c) => c.id !== existing.id));
      // Also clear any stale form values for this provider.
      updateForm(provider, { ...defaultFormState() });
      setSnackbar({
        open: true,
        message: `${provider} disconnected.`,
        severity: 'success',
      });
    } catch (err) {
      updateForm(provider, { submitting: false });
      if (err instanceof ApiError) {
        setSnackbar({
          open: true,
          message: err.message,
          severity: 'error',
        });
      } else {
        setSnackbar({
          open: true,
          message: err instanceof Error ? err.message : 'Disconnect failed.',
          severity: 'error',
        });
      }
    }
  };

  // Send a one-shot "pong" probe to verify the credential
  // works end-to-end (including model + base_url). Refreshes the cards
  // afterwards so the usage strip shows the fresh status.
  const handleTest = async (provider: AIProvider) => {
    const existing = existingConfig(provider);
    if (!existing) return;
    updateForm(provider, { submitting: true });
    try {
      const result = await aiConfigApi.test(existing.id);
      setSnackbar({
        open: true,
        message: result.ok
          ? `${provider}: ${result.detail}${result.answer_preview ? ' Reply: ' + result.answer_preview : ''}`
          : `${provider}: ${result.detail}`,
        severity: result.ok ? 'success' : 'error',
      });
      // Reload so the usage strip reflects the new last_used_at / last_status.
      await loadConfigs();
    } catch (err) {
      setSnackbar({
        open: true,
        message: err instanceof Error ? err.message : 'Test failed.',
        severity: 'error',
      });
    } finally {
      updateForm(provider, { submitting: false });
    }
  };

  return (
    <Box>
      <Box sx={{
        mb: 3
      }}>
        <Typography variant="h4" component="h1" gutterBottom>
          AI Settings
        </Typography>
      </Box>
      {/* Sub-tabs */}
      <Box sx={{ borderBottom: 1, borderColor: 'divider', mb: 3 }}>
        <Tabs
          value={activeTab}
          onChange={(_e, v: number) => setActiveTab(v)}
          aria-label="AI settings tabs"
        >
          <Tab label="Provider credentials" id="aisettings-tab-0" aria-controls="aisettings-panel-0" />
          <Tab label="Prompt templates" id="aisettings-tab-1" aria-controls="aisettings-panel-1" />
        </Tabs>
      </Box>
      {/* Tab panel 0 - Provider credentials (existing content) */}
      <Box
        role="tabpanel"
        id="aisettings-panel-0"
        aria-labelledby="aisettings-tab-0"
        hidden={activeTab !== 0}
      >
        {activeTab === 0 && (
          <>
            <Alert severity="info" sx={{ mb: 2 }}>
              API keys are stored encrypted at rest (Fernet) and never echoed back
              to the browser after save. Each user manages their own credentials.
            </Alert>

            <Card variant="outlined" sx={{ mb: 3, backgroundColor: 'background.paper' }}>
        <CardHeader
          title="How to use the AI"
          subheader="Three ways the configured provider is exercised today."
          slotProps={{
            title: { variant: 'h6' }
          }}
        />
        <Divider />
        <CardContent>
          <Box component="ol" sx={{ pl: 3, m: 0, '& li': { mb: 1.5 } }}>
            <li>
              <Typography variant="body2">
                <strong>Inside NETMapper - POST /ai/query.</strong> The backend
                gateway forwards your prompt to the connected OpenAI-compatible
                provider with a fixed read-only tool whitelist
                (<code>list_devices</code>, <code>list_switches</code>,
                <code>list_neighbors</code>, <code>list_alerts</code>,
                <code>stats_summary</code>). Every call is audit-logged
                (<code>ai.query</code>) with the provider, model, token count
                and tool names invoked.
              </Typography>
            </li>
            <li>
              <Typography variant="body2">
                <strong>Outside NETMapper.</strong> The key is yours - you can
                use the same provider from any external client (e.g. the
                ChatGPT / Claude / Gemini desktop apps). NETMapper does not
                hijack or proxy outbound traffic; it only calls the provider
                when /ai/query is hit.
              </Typography>
            </li>
            <li>
              <Typography variant="body2">
                <strong>Coverage today.</strong> Chat completion is wired for
                <code> OpenAI</code>, <code>OpenRouter</code>,
                <code> Groq</code>, <code>Microsoft 365 Copilot / Azure OpenAI</code>
                (set Base URL to your endpoint), <code>Local / Ollama</code>,
                <code> Anthropic (Claude)</code> via the native Messages API, and
                <code> Google Gemini</code> via the native generateContent API.
                Each provider is routed through its own adapter on the backend.
              </Typography>
            </li>
          </Box>
          <Alert severity="warning" sx={{ mt: 2 }}>
            Scopes other than <strong>Read-only</strong> are disabled in v0.1.
            Write / remediate actions are not available yet (planned: AI
            write-actions with human-in-the-loop confirmation).
          </Alert>
        </CardContent>
      </Card>

      {loadError && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {loadError}
        </Alert>
      )}

      {loadingConfigs ? (
        <Box
          sx={{
            display: "flex",
            justifyContent: "center",
            mt: 4
          }}>
          <CircularProgress />
        </Box>
      ) : (
        <Grid container spacing={3}>
          {AI_PROVIDERS.map((provider) => {
            const existing = existingConfig(provider.value);
            const form = forms[provider.value];
            const isConnected = existing?.has_key === true;

            return (
              <Grid key={provider.value} size={{ xs: 12, md: 6 }}>
                <Card variant="outlined">
                  <CardHeader
                    title={provider.label}
                    subheader={
                      <Box
                        sx={{
                          display: "flex",
                          flexDirection: "column",
                          gap: 0.5
                        }}>
                        {isConnected ? (
                          <Chip
                            icon={<ConnectedIcon />}
                            label="Connected"
                            color="success"
                            size="small"
                            sx={{ alignSelf: 'flex-start' }}
                          />
                        ) : (
                          <Chip
                            icon={<DisconnectedIcon />}
                            label="Not configured"
                            color="default"
                            size="small"
                            sx={{ alignSelf: 'flex-start' }}
                          />
                        )}
                        {provider.hint && (
                          <Typography variant="caption" sx={{
                            color: "text.secondary"
                          }}>
                            {provider.hint}
                          </Typography>
                        )}
                      </Box>
                    }
                  />
                  <Divider />
                  <CardContent>
                    <Box
                      sx={{
                        display: "flex",
                        flexDirection: "column",
                        gap: 2
                      }}>
                      {/* API Key - masked, never echoed back after save */}
                      <TextField
                        label="API Key"
                        type="password"
                        size="small"
                        fullWidth
                        value={form.apiKey}
                        onChange={(e) =>
                          updateForm(provider.value, { apiKey: e.target.value })
                        }
                        placeholder={isConnected ? '(key stored - paste to replace)' : 'Paste your API key'}
                        slotProps={{
                          htmlInput: {
                            autoComplete: 'new-password',
                            spellCheck: false,
                          }
                        }}
                      />

                      {/* Optional model */}
                      <TextField
                        label="Model (optional)"
                        size="small"
                        fullWidth
                        value={form.model}
                        onChange={(e) =>
                          updateForm(provider.value, { model: e.target.value })
                        }
                        placeholder={
                          provider.value === 'openai'
                            ? 'e.g. gpt-4o or gpt-4o-mini'
                            : provider.value === 'anthropic'
                            ? 'e.g. claude-opus-4-7 or claude-sonnet-4-6'
                            : provider.value === 'gemini'
                            ? 'e.g. gemini-2.0-flash-exp'
                            : provider.value === 'groq'
                            ? 'e.g. llama-3.3-70b-versatile'
                            : provider.value === 'copilot'
                            ? 'e.g. gpt-4o (your Azure deployment name)'
                            : 'e.g. mistralai/Mistral-7B-Instruct-v0.2'
                        }
                        slotProps={{
                          htmlInput: { spellCheck: false }
                        }}
                      />

                      {/* Base URL - only for openrouter + local */}
                      {provider.showBaseUrl && (
                        <TextField
                          label="Base URL (optional)"
                          size="small"
                          fullWidth
                          value={form.baseUrl}
                          onChange={(e) =>
                            updateForm(provider.value, { baseUrl: e.target.value })
                          }
                          placeholder={
                            provider.value === 'local'
                              ? 'e.g. http://localhost:11434/v1'
                              : 'https://openrouter.ai/api/v1'
                          }
                          slotProps={{
                            htmlInput: { spellCheck: false }
                          }}
                        />
                      )}

                      {/* Scope - only read-only selectable in v0.1 */}
                      <Box>
                        <Typography variant="caption" gutterBottom sx={{
                          color: "text.secondary"
                        }}>
                          Scope
                        </Typography>
                        <Select
                          size="small"
                          fullWidth
                          value={form.scope}
                          onChange={(e) =>
                            updateForm(provider.value, { scope: e.target.value })
                          }
                          SelectDisplayProps={
                            { 'data-testid': `scope-select-${provider.value}` } as React.HTMLAttributes<HTMLDivElement>
                          }
                        >
                          {AI_SCOPES.map((s) => (
                            <MenuItem
                              key={s.value}
                              value={s.value}
                              disabled={s.disabled}
                            >
                              <Tooltip
                                title={
                                  s.disabled
                                    ? 'Available in a future release'
                                    : ''
                                }
                                placement="right"
                              >
                                <span>{s.label}</span>
                              </Tooltip>
                            </MenuItem>
                          ))}
                        </Select>
                      </Box>

                      {/* Usage tracking row. Visible whenever a
                          key is connected so the user can tell which
                          credential is actually being exercised. */}
                      {isConnected && existing && (
                        <Box
                          sx={{
                            display: 'flex',
                            flexDirection: 'column',
                            gap: 0.5,
                            p: 1,
                            borderRadius: 1,
                            backgroundColor: 'action.hover',
                          }}
                        >
                          <Box
                            sx={{
                              display: "flex",
                              gap: 2,
                              flexWrap: "wrap"
                            }}>
                            <Typography variant="caption" sx={{
                              color: "text.secondary"
                            }}>
                              <strong>Queries:</strong> {existing.total_queries}
                            </Typography>
                            <Typography variant="caption" sx={{
                              color: "text.secondary"
                            }}>
                              <strong>Tokens in/out:</strong>{' '}
                              {existing.total_tokens_in}/{existing.total_tokens_out}
                            </Typography>
                            <Typography variant="caption" sx={{
                              color: "text.secondary"
                            }}>
                              <strong>Last used:</strong>{' '}
                              {existing.last_used_at
                                ? new Date(existing.last_used_at).toLocaleString()
                                : 'never'}
                            </Typography>
                          </Box>
                          {existing.last_status === 'error' && existing.last_error && (
                            <Typography variant="caption" color="error">
                              Last error: {existing.last_error}
                            </Typography>
                          )}
                          {existing.last_status === 'ok' && (
                            <Typography variant="caption" sx={{
                              color: "success.main"
                            }}>
                              Last attempt OK.
                            </Typography>
                          )}
                        </Box>
                      )}

                      {/* Action buttons */}
                      <Box
                        sx={{
                          display: "flex",
                          gap: 1,
                          justifyContent: "flex-end",
                          flexWrap: "wrap"
                        }}>
                        {isConnected && (
                          <Button
                            variant="outlined"
                            color="primary"
                            size="small"
                            onClick={() => handleTest(provider.value)}
                            disabled={form.submitting}
                            aria-label={`Test ${provider.label} connection`}
                          >
                            {form.submitting ? 'Testing...' : 'Test Connection'}
                          </Button>
                        )}
                        {isConnected && (
                          <Button
                            variant="outlined"
                            color="error"
                            size="small"
                            onClick={() => handleDisconnect(provider.value)}
                            disabled={form.submitting}
                            aria-label={`Disconnect ${provider.label}`}
                          >
                            Disconnect
                          </Button>
                        )}
                        <Button
                          variant="contained"
                          size="small"
                          onClick={() => handleSave(provider.value)}
                          disabled={form.submitting || !form.apiKey.trim()}
                          aria-label={`Save ${provider.label} credentials`}
                        >
                          {form.submitting ? 'Saving...' : 'Save'}
                        </Button>
                      </Box>
                    </Box>
                  </CardContent>
                </Card>
              </Grid>
            );
          })}
        </Grid>
      )}
          </>
        )}
      </Box>
      {/* Tab panel 1 - Prompt templates */}
      <Box
        role="tabpanel"
        id="aisettings-panel-1"
        aria-labelledby="aisettings-tab-1"
        hidden={activeTab !== 1}
      >
        {activeTab === 1 && (
          <AiPromptTemplateLibrary userRole={userRole} />
        )}
      </Box>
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
    </Box>
  );
};
