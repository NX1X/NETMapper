// Tests for the AISettings page.
//
// Coverage targets:
//   - Provider card shows "Connected" badge when has_key=true
//   - Provider card shows "Not configured" badge when has_key=false
//   - Save button calls POST /me/ai-configs when no existing config
//   - Save button calls PATCH /me/ai-configs/{id} when config exists
//   - api_key field is cleared after save (never re-displayed)
//   - Disconnect button calls DELETE /me/ai-configs/{id}
//   - Scope dropdown: only read-only is enabled; others are disabled

import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AISettings } from './AISettings';
import type { UserAIConfig } from '../types';
import { renderFast } from '../test/fastMui';

vi.mock('../services/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../services/api')>();
  return {
    ...actual,
    aiConfigApi: {
      list: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      delete: vi.fn(),
      // Test Connection button.
      test: vi.fn(),
    },
  };
});

import { aiConfigApi } from '../services/api';
const mockList = aiConfigApi.list as ReturnType<typeof vi.fn>;
const mockCreate = aiConfigApi.create as ReturnType<typeof vi.fn>;
const mockUpdate = aiConfigApi.update as ReturnType<typeof vi.fn>;
const mockDelete = aiConfigApi.delete as ReturnType<typeof vi.fn>;

const makeConfig = (overrides: Partial<UserAIConfig> = {}): UserAIConfig => ({
  id: 1,
  user_id: 42,
  provider: 'openai',
  has_key: true,
  model: null,
  base_url: null,
  scope: 'read-only',
  is_active: true,
  created_at: '2026-05-27T00:00:00Z',
  updated_at: '2026-05-27T00:00:00Z',
  // Usage-tracking fields - include defaults so the type is satisfied.
  last_used_at: null,
  total_queries: 0,
  total_tokens_in: 0,
  total_tokens_out: 0,
  last_status: null,
  last_error: null,
  ...overrides,
});

describe('<AISettings />', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockList.mockResolvedValue([]);
    mockCreate.mockResolvedValue(makeConfig());
    mockUpdate.mockResolvedValue(makeConfig());
    mockDelete.mockResolvedValue(undefined);
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('renders the page heading and info alert', async () => {
    render(<AISettings />);
    expect(screen.getByRole('heading', { name: /ai settings/i })).toBeInTheDocument();
    // The info alert shows the encrypted-at-rest notice. Match the actual component text.
    await waitFor(() => {
      expect(screen.getByText(/API keys are stored encrypted at rest/i)).toBeInTheDocument();
    });
  });

  it('shows "Not configured" for all providers when no configs exist', async () => {
    render(<AISettings />);

    await waitFor(() => {
      const notConfigured = screen.getAllByText('Not configured');
      // 7 providers (openai, anthropic, openrouter, local, copilot, gemini, groq)
      // -> 7 "Not configured" chips
      expect(notConfigured.length).toBe(7);
    });
  });

  it('shows "Connected" badge when a provider has_key=true', async () => {
    mockList.mockResolvedValue([makeConfig({ provider: 'openai', has_key: true })]);

    render(<AISettings />);

    await waitFor(() => {
      expect(screen.getByText('Connected')).toBeInTheDocument();
    });
    // The other 6 providers should still show Not configured (7 total - 1 connected)
    expect(screen.getAllByText('Not configured').length).toBe(6);
  });

  // The save tests paste a key with one change event and click with
  // fireEvent. Typing key by key with user-event re-rendered all seven
  // provider cards per keystroke and made these the slowest tests here.
  // renderFast() turns off MUI transitions and ripples (src/test/fastMui.tsx).
  it('Save button calls POST /me/ai-configs when no existing config', async () => {
    renderFast(<AISettings />);

    expect(await screen.findAllByText('Not configured')).toHaveLength(7);

    // Paste into the first API key field (OpenAI card)
    const keyInputs = screen.getAllByPlaceholderText(/paste your api key/i);
    fireEvent.change(keyInputs[0], { target: { value: 'sk-test-key' } });

    fireEvent.click(screen.getByRole('button', { name: /save openai.*credentials/i }));

    await waitFor(() => {
      expect(mockCreate).toHaveBeenCalledWith(
        expect.objectContaining({ provider: 'openai', api_key: 'sk-test-key' })
      );
    });
  });

  it('api_key field is cleared after successful save', async () => {
    renderFast(<AISettings />);

    expect(await screen.findAllByText('Not configured')).toHaveLength(7);

    const keyInputs = screen.getAllByPlaceholderText(/paste your api key/i);
    fireEvent.change(keyInputs[0], { target: { value: 'sk-test-key' } });

    fireEvent.click(screen.getByRole('button', { name: /save openai.*credentials/i }));

    // API key field should be cleared after save.
    await waitFor(() => {
      expect(keyInputs[0]).toHaveValue('');
    });
    expect(mockCreate).toHaveBeenCalledTimes(1);
  });

  it('Save calls PATCH when config already exists', async () => {
    mockList.mockResolvedValue([makeConfig({ provider: 'openai', has_key: true })]);

    renderFast(<AISettings />);

    expect(await screen.findByText('Connected')).toBeInTheDocument();

    // The key input for OpenAI shows placeholder for replacement.
    const keyInput = screen.getByPlaceholderText(/key stored - paste to replace/i);
    fireEvent.change(keyInput, { target: { value: 'sk-new-key' } });

    fireEvent.click(screen.getByRole('button', { name: /save openai.*credentials/i }));

    await waitFor(() => {
      expect(mockUpdate).toHaveBeenCalledWith(
        1,
        expect.objectContaining({ api_key: 'sk-new-key' })
      );
    });
  });

  it('Disconnect calls DELETE /me/ai-configs/{id}', async () => {
    mockList.mockResolvedValue([makeConfig({ provider: 'openai', has_key: true })]);
    const user = userEvent.setup();

    render(<AISettings />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /disconnect openai/i })).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /disconnect openai/i }));

    await waitFor(() => {
      expect(mockDelete).toHaveBeenCalledWith(1);
    });
  });

  it('scope dropdown: only read-only is enabled, others are disabled', async () => {
    render(<AISettings />);

    await waitFor(() => {
      expect(screen.getAllByText('Not configured').length).toBe(7);
    });

    // A Provider selector combobox comes before the per-provider scope
    // selects. Open the scope select for the OpenAI card specifically
    // using its data-testid to disambiguate.
    const openAiScopeSelect = screen.getByTestId('scope-select-openai');
    fireEvent.mouseDown(openAiScopeSelect);

    // After opening, the dropdown renders options in a portal.
    // MUI renders disabled MenuItem with aria-disabled="true".
    await waitFor(() => {
      // There will be multiple "Read-only" labels (one cloned per select rendered),
      // but in the opened listbox the option should appear.
      const options = screen.getAllByRole('option');
      const readOnlyOption = options.find((o) => o.textContent?.includes('Read-only'));
      expect(readOnlyOption).toBeTruthy();
      expect(readOnlyOption?.getAttribute('aria-disabled')).not.toBe('true');

      const suggestOption = options.find((o) => o.textContent?.includes('Suggest action'));
      expect(suggestOption).toBeTruthy();
      expect(suggestOption?.getAttribute('aria-disabled')).toBe('true');
    });
  });
});
