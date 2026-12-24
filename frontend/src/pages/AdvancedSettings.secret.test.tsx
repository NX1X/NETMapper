// Tests for the write-only secret row (metrics token) and the read-only audit
// retention card on the Advanced settings tab.
//
// The contract: a secret's value is never rendered (the API never sends it),
// the field shows only "set" / "not set", a typed value is sent once and then
// dropped from the form, Remove sends an empty string, and audit retention is
// only shown and linked, never edited here.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AdvancedSettings } from './AdvancedSettings';
import type { AdminSetting } from '../services/api';

vi.mock('../services/api', () => ({
  adminSettingsApi: {
    list: vi.fn(),
    update: vi.fn(),
  },
  auditLogApi: {
    getRetention: vi.fn(),
  },
}));

const { adminSettingsApi, auditLogApi } = await import('../services/api');

function token(over: Partial<AdminSetting> = {}): AdminSetting {
  return {
    key: 'metrics_token',
    group: 'Monitoring',
    label: 'Metrics bearer token',
    help: 'When set, GET /metrics requires a bearer token.',
    type: 'str',
    value: null,
    default: null,
    source: 'default',
    pinned_by_env: false,
    env_var: 'NETMAPPER_METRICS_TOKEN',
    minimum: null,
    maximum: null,
    choices: null,
    restart_required: false,
    secret: true,
    is_set: false,
    ...over,
  };
}

beforeEach(() => {
  vi.mocked(adminSettingsApi.list).mockResolvedValue({ settings: [token()] });
  vi.mocked(auditLogApi.getRetention).mockResolvedValue({
    retention_days: 90,
    source: 'default',
    last_prune_at: null,
    last_prune_count: null,
    legal_hold_active: false,
  });
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('AdvancedSettings secret row', () => {
  it('shows "not set" and an empty password field', async () => {
    render(<AdvancedSettings />);
    const input = (await screen.findByLabelText('Metrics bearer token')) as HTMLInputElement;
    expect(input.type).toBe('password');
    expect(input.value).toBe('');
    expect(screen.getByTestId('secret-status-metrics_token').textContent).toBe('not set');
    expect(screen.queryByRole('button', { name: /remove/i })).toBeNull();
  });

  it('shows "set" without any value when one is configured', async () => {
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [token({ is_set: true, source: 'database' })],
    });
    render(<AdvancedSettings />);
    const input = (await screen.findByLabelText('Metrics bearer token')) as HTMLInputElement;
    expect(input.value).toBe('');
    expect(screen.getByTestId('secret-status-metrics_token').textContent).toBe('set');
  });

  it('sends a typed token once and clears the field after saving', async () => {
    const user = userEvent.setup();
    vi.mocked(adminSettingsApi.update).mockResolvedValue({
      settings: [token({ is_set: true, source: 'database' })],
    });
    render(<AdvancedSettings />);
    const input = await screen.findByLabelText('Metrics bearer token');
    await user.type(input, 'a-new-metrics-token-123456');
    await user.click(await screen.findByRole('button', { name: /save 1 change/i }));

    await waitFor(() =>
      expect(adminSettingsApi.update).toHaveBeenCalledWith({
        metrics_token: 'a-new-metrics-token-123456',
      }),
    );
    await waitFor(() =>
      expect((screen.getByLabelText('Metrics bearer token') as HTMLInputElement).value).toBe(''),
    );
    expect(screen.getByTestId('secret-status-metrics_token').textContent).toBe('set');
  });

  it('Remove sends an empty string', async () => {
    const user = userEvent.setup();
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [token({ is_set: true, source: 'database' })],
    });
    vi.mocked(adminSettingsApi.update).mockResolvedValue({ settings: [token()] });
    render(<AdvancedSettings />);
    await user.click(await screen.findByRole('button', { name: /remove/i }));
    expect(screen.getByText('will be removed')).toBeTruthy();
    await user.click(await screen.findByRole('button', { name: /save 1 change/i }));
    await waitFor(() =>
      expect(adminSettingsApi.update).toHaveBeenCalledWith({ metrics_token: '' }),
    );
  });

  it('is read-only when the lock pins it', async () => {
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [
        token({
          is_set: true,
          source: 'env',
          pinned_by_env: true,
          env_set: true,
          env_locked: true,
        }),
      ],
    });
    render(<AdvancedSettings />);
    const input = (await screen.findByLabelText('Metrics bearer token')) as HTMLInputElement;
    expect(input.disabled).toBe(true);
    expect(screen.queryByRole('button', { name: /remove/i })).toBeNull();
    expect(screen.getByTestId('env-note-metrics_token').textContent).toMatch(
      /Locked by NETMAPPER_SETTINGS_ENV_LOCK/,
    );
  });

  it('can replace an .env token when the lock is off', async () => {
    const user = userEvent.setup();
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [token({ is_set: true, source: 'env', env_set: true })],
    });
    render(<AdvancedSettings />);
    const input = (await screen.findByLabelText('Metrics bearer token')) as HTMLInputElement;
    expect(input.disabled).toBe(false);
    expect(screen.getByTestId('env-note-metrics_token').textContent).toBe(
      'Set in .env as NETMAPPER_METRICS_TOKEN. A value saved here wins.',
    );
    // The token comes from .env, so there is no stored one to remove.
    expect(screen.queryByRole('button', { name: /remove/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /use \.env value/i })).toBeNull();
    await user.type(input, 'a-new-metrics-token-123456');
    await user.click(await screen.findByRole('button', { name: /save 1 change/i }));
    await waitFor(() =>
      expect(adminSettingsApi.update).toHaveBeenCalledWith({
        metrics_token: 'a-new-metrics-token-123456',
      }),
    );
  });

  it('"Use .env value" clears a stored token that overrides .env', async () => {
    const user = userEvent.setup();
    vi.mocked(adminSettingsApi.list).mockResolvedValue({
      settings: [token({ is_set: true, source: 'database', env_set: true })],
    });
    vi.mocked(adminSettingsApi.update).mockResolvedValue({
      settings: [token({ is_set: true, source: 'env', env_set: true })],
    });
    render(<AdvancedSettings />);
    // The .env value of a secret is never shown.
    const note = await screen.findByTestId('env-note-metrics_token');
    expect(note.textContent).not.toMatch(/Overrides/);
    await user.click(screen.getByRole('button', { name: /use \.env value/i }));
    expect(screen.getByText('will use .env value')).toBeTruthy();
    await user.click(await screen.findByRole('button', { name: /save 1 change/i }));
    await waitFor(() =>
      expect(adminSettingsApi.update).toHaveBeenCalledWith({ metrics_token: '' }),
    );
  });
});

describe('AdvancedSettings audit retention card', () => {
  it('shows the effective retention and links to the Logs page', async () => {
    render(<AdvancedSettings />);
    const card = await screen.findByTestId('audit-retention-card');
    expect(await screen.findByText(/Current: 90 days \(default\)/)).toBeTruthy();
    const link = screen.getByRole('link', { name: /open logs settings/i });
    expect(link.getAttribute('href')).toBe('#/log-settings');
    expect(card.querySelector('input')).toBeNull();
  });

  it('says when the lock makes the .env value win', async () => {
    vi.mocked(auditLogApi.getRetention).mockResolvedValue({
      retention_days: 365,
      source: 'env',
      env_set: true,
      env_value: 365,
      env_locked: true,
      saved: false,
      last_prune_at: null,
      last_prune_count: null,
      legal_hold_active: false,
    });
    render(<AdvancedSettings />);
    expect(
      await screen.findByText(/365 days \(set by NETMAPPER_AUDIT_RETENTION_DAYS in \.env, locked by NETMAPPER_SETTINGS_ENV_LOCK\)/),
    ).toBeTruthy();
  });

  it('still links when the retention call fails', async () => {
    vi.mocked(auditLogApi.getRetention).mockRejectedValue(new Error('nope'));
    render(<AdvancedSettings />);
    expect(await screen.findByRole('link', { name: /open logs settings/i })).toBeTruthy();
  });
});
