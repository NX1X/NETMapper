// LogSettings page tests
// What this covers:
//   - Page renders with form fields populated from GET /admin/log-settings
//   - Save calls logSettingsApi.update() with current form values
//   - Retention validation: must be 1-3650
//   - Success snackbar shows on save
//   - Error surfaces when API fails
//   - Audit retention and .env: the field shows the value in force, a level
//     save does not send retention_days, "Use .env value" sends null, and the
//     field is read-only under NETMAPPER_SETTINGS_ENV_LOCK

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LogSettings } from './LogSettings';
import type { AuditRetentionInfo } from '../types';

const { mockGet, mockUpdate, mockGetRetention } = vi.hoisted(() => ({
  mockGet: vi.fn(),
  mockUpdate: vi.fn(),
  mockGetRetention: vi.fn(),
}));

vi.mock('../services/api', () => ({
  logSettingsApi: {
    get: mockGet,
    update: mockUpdate,
  },
  auditLogApi: {
    getRetention: mockGetRetention,
  },
}));

const MOCK_SETTINGS = {
  id: 1,
  level: 'INFO' as const,
  retention_days: 30,
  updated_at: '2026-05-01T12:00:00Z',
  updated_by: null,
};

function retention(over: Partial<AuditRetentionInfo> = {}): AuditRetentionInfo {
  return {
    retention_days: 30,
    source: 'db',
    env_set: false,
    env_value: null,
    env_locked: false,
    saved: false,
    last_prune_at: null,
    last_prune_count: null,
    legal_hold_active: false,
    ...over,
  };
}

beforeEach(() => {
  mockGetRetention.mockResolvedValue(retention());
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('<LogSettings /> - audit retention and .env', () => {
  it('shows the .env value in force and says a saved value wins', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    mockGetRetention.mockResolvedValue(
      retention({ retention_days: 365, source: 'env', env_set: true, env_value: 365 }),
    );
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.getByLabelText(/retention/i)).toHaveValue(365);
    });
    expect(screen.getByTestId('retention-env-note').textContent).toBe(
      'Set in .env as NETMAPPER_AUDIT_RETENTION_DAYS. A value saved here wins.',
    );
    expect(screen.queryByRole('button', { name: /use \.env value/i })).toBeNull();
  });

  it('a level-only save does not send retention_days', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    mockUpdate.mockResolvedValueOnce({ ...MOCK_SETTINGS, level: 'ERROR' });
    mockGetRetention.mockResolvedValue(
      retention({ retention_days: 365, source: 'env', env_set: true, env_value: 365 }),
    );
    const user = userEvent.setup();
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.getByLabelText(/retention/i)).toHaveValue(365);
    });
    await user.click(screen.getByRole('button', { name: /save log settings/i }));
    await waitFor(() => {
      expect(mockUpdate).toHaveBeenCalledWith({ level: 'INFO' });
    });
  });

  it('"Use .env value" sends null when a saved value overrides .env', async () => {
    mockGet.mockResolvedValueOnce({ ...MOCK_SETTINGS, retention_days: 120 });
    mockUpdate.mockResolvedValueOnce({ ...MOCK_SETTINGS, retention_days: 120 });
    mockGetRetention.mockResolvedValueOnce(
      retention({
        retention_days: 120,
        source: 'db',
        env_set: true,
        env_value: 365,
        saved: true,
      }),
    );
    mockGetRetention.mockResolvedValueOnce(
      retention({ retention_days: 365, source: 'env', env_set: true, env_value: 365 }),
    );
    const user = userEvent.setup();
    render(<LogSettings />);
    const note = await screen.findByTestId('retention-env-note');
    expect(note.textContent).toMatch(/Overrides \.env value 365\./);
    await user.click(screen.getByRole('button', { name: /use \.env value/i }));
    await waitFor(() => {
      expect(mockUpdate).toHaveBeenCalledWith({ retention_days: null });
    });
    await waitFor(() => {
      expect(screen.getByLabelText(/retention/i)).toHaveValue(365);
    });
  });

  it('is read-only under the lock', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    mockGetRetention.mockResolvedValue(
      retention({
        retention_days: 365,
        source: 'env',
        env_set: true,
        env_value: 365,
        env_locked: true,
      }),
    );
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.getByLabelText(/retention/i)).toBeDisabled();
    });
    expect(screen.getByTestId('retention-env-note').textContent).toMatch(
      /Locked by NETMAPPER_SETTINGS_ENV_LOCK/,
    );
  });
});

describe('<LogSettings /> - page structure', () => {
  it('renders the page heading after loading', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /log settings/i, level: 1 })).toBeInTheDocument();
    });
  });

  it('shows the multi-worker warning Alert', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.getByText(/multi-worker deployments/i)).toBeInTheDocument();
    });
  });

  it('renders the log level select with current value', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    render(<LogSettings />);
    await waitFor(() => {
      // The select renders the current level value in the DOM
      expect(screen.getByText('INFO')).toBeInTheDocument();
    });
  });

  it('renders the retention_days input with current value', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    render(<LogSettings />);
    await waitFor(() => {
      const input = screen.getByLabelText(/retention/i);
      expect(input).toHaveValue(30);
    });
  });

  it('shows load error when API fails', async () => {
    mockGet.mockRejectedValueOnce(new Error('Not authorized'));
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.getByText(/not authorized/i)).toBeInTheDocument();
    });
  });
});

describe('<LogSettings /> - form save', () => {
  it('Save button calls logSettingsApi.update with current form values', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    mockUpdate.mockResolvedValueOnce({ ...MOCK_SETTINGS, level: 'WARNING', retention_days: 60 });

    const user = userEvent.setup();
    render(<LogSettings />);

    await waitFor(() => {
      expect(screen.getByLabelText(/retention/i)).toBeInTheDocument();
    });

    // Change retention days
    const retentionInput = screen.getByLabelText(/retention/i);
    await user.clear(retentionInput);
    await user.type(retentionInput, '60');

    await user.click(screen.getByRole('button', { name: /save log settings/i }));

    await waitFor(() => {
      expect(mockUpdate).toHaveBeenCalledWith(
        expect.objectContaining({ retention_days: 60 })
      );
    });
  });

  it('shows success snackbar after save', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    mockUpdate.mockResolvedValueOnce(MOCK_SETTINGS);

    const user = userEvent.setup();
    render(<LogSettings />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /save log settings/i })).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /save log settings/i }));

    await waitFor(() => {
      expect(screen.getByText(/log settings saved successfully/i)).toBeInTheDocument();
    });
  });

  it('shows error snackbar when save fails', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    mockUpdate.mockRejectedValueOnce(new Error('Server error'));

    const user = userEvent.setup();
    render(<LogSettings />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /save log settings/i })).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /save log settings/i }));

    await waitFor(() => {
      expect(screen.getByText(/server error/i)).toBeInTheDocument();
    });
  });

  it('retention < 1 shows validation error without calling API', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);

    const user = userEvent.setup();
    render(<LogSettings />);

    await waitFor(() => {
      expect(screen.getByLabelText(/retention/i)).toBeInTheDocument();
    });

    const retentionInput = screen.getByLabelText(/retention/i);
    await user.clear(retentionInput);
    await user.type(retentionInput, '0');

    await user.click(screen.getByRole('button', { name: /save log settings/i }));

    expect(mockUpdate).not.toHaveBeenCalled();
    expect(screen.getByText(/1-3650/i)).toBeInTheDocument();
  });

  it('retention > 3650 shows validation error without calling API', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);

    const user = userEvent.setup();
    render(<LogSettings />);

    await waitFor(() => {
      expect(screen.getByLabelText(/retention/i)).toBeInTheDocument();
    });

    const retentionInput = screen.getByLabelText(/retention/i);
    await user.clear(retentionInput);
    await user.type(retentionInput, '9999');

    await user.click(screen.getByRole('button', { name: /save log settings/i }));

    expect(mockUpdate).not.toHaveBeenCalled();
    expect(screen.getByText(/1-3650/i)).toBeInTheDocument();
  });
});

describe('<LogSettings /> - updated_at / updated_by display', () => {
  it('shows updated_at as a localised date string', async () => {
    mockGet.mockResolvedValueOnce(MOCK_SETTINGS);
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.getByText(/last updated/i)).toBeInTheDocument();
    });
  });

  it('shows updated_by when set', async () => {
    mockGet.mockResolvedValueOnce({ ...MOCK_SETTINGS, updated_by: 3 });
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.getByText(/updated by user id: 3/i)).toBeInTheDocument();
    });
  });

  it('hides updated_by when null', async () => {
    mockGet.mockResolvedValueOnce({ ...MOCK_SETTINGS, updated_by: null });
    render(<LogSettings />);
    await waitFor(() => {
      expect(screen.queryByText(/updated by/i)).not.toBeInTheDocument();
    });
  });
});
