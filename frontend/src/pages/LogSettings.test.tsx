// LogSettings page tests
// What this covers:
//   - Page renders with form fields populated from GET /admin/log-settings
//   - Save calls logSettingsApi.update() with current form values
//   - Retention validation: must be 1-3650
//   - Success snackbar shows on save
//   - Error surfaces when API fails

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LogSettings } from './LogSettings';

const { mockGet, mockUpdate } = vi.hoisted(() => ({
  mockGet: vi.fn(),
  mockUpdate: vi.fn(),
}));

vi.mock('../services/api', () => ({
  logSettingsApi: {
    get: mockGet,
    update: mockUpdate,
  },
}));

const MOCK_SETTINGS = {
  id: 1,
  level: 'INFO' as const,
  retention_days: 30,
  updated_at: '2026-05-01T12:00:00Z',
  updated_by: null,
};

afterEach(() => {
  vi.clearAllMocks();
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
