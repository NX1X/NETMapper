// Tests for the Security accordion in OrganizationSettingsPage.
// Covers: field rendering, editing, and PUT body inclusion for all
// security fields.

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, afterEach } from 'vitest';
import type { OrganizationProfile } from '../types';

const mockProfile: OrganizationProfile = {
  name: 'Acme Corp',
  support_email: null,
  support_url: null,
  address: null,
  timezone: 'UTC',
  locale: 'en-US',
  accent_color: '#1976d2',
  logo_url: null,
  updated_at: null,
  password_min_length: 12,
  password_require_uppercase: true,
  password_require_lowercase: true,
  password_require_digit: true,
  password_require_symbol: false,
  password_max_age_days: 0,
  password_history_count: 0,
  session_idle_timeout_minutes: 60,
  session_absolute_timeout_minutes: 480,
  admin_ip_allowlist: ['10.0.0.0/8'],
};

const mockRefresh = vi.fn();
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({
    profile: mockProfile,
    loading: false,
    error: null,
    refresh: mockRefresh,
  }),
  _resetOrganizationCache: vi.fn(),
}));

vi.mock('../services/api', async () => {
  const actual = await vi.importActual<typeof import('../services/api')>('../services/api');
  return {
    ...actual,
    organizationApi: {
      get: vi.fn(),
      update: vi.fn(),
      uploadLogo: vi.fn(),
      clearLogo: vi.fn(),
    },
  };
});

vi.mock('../hooks/useToast', () => ({
  useToast: () => vi.fn(),
}));

import { organizationApi } from '../services/api';
import OrganizationSettingsPage from './OrganizationSettings';

const mockUpdate = vi.mocked(organizationApi.update);

afterEach(() => {
  vi.clearAllMocks();
});

describe('OrganizationSettingsPage - Security accordion', () => {
  it('renders the password min length field with current value', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const input = screen.getByTestId('password-min-length-input') as HTMLInputElement;
    expect(input).toBeInTheDocument();
    expect(input.value).toBe('12');
  });

  it('renders the admin IP allowlist with current value joined by newline', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const input = screen.getByTestId('admin-ip-allowlist-input') as HTMLTextAreaElement;
    expect(input.value).toContain('10.0.0.0/8');
  });

  it('updates password_min_length and includes it in PUT body', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    const input = screen.getByTestId('password-min-length-input') as HTMLInputElement;
    fireEvent.change(input, { target: { value: '16' } });

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(mockUpdate.mock.calls[0][0].password_min_length).toBe(16);
  });

  // The backend stores these settings but does not enforce them yet, so the
  // page must not offer them as working controls.
  it('does not render the settings the backend does not enforce', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    for (const id of [
      'session-idle-timeout-input',
      'session-absolute-timeout-input',
      'password-max-age-input',
      'password-history-count-input',
    ]) {
      expect(screen.queryByTestId(id)).toBeNull();
    }
    expect(screen.queryByLabelText(/session (idle|absolute) timeout/i)).toBeNull();
    expect(screen.queryByLabelText(/password (max age|history)/i)).toBeNull();
  });

  it('leaves the stored unenforced settings out of the PUT body', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    const body = mockUpdate.mock.calls[0][0];
    expect(body).not.toHaveProperty('session_idle_timeout_minutes');
    expect(body).not.toHaveProperty('session_absolute_timeout_minutes');
    expect(body).not.toHaveProperty('password_max_age_days');
    expect(body).not.toHaveProperty('password_history_count');
  });

  it('parses admin_ip_allowlist textarea into array on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    const input = screen.getByTestId('admin-ip-allowlist-input') as HTMLTextAreaElement;
    fireEvent.change(input, { target: { value: '192.168.1.0/24\n10.0.0.0/8' } });

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    const allowlist = mockUpdate.mock.calls[0][0].admin_ip_allowlist;
    expect(allowlist).toContain('192.168.1.0/24');
    expect(allowlist).toContain('10.0.0.0/8');
  });
});
