// Tests for OrganizationSettingsPage read-only state.
// Non-admin users see disabled fields and a read-only alert.
// Admin users do not see the alert and see enabled fields.

import { render, screen } from '@testing-library/react';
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
  session_idle_timeout_minutes: 60,
  compliance_mode: 'none',
};

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({
    profile: mockProfile,
    loading: false,
    error: null,
    refresh: vi.fn(),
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

import OrganizationSettingsPage from './OrganizationSettings';

afterEach(() => {
  vi.clearAllMocks();
});

describe('OrganizationSettingsPage - read-only state', () => {
  it('shows read-only alert for non-admin user', () => {
    render(<OrganizationSettingsPage userRole="viewer" />);
    expect(screen.getByTestId('read-only-alert')).toBeInTheDocument();
    expect(screen.getByText(/read-only - admin role required to edit/i)).toBeInTheDocument();
  });

  it('does not show the save button for non-admin user', () => {
    render(<OrganizationSettingsPage userRole="viewer" />);
    expect(screen.queryByTestId('save-org-settings')).not.toBeInTheDocument();
  });

  it('org name input is disabled for non-admin user', () => {
    render(<OrganizationSettingsPage userRole="viewer" />);
    const input = screen.getByTestId('org-name-input') as HTMLInputElement;
    expect(input.disabled).toBe(true);
  });

  it('security fields are disabled for non-admin user', () => {
    render(<OrganizationSettingsPage userRole="viewer" />);
    const input = screen.getByTestId('password-min-length-input') as HTMLInputElement;
    expect(input.disabled).toBe(true);
  });

  it('does not show read-only alert for admin user', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.queryByTestId('read-only-alert')).not.toBeInTheDocument();
  });

  it('shows save button for admin user', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('save-org-settings')).toBeInTheDocument();
  });

  it('org name input is enabled for admin user', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const input = screen.getByTestId('org-name-input') as HTMLInputElement;
    expect(input.disabled).toBe(false);
  });
});
