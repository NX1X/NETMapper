// Tests for the Operations accordion in OrganizationSettingsPage.
// Covers: field rendering, editing, and PUT body inclusion for
// the operations fields.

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
  notifications_per_hour_cap: 0,
  outbound_email_signature_md: 'Sent by NETMapper',
  discovery_subnet_allowlist: ['10.0.0.0/8'],
  discovery_subnet_blocklist: ['192.168.99.0/24'],
  default_device_tags: ['managed', 'prod'],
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

describe('OrganizationSettingsPage - Operations accordion', () => {
  it('renders notifications_per_hour_cap with current value', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const input = screen.getByTestId('notifications-cap-input') as HTMLInputElement;
    expect(input.value).toBe('0');
  });

  it('renders outbound_email_signature_md with current value', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const input = screen.getByTestId('email-signature-input') as HTMLTextAreaElement;
    expect(input.value).toBe('Sent by NETMapper');
  });

  // Scans do not apply the discovery subnet lists yet, so the page must not
  // offer them as working controls.
  it('does not render the discovery subnet allowlist or blocklist', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.queryByTestId('discovery-allowlist-input')).toBeNull();
    expect(screen.queryByTestId('discovery-blocklist-input')).toBeNull();
    expect(screen.queryByLabelText(/discovery subnet/i)).toBeNull();
  });

  it('updates notifications_per_hour_cap and includes it in PUT body', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    const input = screen.getByTestId('notifications-cap-input') as HTMLInputElement;
    fireEvent.change(input, { target: { value: '100' } });

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(mockUpdate.mock.calls[0][0].notifications_per_hour_cap).toBe(100);
  });

  it('updates outbound_email_signature_md and includes it in PUT body', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    const input = screen.getByTestId('email-signature-input') as HTMLTextAreaElement;
    fireEvent.change(input, { target: { value: 'My new signature' } });

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(mockUpdate.mock.calls[0][0].outbound_email_signature_md).toBe('My new signature');
  });

  it('leaves the stored discovery subnet lists out of the PUT body', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    const body = mockUpdate.mock.calls[0][0];
    expect(body).not.toHaveProperty('discovery_subnet_allowlist');
    expect(body).not.toHaveProperty('discovery_subnet_blocklist');
  });

  it('parses default_device_tags textarea into array on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    const input = screen.getByTestId('default-device-tags-input') as HTMLTextAreaElement;
    fireEvent.change(input, { target: { value: 'managed\nprod\ncore' } });

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    const tags = mockUpdate.mock.calls[0][0].default_device_tags;
    expect(tags).toContain('managed');
    expect(tags).toContain('core');
  });
});
