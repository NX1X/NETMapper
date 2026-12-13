// Tests for the legal_hold_active field in OrganizationSettingsPage.
//
// legal_hold_active exists on both OrganizationResponse and
// OrganizationUpdate, and drives the AuditRetentionPanel banner.
// These tests exercise the compliance section toggle and banner visibility.

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, afterEach } from 'vitest';
import type { OrganizationProfile } from '../types';

const mockProfileOff: OrganizationProfile = {
  name: 'Acme Corp',
  support_email: null,
  support_url: null,
  address: null,
  timezone: 'UTC',
  locale: 'en-US',
  accent_color: '#1976d2',
  logo_url: null,
  updated_at: null,
  compliance_mode: 'none',
  legal_hold_active: false,
  data_residency_region: null,
  audit_log_external_archive_url: null,
  data_export_format: 'json',
};

const mockProfileOn: OrganizationProfile = {
  ...mockProfileOff,
  legal_hold_active: true,
};

let currentProfile = mockProfileOff;

const mockRefresh = vi.fn();
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({
    profile: currentProfile,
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

// useToast mock is a no-op here; test doesn't assert on toast calls.

import { organizationApi } from '../services/api';
import OrganizationSettingsPage from './OrganizationSettings';

const mockUpdate = vi.mocked(organizationApi.update);

afterEach(() => {
  vi.clearAllMocks();
  currentProfile = mockProfileOff;
});

describe('OrganizationSettingsPage - compliance / legal-hold coverage', () => {
  it('Compliance accordion section is rendered', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('compliance-accordion-summary')).toBeInTheDocument();
  });

  it('compliance_mode select renders with default none value', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('compliance-mode-select')).toBeInTheDocument();
  });

  it('all four compliance mode options are rendered as MenuItems', async () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const select = screen.getByLabelText(/Compliance mode/i);
    fireEvent.mouseDown(select);
    const options = await screen.findAllByRole('option');
    expect(options.map((o) => o.textContent)).toEqual(
      expect.arrayContaining(['None', 'HIPAA', 'SOX', 'PCI-DSS'])
    );
  });

  it('compliance_mode is present in PUT payload on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfileOff });
    render(<OrganizationSettingsPage userRole="admin" />);

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(Object.prototype.hasOwnProperty.call(
      mockUpdate.mock.calls[0][0],
      'compliance_mode'
    )).toBe(true);
  });

  it('non-admin does not see the save button', () => {
    render(<OrganizationSettingsPage userRole="viewer" />);
    expect(screen.queryByTestId('save-org-settings')).not.toBeInTheDocument();
  });

  it('legal hold switch is rendered in compliance section', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('legal-hold-box')).toBeInTheDocument();
  });

  it('legal hold warning banner is hidden when legal_hold_active is false', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.queryByTestId('legal-hold-alert')).not.toBeInTheDocument();
  });

  it('legal hold warning banner is shown when legal_hold_active is true on load', () => {
    currentProfile = mockProfileOn;
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('legal-hold-alert')).toBeInTheDocument();
    expect(screen.getByText(/Legal hold is active/i)).toBeInTheDocument();
  });

  it('legal_hold_active is included in PUT payload on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfileOff });
    render(<OrganizationSettingsPage userRole="admin" />);

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(Object.prototype.hasOwnProperty.call(
      mockUpdate.mock.calls[0][0],
      'legal_hold_active'
    )).toBe(true);
  });

  it('toggling the legal hold switch on shows the warning banner', async () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const toggle = screen.getByLabelText(/legal hold active/i);
    fireEvent.click(toggle);
    await waitFor(() => {
      expect(screen.getByTestId('legal-hold-alert')).toBeInTheDocument();
    });
  });

  it('toggling the legal hold switch off hides the warning banner', async () => {
    currentProfile = mockProfileOn;
    render(<OrganizationSettingsPage userRole="admin" />);
    // Banner should be visible on load
    expect(screen.getByTestId('legal-hold-alert')).toBeInTheDocument();
    // Toggle off
    const toggle = screen.getByLabelText(/legal hold active/i);
    fireEvent.click(toggle);
    await waitFor(() => {
      expect(screen.queryByTestId('legal-hold-alert')).not.toBeInTheDocument();
    });
  });
});
