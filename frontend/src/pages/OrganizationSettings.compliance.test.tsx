// Tests for the Compliance accordion in OrganizationSettingsPage.
// Covers: field rendering, editing, and PUT body inclusion for
// compliance fields.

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
  compliance_mode: 'none',
  legal_hold_active: false,
  data_residency_region: null,
  audit_log_external_archive_url: null,
  data_export_format: 'json',
};

const mockRefresh = vi.fn();
const mockPushToast = vi.fn();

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
  useToast: () => mockPushToast,
}));

import { organizationApi } from '../services/api';
import OrganizationSettingsPage from './OrganizationSettings';

const mockUpdate = vi.mocked(organizationApi.update);

afterEach(() => {
  vi.clearAllMocks();
});

describe('OrganizationSettingsPage - Compliance accordion', () => {
  it('renders the compliance mode select', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('compliance-mode-select')).toBeInTheDocument();
  });

  it('shows the Compliance accordion summary', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('compliance-accordion-summary')).toBeInTheDocument();
  });

  it('includes compliance_mode in PUT body on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(mockUpdate.mock.calls[0][0].compliance_mode).toBe('none');
  });

  it('lists all four compliance mode options', async () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const select = screen.getByLabelText(/Compliance mode/i);
    fireEvent.mouseDown(select);
    const options = await screen.findAllByRole('option');
    expect(options.map((o) => o.textContent)).toEqual(
      expect.arrayContaining(['None', 'HIPAA', 'SOX', 'PCI-DSS'])
    );
  });

  // legal_hold_active
  it('renders the legal hold switch', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('legal-hold-box')).toBeInTheDocument();
  });

  it('does not show the legal hold warning banner when hold is off', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.queryByTestId('legal-hold-alert')).not.toBeInTheDocument();
  });

  it('shows legal hold warning banner when switch is toggled on', async () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const legalHoldSwitch = screen.getByLabelText(/legal hold active/i);
    fireEvent.click(legalHoldSwitch);
    await waitFor(() => {
      expect(screen.getByTestId('legal-hold-alert')).toBeInTheDocument();
    });
    expect(screen.getByText(/Legal hold is active/i)).toBeInTheDocument();
  });

  it('hides legal hold banner when switch is toggled back off', async () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const legalHoldSwitch = screen.getByLabelText(/legal hold active/i);
    // Turn on
    fireEvent.click(legalHoldSwitch);
    await waitFor(() => expect(screen.getByTestId('legal-hold-alert')).toBeInTheDocument());
    // Turn off
    fireEvent.click(legalHoldSwitch);
    await waitFor(() => expect(screen.queryByTestId('legal-hold-alert')).not.toBeInTheDocument());
  });

  it('includes legal_hold_active in PUT body on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(Object.prototype.hasOwnProperty.call(
      mockUpdate.mock.calls[0][0],
      'legal_hold_active'
    )).toBe(true);
  });

  // data_residency_region
  it('renders the data residency region input', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('data-residency-region-input')).toBeInTheDocument();
  });

  it('includes data_residency_region in PUT body on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    const regionInput = screen.getByTestId('data-residency-region-input');
    fireEvent.change(regionInput, { target: { value: 'eu-west' } });

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(mockUpdate.mock.calls[0][0].data_residency_region).toBe('eu-west');
  });

  it('surfaces backend 422 for invalid data_residency_region as a toast', async () => {
    mockUpdate.mockRejectedValueOnce(new Error('data_residency_region: invalid format'));
    render(<OrganizationSettingsPage userRole="admin" />);

    const regionInput = screen.getByTestId('data-residency-region-input');
    fireEvent.change(regionInput, { target: { value: 'INVALID' } });

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    await waitFor(() => expect(mockPushToast).toHaveBeenCalledWith(
      expect.stringContaining('data_residency_region'),
      'error'
    ));
  });

  // audit_log_external_archive_url
  it('renders the archive URL input', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('archive-url-input')).toBeInTheDocument();
  });

  it('includes audit_log_external_archive_url in PUT body on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    const urlInput = screen.getByTestId('archive-url-input');
    fireEvent.change(urlInput, { target: { value: 's3://my-bucket/archives/' } });

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(mockUpdate.mock.calls[0][0].audit_log_external_archive_url).toBe('s3://my-bucket/archives/');
  });

  // data_export_format
  it('renders the data export format select', () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    expect(screen.getByTestId('data-export-format-select')).toBeInTheDocument();
  });

  it('includes data_export_format in PUT body on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile });
    render(<OrganizationSettingsPage userRole="admin" />);

    fireEvent.click(screen.getByTestId('save-org-settings'));
    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    expect(Object.prototype.hasOwnProperty.call(
      mockUpdate.mock.calls[0][0],
      'data_export_format'
    )).toBe(true);
  });

  it('lists all three export format options', async () => {
    render(<OrganizationSettingsPage userRole="admin" />);
    const select = screen.getByLabelText(/Default data export format/i);
    fireEvent.mouseDown(select);
    const options = await screen.findAllByRole('option');
    const labels = options.map((o) => o.textContent);
    expect(labels).toEqual(expect.arrayContaining(['JSON', 'CSV', 'Parquet']));
  });
});
