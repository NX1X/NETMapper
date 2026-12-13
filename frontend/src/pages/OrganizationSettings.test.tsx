// Tests for OrganizationSettingsPage.
// Covers: form render, name change + save PUT body, accent color change,
// logo upload happy path, logo upload too-large rejection.

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, afterEach } from 'vitest';
import type { OrganizationProfile } from '../types';

const mockProfile: OrganizationProfile = {
  name: 'Acme Corp',
  support_email: 'support@acme.example',
  support_url: 'https://acme.example/support',
  address: null,
  timezone: 'UTC',
  locale: 'en-US',
  accent_color: '#1976d2',
  logo_url: null,
  updated_at: '2026-06-01T00:00:00Z',
};

// Mock useOrganization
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

// Mock organizationApi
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

// Mock useToast
vi.mock('../hooks/useToast', () => ({
  useToast: () => vi.fn(),
}));

import { organizationApi } from '../services/api';
import OrganizationSettingsPage from './OrganizationSettings';

const mockUpdate = vi.mocked(organizationApi.update);
const mockUploadLogo = vi.mocked(organizationApi.uploadLogo);

afterEach(() => {
  vi.clearAllMocks();
});

describe('<OrganizationSettingsPage />', () => {
  it('renders the form with current profile values', () => {
    render(<OrganizationSettingsPage userRole="admin" />);

    const nameInput = screen.getByTestId('org-name-input') as HTMLInputElement;
    expect(nameInput.value).toBe('Acme Corp');
    expect(screen.getByTestId('save-org-settings')).toBeInTheDocument();
  });

  it('updates name field and calls PUT with updated body on save', async () => {
    mockUpdate.mockResolvedValueOnce({ ...mockProfile, name: 'New Name' });
    render(<OrganizationSettingsPage userRole="admin" />);

    const nameInput = screen.getByTestId('org-name-input') as HTMLInputElement;
    // One change event replaces clear + per-keystroke typing, which was
    // slow enough to approach the 5 s timeout under CPU load.
    fireEvent.change(nameInput, { target: { value: 'New Name' } });
    expect(nameInput.value).toBe('New Name');

    fireEvent.click(screen.getByTestId('save-org-settings'));

    await waitFor(() => expect(mockUpdate).toHaveBeenCalled());
    const callArg = mockUpdate.mock.calls[0][0];
    expect(callArg.name).toBe('New Name');
  });

  it('updates accent color field', () => {
    render(<OrganizationSettingsPage userRole="admin" />);

    const colorInput = screen.getByTestId('accent-color-input') as HTMLInputElement;
    expect(colorInput.value).toBe('#1976d2');
    fireEvent.change(colorInput, { target: { value: '#ff5722' } });
    expect(colorInput.value).toBe('#ff5722');
  });

  it('logo upload happy path calls uploadLogo and refresh', async () => {
    mockUploadLogo.mockResolvedValueOnce({ ...mockProfile, logo_url: '/organization/logo' });
    render(<OrganizationSettingsPage userRole="admin" />);

    const fileInput = screen.getByTestId('logo-file-input') as HTMLInputElement;
    const smallFile = new File(['<svg></svg>'], 'logo.svg', { type: 'image/svg+xml' });
    Object.defineProperty(fileInput, 'files', { value: [smallFile], writable: false });
    fireEvent.change(fileInput);

    await waitFor(() => expect(mockUploadLogo).toHaveBeenCalledWith(smallFile));
    expect(mockRefresh).toHaveBeenCalled();
  });

  it('rejects logo file that is too large (client-side)', async () => {
    render(<OrganizationSettingsPage userRole="admin" />);

    const fileInput = screen.getByTestId('logo-file-input') as HTMLInputElement;
    // 201 KB PNG (above 200 KB limit).
    const bigBuffer = new Uint8Array(201 * 1024);
    const bigFile = new File([bigBuffer], 'big.png', { type: 'image/png' });
    Object.defineProperty(fileInput, 'files', { value: [bigFile], writable: false });
    fireEvent.change(fileInput);

    await waitFor(() =>
      expect(screen.getByText(/too large/i)).toBeInTheDocument()
    );
    expect(mockUploadLogo).not.toHaveBeenCalled();
  });

  it('shows read-only alert for non-admin users', () => {
    render(<OrganizationSettingsPage userRole="viewer" />);
    expect(screen.getByText(/read-only/i)).toBeInTheDocument();
    expect(screen.queryByTestId('save-org-settings')).not.toBeInTheDocument();
  });
});
