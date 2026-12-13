// Tests for the Webhook Secret Rotation accordion in OrganizationSettingsPage.
//
// Coverage:
//   1. Accordion renders with "Webhook Secret" title.
//   2. Shows "configured: Yes" when has_org_webhook_secret is true.
//   3. Shows last rotated date when org_webhook_secret_rotated_at is set.
//   4. "Rotate now" button opens the rotate dialog.
//   5. Rotate dialog calls organizationApi.update with org_webhook_secret.
//   6. "Revoke previous secret" button is disabled when has_org_webhook_secret is false.
//   7. Revoke dialog calls orgWebhookSecretApi.revokePrevious.
//   8. Non-admin does not see the Rotate / Revoke buttons.

import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, afterEach, beforeEach } from 'vitest';
import type { OrganizationProfile } from '../types';

// ---------------------------------------------------------------------------
// Mock fixtures
// ---------------------------------------------------------------------------
const mockProfileWithSecret: OrganizationProfile = {
  name: 'Acme Corp',
  support_email: null,
  support_url: null,
  address: null,
  timezone: 'UTC',
  locale: 'en-US',
  accent_color: '#1976d2',
  logo_url: null,
  updated_at: null,
  has_org_webhook_secret: true,
  org_webhook_secret_rotated_at: '2026-01-15T12:00:00Z',
};

const mockProfileNoSecret: OrganizationProfile = {
  ...mockProfileWithSecret,
  has_org_webhook_secret: false,
  org_webhook_secret_rotated_at: null,
};

// vi.hoisted() ensures refs are initialised before vi.mock() hoisting runs.
const { mockRefresh, mockOrgUpdate, mockRevokePrevious, profileRef } = vi.hoisted(() => ({
  mockRefresh: vi.fn(),
  mockOrgUpdate: vi.fn(),
  mockRevokePrevious: vi.fn(),
  // Mutable ref so individual tests can swap the returned profile.
  profileRef: { current: null as unknown },
}));

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({
    profile: profileRef.current,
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
      update: mockOrgUpdate,
      uploadLogo: vi.fn(),
      clearLogo: vi.fn(),
    },
    orgWebhookSecretApi: {
      revokePrevious: mockRevokePrevious,
    },
  };
});

vi.mock('../hooks/useToast', () => ({
  useToast: () => vi.fn(),
}));

// RelativeDate: render a plain span with the ISO string to keep tests simple.
vi.mock('../components/RelativeDate', () => ({
  RelativeDate: ({ value }: { value: string }) => <span>{value}</span>,
}));

import OrganizationSettingsPage from './OrganizationSettings';

// Default profile for most tests: has a secret configured.
beforeEach(() => {
  profileRef.current = mockProfileWithSecret;
});

afterEach(() => {
  vi.clearAllMocks();
});

// ---------------------------------------------------------------------------
// Helper: render as admin (default) or non-admin
// ---------------------------------------------------------------------------
const renderPage = (role: 'admin' | 'viewer' = 'admin') =>
  render(<OrganizationSettingsPage userRole={role} />);

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
describe('OrganizationSettingsPage - Webhook Secret accordion', () => {
  it('renders the Webhook Secret accordion summary', () => {
    renderPage();
    expect(screen.getByTestId('webhook-accordion-summary')).toBeInTheDocument();
    expect(screen.getByText('Webhook Secret')).toBeInTheDocument();
  });

  it('shows "configured: Yes" when has_org_webhook_secret is true', () => {
    renderPage();
    expect(screen.getByText(/Webhook secret configured:/)).toBeInTheDocument();
    expect(screen.getByText(/Yes/)).toBeInTheDocument();
  });

  it('shows the last rotated relative date', () => {
    renderPage();
    // RelativeDate is mocked to render the ISO string.
    expect(screen.getByText('2026-01-15T12:00:00Z')).toBeInTheDocument();
  });

  it('shows Rotate now button for admin', () => {
    renderPage();
    expect(screen.getByTestId('rotate-webhook-secret-btn')).toBeInTheDocument();
  });

  it('does not show Rotate / Revoke buttons for non-admin', () => {
    renderPage('viewer');
    expect(screen.queryByTestId('rotate-webhook-secret-btn')).not.toBeInTheDocument();
    expect(screen.queryByTestId('revoke-previous-secret-btn')).not.toBeInTheDocument();
  });

  it('opens rotate dialog when Rotate now is clicked', () => {
    renderPage();
    fireEvent.click(screen.getByTestId('rotate-webhook-secret-btn'));
    expect(screen.getByTestId('rotate-webhook-dialog')).toBeInTheDocument();
  });

  it('calls organizationApi.update with the new secret on confirm', async () => {
    mockOrgUpdate.mockResolvedValueOnce(mockProfileWithSecret);
    renderPage();

    fireEvent.click(screen.getByTestId('rotate-webhook-secret-btn'));
    fireEvent.change(screen.getByTestId('new-webhook-secret-input'), {
      target: { value: 'super-secret-42' },
    });
    fireEvent.click(screen.getByTestId('confirm-rotate-btn'));

    await waitFor(() => expect(mockOrgUpdate).toHaveBeenCalled());
    expect(mockOrgUpdate.mock.calls[0][0].org_webhook_secret).toBe('super-secret-42');
  });

  it('revoke button is disabled when has_org_webhook_secret is false', () => {
    // Swap to the "no secret" profile for this test only.
    profileRef.current = mockProfileNoSecret;
    renderPage();
    const revokeBtn = screen.getByTestId('revoke-previous-secret-btn');
    expect(revokeBtn).toBeDisabled();
  });

  it('opens revoke dialog and calls revokePrevious on confirm', async () => {
    mockRevokePrevious.mockResolvedValueOnce({});
    renderPage();

    fireEvent.click(screen.getByTestId('revoke-previous-secret-btn'));
    expect(screen.getByTestId('revoke-webhook-dialog')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('confirm-revoke-btn'));
    await waitFor(() => expect(mockRevokePrevious).toHaveBeenCalledTimes(1));
  });
});
