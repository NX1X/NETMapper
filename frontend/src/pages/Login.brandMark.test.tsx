// Tests for Login.tsx brand mark.
// Verifies that "Powered by NETMapper" is always visible regardless of
// whether the org profile is set or not.

import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach } from 'vitest';

// Mock useOrganization.
const mockUseOrganization = vi.fn();
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => mockUseOrganization(),
  _resetOrganizationCache: vi.fn(),
}));

// Mock authApi and totpLoginApi - not exercised in this test suite.
vi.mock('../services/api', async () => {
  const actual = await vi.importActual<typeof import('../services/api')>('../services/api');
  return {
    ApiError: actual.ApiError,
    authApi: {
      login: vi.fn(),
      me: vi.fn(),
      logout: vi.fn(),
      // Bootstrap-status probe on mount.
      getBootstrapStatus: vi.fn().mockResolvedValue({ needs_bootstrap: false }),
      bootstrapFirstAdmin: vi.fn(),
    },
    totpLoginApi: { complete: vi.fn() },
    organizationApi: { get: vi.fn(), update: vi.fn(), uploadLogo: vi.fn(), clearLogo: vi.fn() },
  };
});

import { Login } from './Login';

beforeEach(() => {
  vi.clearAllMocks();
});

describe('<Login /> brand mark', () => {
  it('shows "Powered by NETMapper" when org profile is null (no override)', async () => {
    mockUseOrganization.mockReturnValue({
      profile: null,
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(<Login onAuthenticated={() => {}} />);
    // The mark lives inside the login-form panel which only renders
    // after the bootstrap-status probe resolves.
    const mark = await screen.findByTestId('powered-by-netmapper');
    expect(mark).toBeInTheDocument();
    expect(mark.textContent).toContain('Powered by NETMapper');
    // Both logos are the inline NETMapper mark, not an <img> of the icon.
    expect(screen.getByTestId('powered-by-netmapper-mark').tagName.toLowerCase()).toBe('svg');
    expect(screen.getByTestId('login-hero-logo').tagName.toLowerCase()).toBe('svg');
  });

  it('shows the org logo in the hero when logo_url is set, the mark in the footer', async () => {
    mockUseOrganization.mockReturnValue({
      profile: { name: 'Acme Corp', logo_url: '/organization/logo', accent_color: null,
        support_email: null, support_url: null, timezone: null, locale: null,
        address: null, updated_at: null },
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(<Login onAuthenticated={() => {}} />);
    await screen.findByTestId('powered-by-netmapper');
    const hero = screen.getByTestId('login-hero-logo');
    expect(hero.tagName.toLowerCase()).toBe('img');
    expect(hero).toHaveAttribute('src', '/organization/logo');
    // The "Powered by" mark stays the NETMapper mark.
    expect(screen.getByTestId('powered-by-netmapper-mark').tagName.toLowerCase()).toBe('svg');
  });

  it('shows "Powered by NETMapper" when org profile IS set (override active)', async () => {
    mockUseOrganization.mockReturnValue({
      profile: {
        name: 'Acme Corp',
        support_email: 'support@acme.example',
        support_url: null,
        logo_url: null,
        accent_color: null,
        timezone: null,
        locale: null,
        address: null,
        updated_at: null,
      },
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(<Login onAuthenticated={() => {}} />);
    // The mark must remain visible even when the org has overridden the branding.
    const mark = await screen.findByTestId('powered-by-netmapper');
    expect(mark).toBeInTheDocument();
    expect(mark.textContent).toContain('Powered by NETMapper');
  });

  it('footer links to the operator support email when configured', async () => {
    mockUseOrganization.mockReturnValue({
      profile: { name: 'Acme Corp', logo_url: null, accent_color: null,
        support_email: 'support@acme.example', support_url: null, timezone: null,
        locale: null, address: null, updated_at: null },
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(<Login onAuthenticated={() => {}} />);
    const link = await screen.findByRole('link', { name: 'support@acme.example' });
    expect(link).toHaveAttribute('href', 'mailto:support@acme.example');
    expect(link).not.toHaveAttribute('target');
  });

  it('footer links to the public contact form (no email) when profile is null', async () => {
    mockUseOrganization.mockReturnValue({
      profile: null,
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(<Login onAuthenticated={() => {}} />);
    const link = await screen.findByRole('link', { name: 'Contact' });
    expect(link).toHaveAttribute('href', 'https://nx1xlab.dev/contact');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    expect(document.body.innerHTML).not.toMatch(/mailto:|@nx1xlab\.dev/);
  });

  it('shows org name in the hero panel when profile is set', async () => {
    mockUseOrganization.mockReturnValue({
      profile: { name: 'Acme Corp', logo_url: null, accent_color: null,
        support_email: null, support_url: null, timezone: null, locale: null,
        address: null, updated_at: null },
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(<Login onAuthenticated={() => {}} />);
    // The hero panel should show the org name.
    await waitFor(() =>
      expect(screen.getAllByText('Acme Corp').length).toBeGreaterThanOrEqual(1)
    );
  });
});
