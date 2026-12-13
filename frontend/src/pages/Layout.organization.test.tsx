// Tests for Layout.tsx org branding integration.
// Covers: org name in AppBar when set; default 'NETMapper' when not set;
// document.title updates to org name.

import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';

// Mock useOrganization before importing Layout.
const mockUseOrganization = vi.fn();
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => mockUseOrganization(),
  _resetOrganizationCache: vi.fn(),
}));

// Mock ThemeContext so Layout renders without full theme setup.
vi.mock('../hooks/useThemeContext', () => ({
  useThemeContext: () => ({ mode: 'light', toggleTheme: vi.fn() }),
}));

// Minimal mocks for child components used by Layout.
vi.mock('./ChangePasswordDialog', () => ({
  ChangePasswordDialog: () => null,
}));
vi.mock('../components/ChangePasswordDialog', () => ({
  ChangePasswordDialog: () => null,
}));
vi.mock('../components/LicenseStatusChip', () => ({
  LicenseStatusChip: () => null,
}));
vi.mock('../components/InstallPwaButton', () => ({
  InstallPwaButton: () => null,
}));

import { Layout } from '../components/Layout';

beforeEach(() => {
  document.title = 'test';
});

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Layout /> org branding', () => {
  it('shows org name in the drawer when profile is set', () => {
    mockUseOrganization.mockReturnValue({
      profile: { name: 'Acme Corp', logo_url: null },
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(
      <Layout currentPage="dashboard" onNavigate={vi.fn()}>
        <div>content</div>
      </Layout>
    );

    // The drawer title should read the org name.
    const drawerTitle = screen.getAllByTestId('drawer-title')[0];
    expect(drawerTitle.textContent).toBe('Acme Corp');
  });

  it('falls back to NETMapper when profile is null', () => {
    mockUseOrganization.mockReturnValue({
      profile: null,
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(
      <Layout currentPage="dashboard" onNavigate={vi.fn()}>
        <div>content</div>
      </Layout>
    );

    const drawerTitle = screen.getAllByTestId('drawer-title')[0];
    expect(drawerTitle.textContent).toBe('NETMapper');
  });

  it('sets document.title to org name when profile is set', async () => {
    mockUseOrganization.mockReturnValue({
      profile: { name: 'Acme Corp', logo_url: null },
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(
      <Layout currentPage="dashboard" onNavigate={vi.fn()}>
        <div>content</div>
      </Layout>
    );

    await waitFor(() => expect(document.title).toBe('Acme Corp'));
  });

  it('sets document.title to NETMapper when org name is not set', async () => {
    mockUseOrganization.mockReturnValue({
      profile: null,
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(
      <Layout currentPage="dashboard" onNavigate={vi.fn()}>
        <div>content</div>
      </Layout>
    );

    await waitFor(() => expect(document.title).toBe('NETMapper'));
  });
});
