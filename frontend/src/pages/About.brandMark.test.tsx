// Tests for Settings AboutTab brand protection.
// Verifies: NETMapper logo always rendered; org name shown below when set.

import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach } from 'vitest';

// Mock useOrganization.
const mockUseOrganization = vi.fn();
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => mockUseOrganization(),
  _resetOrganizationCache: vi.fn(),
}));

// The AboutTab is not directly exported; render it through Settings.
// To keep the test fast we mock all the sub-page components.
vi.mock('./Schedules', () => ({ Schedules: () => null }));
vi.mock('./AlertingSettings', () => ({ AlertingSettings: () => null }));
vi.mock('./LogSettings', () => ({ LogSettings: () => null }));
vi.mock('./Admin', () => ({ Admin: () => null }));
vi.mock('./Help', () => ({ Help: () => null }));
vi.mock('./DhcpSources', () => ({ DhcpSources: () => null }));
vi.mock('./AISettings', () => ({ AISettings: () => null }));
vi.mock('./TelemetrySettings', () => ({ default: () => null }));
vi.mock('./OrganizationSettings', () => ({ default: () => null }));

import { Settings } from './Settings';

beforeEach(() => {
  vi.clearAllMocks();
});

describe('<Settings /> AboutTab brand mark', () => {
  it('always renders the NETMapper logo on the About tab', () => {
    mockUseOrganization.mockReturnValue({
      profile: null,
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(<Settings initialTab="about" userRole="admin" />);

    expect(screen.getByTestId('about-netmapper-logo')).toBeInTheDocument();
    // The inline NETMapper mark (BrandMark), not an <img> of the icon tile.
    expect(screen.getByTestId('about-netmapper-logo').tagName.toLowerCase()).toBe('svg');
    expect(screen.getByTestId('about-netmapper-title').textContent).toBe('NETMapper');
  });

  it('shows org name below the NETMapper mark when profile.name is set', () => {
    mockUseOrganization.mockReturnValue({
      profile: {
        name: 'Acme Corp',
        support_email: null,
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

    render(<Settings initialTab="about" userRole="admin" />);

    // The NETMapper logo must still be there.
    expect(screen.getByTestId('about-netmapper-logo')).toBeInTheDocument();
    // Operator attribution line should appear.
    const operatorLine = screen.getByTestId('about-operator-line');
    expect(operatorLine.textContent).toContain('Acme Corp');
  });

  it('does NOT show the operator line when profile.name is null', () => {
    mockUseOrganization.mockReturnValue({
      profile: { name: null, support_email: null, support_url: null,
        logo_url: null, accent_color: null, timezone: null, locale: null,
        address: null, updated_at: null },
      loading: false,
      error: null,
      refresh: vi.fn(),
    });

    render(<Settings initialTab="about" userRole="admin" />);

    expect(screen.queryByTestId('about-operator-line')).not.toBeInTheDocument();
  });
});
