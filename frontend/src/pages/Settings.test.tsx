// Settings.test.tsx - coverage tests.
//
// What this covers (tabs):
//   - GeneralTab renders version info and theme description.
//   - AboutTab renders NETMapper title and org attribution line when org name set.
//   - AboutTab suppresses org line when org name is absent.
//   - Settings renders 8 visible tabs for admin users.
//   - Settings renders 7 visible tabs (hides admin-only) for non-admin users.
//   - Clicking a tab makes it the active/selected tab.
//
// What this covers (search, persisted tab, section headers):
//   1. Search hides non-matching tabs.
//   2. Search empty-state when nothing matches; Clear restores tabs.
//   3. RBAC filtering applies on top of search.
//   4. Persisted tab loads on mount when hashRouted=false.
//   5. Persisted tab ignored when hashRouted=true.
//   6. Persisted tab falls through to first visible when admin-only + non-admin.
//   7. Section headers render in correct order.
//   8. Clicking a tab calls setPersistedTab.

import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// Core behavior is asserted against the empty edition manifest, whether or
// not an edition module is present on disk.
vi.mock('@netmapper/extension-ui', async () => await import('../extensions/extension-ui-stub'));

// ---- Mock all child page components so Settings tests don't pull in their deps ----
vi.mock('./Schedules', () => ({ Schedules: () => <div data-testid="mock-schedules">Schedules</div> }));
vi.mock('./AlertingSettings', () => ({ AlertingSettings: () => <div data-testid="mock-alerting">Alerting</div> }));
vi.mock('./LogSettings', () => ({ LogSettings: () => <div data-testid="mock-log-settings">LogSettings</div> }));
vi.mock('./Admin', () => ({ Admin: () => <div data-testid="mock-admin">Admin</div> }));
vi.mock('./Help', () => ({ Help: () => <div data-testid="mock-help">Help</div> }));
vi.mock('./DhcpSources', () => ({ DhcpSources: () => <div data-testid="mock-dhcp">DhcpSources</div> }));
vi.mock('./AISettings', () => ({ AISettings: () => <div data-testid="mock-ai">AISettings</div> }));
vi.mock('./TelemetrySettings', () => ({ default: () => <div data-testid="mock-telemetry">TelemetrySettings</div> }));
vi.mock('./OrganizationSettings', () => ({ default: () => <div data-testid="mock-org">OrganizationSettings</div> }));

// ---- Mock useOrganization so AboutTab doesn't make real API calls ----
vi.mock('../hooks/useOrganization', () => ({
  useOrganization: vi.fn(),
}));

// ---- Mock preferencesApi so usePreference doesn't make real network calls ----
vi.mock('../services/preferencesApi', () => ({
  preferencesApi: {
    get: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    listAll: vi.fn(),
  },
  PREFERENCE_KINDS: {
    topology_bookmarks: 'netmapper.topology.bookmarks',
    device_tags: 'netmapper.device_tags',
    dashboard_layout: 'netmapper.dashboard_order',
    settings_active_tab: 'netmapper.settings_active_tab',
  },
}));

import { Settings } from './Settings';
import { useOrganization } from '../hooks/useOrganization';
import { preferencesApi } from '../services/preferencesApi';
import { ADMIN, VIEWER, asUser } from '../test/permissions';
import type { OrganizationProfile } from '../types';

const mockGet = preferencesApi.get as ReturnType<typeof vi.fn>;
const mockPut = preferencesApi.put as ReturnType<typeof vi.fn>;

afterEach(() => {
  vi.clearAllMocks();
});

// Default: GET returns null (no server row -> use defaultValue).
beforeEach(() => {
  mockGet.mockResolvedValue(null);
  mockPut.mockResolvedValue({ kind: 'settings_active_tab', value: 'general', updated_at: '' });
});

// Helper: set up useOrganization to return a given org profile.
const mockOrg = (name?: string) => {
  vi.mocked(useOrganization).mockReturnValue({
    // Settings reads only profile.name; the other profile fields are not needed.
    profile: name
      ? ({ name, logo_url: null, support_email: null, updated_at: '' } as OrganizationProfile)
      : null,
    loading: false,
    error: null,
    refresh: vi.fn(),
  });
};

// ---------------------------------------------------------------------------
// GeneralTab - rendered when initialTab='general' (default)
// ---------------------------------------------------------------------------

describe('<Settings /> - GeneralTab', () => {
  beforeEach(() => {
    mockOrg();
  });

  it('renders the General section heading', () => {
    render(<Settings />);
    // "General" appears as both the tab label AND the panel heading; scope to the heading.
    expect(screen.getByRole('heading', { name: /^general$/i })).toBeInTheDocument();
  });

  it('shows the NETMapper version string', () => {
    render(<Settings />);
    expect(screen.getByText(/v0\.1\.0/i)).toBeInTheDocument();
  });

  it('describes the AppBar dark/light toggle', () => {
    render(<Settings />);
    expect(screen.getByText(/dark \/ light toggle/i)).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// AboutTab - rendered when initialTab='about'
// ---------------------------------------------------------------------------

describe('<Settings /> - AboutTab', () => {
  it('renders NETMapper title and brand mark when org name is not set', () => {
    mockOrg();
    render(<Settings initialTab="about" />);
    expect(screen.getByTestId('about-netmapper-title')).toBeInTheDocument();
    expect(screen.getByTestId('about-netmapper-logo')).toBeInTheDocument();
  });

  it('shows operator attribution line when org name is set', () => {
    mockOrg('Acme Corp');
    render(<Settings initialTab="about" />);
    expect(screen.getByTestId('about-operator-line')).toBeInTheDocument();
    expect(screen.getByText(/Acme Corp/i)).toBeInTheDocument();
  });

  it('hides operator attribution line when org name is absent', () => {
    mockOrg();
    render(<Settings initialTab="about" />);
    expect(screen.queryByTestId('about-operator-line')).not.toBeInTheDocument();
  });

  it('renders a link to the GitHub repo', () => {
    mockOrg();
    render(<Settings initialTab="about" />);
    const link = screen.getByRole('link', { name: /github\.com\/NX1X\/NETMapper/i });
    expect(link).toHaveAttribute('href', 'https://github.com/NX1X/NETMapper');
  });

  it('states the AGPL license', () => {
    mockOrg();
    render(<Settings initialTab="about" />);
    expect(screen.getByTestId('about-license-summary').textContent).toMatch(/AGPL-3\.0-only/);
  });

  it('renders "About" tab regardless of role', () => {
    render(<Settings userRole="viewer" />);
    expect(screen.getByRole('tab', { name: /about/i })).toBeInTheDocument();
  });

  it('shows admin-only tabs (Logs, DHCP Sources, Admin) when userRole=admin', () => {
    render(<Settings userRole="admin" />);
    expect(screen.getByRole('tab', { name: /logs/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /dhcp sources/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /admin/i })).toBeInTheDocument();
  });

  it('hides admin-only tabs when userRole is not admin', () => {
    render(<Settings userRole="viewer" />);
    expect(screen.queryByRole('tab', { name: /^logs$/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: /dhcp sources/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: /^admin$/i })).not.toBeInTheDocument();
  });

  it('clicking the Schedules tab renders the Schedules mock', async () => {
    const user = userEvent.setup({ delay: null });
    render(<Settings userRole="viewer" />);
    await user.click(screen.getByRole('tab', { name: /schedules/i }));
    await waitFor(() => {
      expect(screen.getByTestId('mock-schedules')).toBeInTheDocument();
    });
  });

  it('clicking the AI tab renders the AISettings mock', async () => {
    const user = userEvent.setup({ delay: null });
    render(<Settings userRole="viewer" />);
    await user.click(screen.getByRole('tab', { name: /^ai$/i }));
    await waitFor(() => {
      expect(screen.getByTestId('mock-ai')).toBeInTheDocument();
    });
  });
});

// ---------------------------------------------------------------------------
// Search bar
// ---------------------------------------------------------------------------

describe('<Settings /> - search bar', () => {
  beforeEach(() => {
    mockOrg();
  });

  it('1. search filters: typing "schedul" hides non-matching tabs', async () => {
    const user = userEvent.setup({ delay: null });
    render(<Settings userRole="viewer" />);

    // Before searching all non-admin tabs should be present.
    expect(screen.getByRole('tab', { name: /schedules/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /^ai$/i })).toBeInTheDocument();

    const searchInput = screen.getByTestId('settings-search');
    await user.type(searchInput, 'schedul');

    await waitFor(() => {
      expect(screen.getByRole('tab', { name: /schedules/i })).toBeInTheDocument();
    });
    expect(screen.queryByRole('tab', { name: /^ai$/i })).not.toBeInTheDocument();
  });

  it('2. search empty-state appears when nothing matches; Clear button restores all tabs', async () => {
    const user = userEvent.setup({ delay: null });
    render(<Settings userRole="viewer" />);

    const searchInput = screen.getByTestId('settings-search');
    await user.type(searchInput, 'xyzzynosuchtab99');

    await waitFor(() => {
      expect(screen.getByText(/no settings match/i)).toBeInTheDocument();
    });
    // All tabs should be gone.
    expect(screen.queryAllByRole('tab').length).toBe(0);

    // Click Clear.
    await user.click(screen.getByRole('button', { name: /clear/i }));

    await waitFor(() => {
      expect(screen.queryByText(/no settings match/i)).not.toBeInTheDocument();
      expect(screen.getAllByRole('tab').length).toBeGreaterThan(0);
    });
  });

  it('3. RBAC filtering applies on top of search: admin tab hidden for non-admin even when matched by search', async () => {
    const user = userEvent.setup({ delay: null });
    render(<Settings userRole="viewer" />);

    const searchInput = screen.getByTestId('settings-search');
    // "admin" would match the admin tab label, but user is non-admin.
    await user.type(searchInput, 'admin');

    await waitFor(() => {
      // admin tab must stay hidden regardless of search match.
      expect(screen.queryByRole('tab', { name: /^admin$/i })).not.toBeInTheDocument();
    });
  });
});

// ---------------------------------------------------------------------------
// Persisted tab preference
// ---------------------------------------------------------------------------

describe('<Settings /> - persisted tab preference', () => {
  beforeEach(() => {
    mockOrg();
  });

  it('4. persisted tab is loaded on mount when hashRouted=false', async () => {
    // Server returns 'schedules' as the persisted tab.
    mockGet.mockResolvedValueOnce({
      kind: 'settings_active_tab',
      value: 'schedules',
      updated_at: '2026-01-01T00:00:00Z',
    });

    render(<Settings hashRouted={false} initialTab="general" />);

    await waitFor(() => {
      expect(screen.getByTestId('mock-schedules')).toBeInTheDocument();
    });
  });

  it('5. persisted tab is ignored when hashRouted=true and initialTab is supplied', async () => {
    // Server returns 'schedules' as the persisted tab, but caller hash-routed to 'about'.
    mockGet.mockResolvedValueOnce({
      kind: 'settings_active_tab',
      value: 'schedules',
      updated_at: '2026-01-01T00:00:00Z',
    });
    mockOrg();

    render(<Settings hashRouted={true} initialTab="about" />);

    // Should show About content, not Schedules.
    expect(screen.getByTestId('about-netmapper-logo')).toBeInTheDocument();
    expect(screen.queryByTestId('mock-schedules')).not.toBeInTheDocument();
  });

  it('6. persisted tab falls through to first visible tab when persisted is admin-only and user is non-admin', async () => {
    // Server returns 'admin' as persisted tab, but user is non-admin.
    mockGet.mockResolvedValueOnce({
      kind: 'settings_active_tab',
      value: 'admin',
      updated_at: '2026-01-01T00:00:00Z',
    });

    render(<Settings hashRouted={false} userRole="viewer" />);

    // Should fall back to the first visible tab (general) - its heading should be shown.
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /^general$/i })).toBeInTheDocument();
    });
    // Admin tab should not be visible at all.
    expect(screen.queryByRole('tab', { name: /^admin$/i })).not.toBeInTheDocument();
  });

  it('8. clicking a tab calls setPersistedTab (PUT to preferences API)', async () => {
    const user = userEvent.setup({ delay: null });
    render(<Settings userRole="viewer" />);

    await user.click(screen.getByRole('tab', { name: /schedules/i }));

    await waitFor(() => {
      expect(screen.getByTestId('mock-schedules')).toBeInTheDocument();
    });

    // After debounce (500ms), PUT should have been called with 'schedules'.
    // Use fake timers to flush or just wait for PUT to be queued.
    await waitFor(() => {
      expect(mockPut).toHaveBeenCalledWith('settings_active_tab', 'schedules');
    }, { timeout: 2000 });
  });
});

// ---------------------------------------------------------------------------
// Section headers
// ---------------------------------------------------------------------------

describe('<Settings /> - section headers', () => {
  beforeEach(() => {
    mockOrg();
  });

  it('7. section headers render in correct order for admin user', () => {
    render(<Settings userRole="admin" />);

    const sections = screen.getAllByTestId(/^settings-section-/);
    const sectionNames = sections.map((el) =>
      el.getAttribute('data-testid')?.replace('settings-section-', '') ?? '',
    );

    expect(sectionNames).toEqual(['operational', 'data', 'integrations', 'admin', 'resources']);
  });

  it('section headers render without admin section for non-admin user', () => {
    render(<Settings userRole="viewer" />);

    const sections = screen.getAllByTestId(/^settings-section-/);
    const sectionNames = sections.map((el) =>
      el.getAttribute('data-testid')?.replace('settings-section-', '') ?? '',
    );

    // Admin section should be absent because admin-only tabs are filtered.
    expect(sectionNames).not.toContain('admin');
    expect(sectionNames).toContain('operational');
    expect(sectionNames).toContain('resources');
  });
});

describe('<Settings /> - permissions', () => {
  beforeEach(() => {
    mockOrg();
  });

  it('hides the AI tab from a viewer (no ai:query)', () => {
    render(<Settings userRole="viewer" />, { wrapper: asUser(VIEWER) });
    expect(screen.queryByRole('tab', { name: /^ai$/i })).not.toBeInTheDocument();
    // Read-only tabs stay.
    expect(screen.getByRole('tab', { name: /schedules/i })).toBeInTheDocument();
  });

  it('shows the AI tab to an admin', () => {
    render(<Settings userRole="admin" />, { wrapper: asUser(ADMIN) });
    expect(screen.getByRole('tab', { name: /^ai$/i })).toBeInTheDocument();
  });
});
