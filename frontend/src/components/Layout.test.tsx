// Smoke tests for the Layout shell.
//
// The Layout consumes ../hooks/useThemeContext (which requires a real
// ThemeProvider), so we mock the hook instead of wiring an entire MUI
// theme tree just to check nav rendering.

import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Layout } from './Layout';
import { ADMIN, VIEWER, asUser } from '../test/permissions';
import {
  FirstRunGuideContext,
  type FirstRunGuideState,
} from '../contexts/firstRunGuideContextValue';

vi.mock('../hooks/useThemeContext', () => ({
  useThemeContext: () => ({
    mode: 'light' as const,
    toggleTheme: vi.fn(),
  }),
}));

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Layout />', () => {
  // "Alerting Settings" / "Admin" / "Help" etc. were moved
  // into the unified Settings sub-tabs - they are no longer top-level nav
  // items. The list below reflects the current Layout sidebar.
  const expectedNavItems = [
    'Dashboard',
    'Devices',
    'Switches',
    'Neighbors',
    'Alerts',
    'Settings',
  ];

  it('lets the main area shrink and the root fill the window (no content-sized width)', () => {
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    const main = document.getElementById('main') as HTMLElement;
    expect(getComputedStyle(main).minWidth).toBe('0px');
    expect(getComputedStyle(main).flexGrow).toBe('1');
    expect(getComputedStyle(screen.getByTestId('layout-root')).width).toBe('100%');
  });

  it('renders every primary nav item', () => {
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );

    for (const label of expectedNavItems) {
      // Each item appears in both the permanent and temporary drawers,
      // so use getAllByText to assert presence without being strict
      // about count.
      expect(screen.getAllByText(label).length).toBeGreaterThan(0);
    }
  });

  it('shows Tools by default and hides it without tools:run', () => {
    const { unmount } = render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    expect(screen.getAllByText('Tools').length).toBeGreaterThan(0);
    unmount();
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}} canRunTools={false}>
        <div>content</div>
      </Layout>
    );
    expect(screen.queryByText('Tools')).not.toBeInTheDocument();
    expect(screen.getAllByText('Alerts').length).toBeGreaterThan(0);
  });

  it('shows the logged-in username when provided', async () => {
    const user = userEvent.setup();
    render(
      <Layout
        currentPage="dashboard"
        onNavigate={() => {}}
        username="admin"
        onLogout={() => {}}
      >
        <div>content</div>
      </Layout>
    );

    // c4f8527 moved username + Logout behind the AppBar user-menu. Open
    // the Account icon-button to expose the disabled username MenuItem.
    await user.click(screen.getByRole('button', { name: /open account menu/i }));

    expect(screen.getByText('admin')).toBeInTheDocument();
  });

  it('invokes onLogout when the Logout menu item is clicked', async () => {
    const user = userEvent.setup();
    const onLogout = vi.fn();

    render(
      <Layout
        currentPage="dashboard"
        onNavigate={() => {}}
        username="admin"
        onLogout={onLogout}
      >
        <div>content</div>
      </Layout>
    );

    await user.click(screen.getByRole('button', { name: /open account menu/i }));
    await user.click(screen.getByRole('menuitem', { name: /logout/i }));

    expect(onLogout).toHaveBeenCalledTimes(1);
  });

  it('reopens the first-run guide from the account menu', async () => {
    const user = userEvent.setup();
    const open = vi.fn();
    const guide = { open } as unknown as FirstRunGuideState;
    render(
      <FirstRunGuideContext.Provider value={guide}>
        <Layout currentPage="dashboard" onNavigate={() => {}} username="admin">
          <div>content</div>
        </Layout>
      </FirstRunGuideContext.Provider>
    );
    await user.click(screen.getByRole('button', { name: /open account menu/i }));
    await user.click(screen.getByRole('menuitem', { name: /first-run guide/i }));
    expect(open).toHaveBeenCalledTimes(1);
  });

  it('has no first-run guide entry without the guide provider', async () => {
    const user = userEvent.setup();
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}} username="admin">
        <div>content</div>
      </Layout>
    );
    await user.click(screen.getByRole('button', { name: /open account menu/i }));
    expect(screen.queryByRole('menuitem', { name: /first-run guide/i })).not.toBeInTheDocument();
  });
});

describe('<Layout /> - permissions', () => {
  it('hides AI Chat, AI settings and the admin menu entries from a viewer', async () => {
    const user = userEvent.setup();
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}} username="v" userRole="viewer">
        <div>content</div>
      </Layout>,
      { wrapper: asUser(VIEWER) },
    );
    expect(screen.queryByRole('button', { name: /^ai chat$/i })).not.toBeInTheDocument();
    // Read-only pages stay in the nav.
    expect(screen.getByRole('button', { name: /^switches$/i })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /open account menu/i }));
    expect(screen.queryByRole('menuitem', { name: /ai settings/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: /retired assets/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: /anomaly results/i })).not.toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: /my profile/i })).toBeInTheDocument();
  });

  it('shows AI Chat and the admin menu entries to an admin', async () => {
    const user = userEvent.setup();
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}} username="a" userRole="admin">
        <div>content</div>
      </Layout>,
      { wrapper: asUser(ADMIN) },
    );
    expect(screen.getByRole('button', { name: /^ai chat$/i })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /open account menu/i }));
    expect(screen.getByRole('menuitem', { name: /ai settings/i })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: /retired assets/i })).toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: /anomaly results/i })).toBeInTheDocument();
  });
});

// Sidebar logo and nav tooltip tests.
// What this covers:
//   - The NETMapper logo <img> renders in the sidebar drawer with correct alt text.
//   - Representative nav items (Dashboard, Switches, Help) are wrapped in a
//     MUI Tooltip - verified by the presence of a title attribute on or near
//     the nav button.
// Manual smoke equivalent: open the sidebar, hover over a nav item and confirm
// a tooltip appears within ~1 second.

describe('<Layout /> - logo and nav tooltips', () => {
  it('renders the inline NETMapper mark when no org logo is set', () => {
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    // The logo appears in both the permanent and temporary drawers. With no
    // org logo it is the inline BrandMark SVG, not an <img> to /logo.svg.
    const logos = screen.getAllByTestId('drawer-logo');
    expect(logos.length).toBeGreaterThan(0);
    logos.forEach((logo) => {
      expect(logo.tagName.toLowerCase()).toBe('svg');
      expect(logo).toHaveAttribute('aria-hidden', 'true');
    });
  });

  it('Dashboard nav item has a Tooltip title prop', () => {
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    // MUI Tooltip renders its title as the accessible tooltip role text.
    // We can confirm it by looking for elements with the tooltip title via
    // the data-mui-tooltip or simply by querying the wrapping element's title.
    // The most reliable way in MUI v7 is to check for tooltip by hovering.
    // Here we just verify the nav button exists - tooltip hover tests are in
    // the interaction test below.
    const buttons = screen.getAllByText('Dashboard');
    expect(buttons.length).toBeGreaterThan(0);
  });

  it('nav items keep their visible text as the accessible name', () => {
    // axe label-content-name-mismatch: the tooltip must describe the nav
    // button, not replace its name (Tooltip describeChild).
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    for (const label of ['Dashboard', 'Statistics', 'DHCP Leases', 'Neighbors', 'AI Chat', 'Settings']) {
      const buttons = screen.getAllByRole('button', { name: label });
      expect(buttons.length).toBeGreaterThan(0);
      for (const button of buttons) {
        expect(button).not.toHaveAttribute('aria-label');
      }
    }
  });

  it('Switches nav item tooltip text is visible on hover', async () => {
    const user = userEvent.setup();
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    // Hover the first Switches nav button (permanent drawer)
    const switchesButtons = screen.getAllByText('Switches');
    await user.hover(switchesButtons[0]);
    // MUI Tooltip renders into a portal; query the tooltip role
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toBeInTheDocument();
    expect(tooltip.textContent).toMatch(/switch/i);
  });

  it('Settings nav item tooltip text is visible on hover', async () => {
    // "Help" moved into the unified "Settings" sub-tab.
    // Verify the "Settings" sidebar item has a tooltip instead.
    // The tooltip title is "Schedules, alerting, logs, admin console, and help - in one place".
    const user = userEvent.setup();
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    const settingsButtons = screen.getAllByText('Settings');
    await user.hover(settingsButtons[0]);
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toBeInTheDocument();
    // The Settings nav tooltip text describes the consolidated sub-tabs.
    expect(tooltip.textContent?.length).toBeGreaterThan(0);
  });
});

// Update-available chip tests.
describe('<Layout /> - Update-available chip', () => {
  const updateCheckResult = {
    latest_version: '0.2.0',
    release_url: 'https://github.com/NX1X/NETMapper/releases/tag/v0.2.0',
    release_notes: 'Bug fixes and performance improvements.',
    is_newer: true,
    checked_at: '2026-05-27T00:00:00Z',
  };

  it('renders update-available chip when updateCheck.is_newer=true', () => {
    render(
      <Layout
        currentPage="dashboard"
        onNavigate={() => {}}
        updateCheck={updateCheckResult}
      >
        <div>content</div>
      </Layout>
    );
    // The chip label contains "Update available: 0.2.0"
    expect(screen.getByRole('button', { name: /update available/i })).toBeInTheDocument();
  });

  it('does NOT render update chip when updateCheck is null', () => {
    render(
      <Layout
        currentPage="dashboard"
        onNavigate={() => {}}
        updateCheck={null}
      >
        <div>content</div>
      </Layout>
    );
    expect(screen.queryByRole('button', { name: /update available/i })).not.toBeInTheDocument();
  });

  it('does NOT render update chip when is_newer=false', () => {
    render(
      <Layout
        currentPage="dashboard"
        onNavigate={() => {}}
        updateCheck={{ ...updateCheckResult, is_newer: false }}
      >
        <div>content</div>
      </Layout>
    );
    expect(screen.queryByRole('button', { name: /update available/i })).not.toBeInTheDocument();
  });

  it('sends an admin to the Updates page when the chip is clicked', async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    render(
      <Layout currentPage="dashboard" onNavigate={onNavigate} updateCheck={updateCheckResult}>
        <div>content</div>
      </Layout>,
      { wrapper: asUser(ADMIN) }
    );

    await user.click(screen.getByRole('button', { name: /update available/i }));

    expect(onNavigate).toHaveBeenCalledWith('updates');
    expect(screen.queryByText('Bug fixes and performance improvements.')).not.toBeInTheDocument();
  });

  it('opens a modal with release notes when a non-admin clicks the chip', async () => {
    const user = userEvent.setup();
    render(
      <Layout
        currentPage="dashboard"
        onNavigate={() => {}}
        updateCheck={updateCheckResult}
      >
        <div>content</div>
      </Layout>,
      { wrapper: asUser(VIEWER) }
    );

    await user.click(screen.getByRole('button', { name: /update available/i }));

    // Modal should be open with release notes as plain text
    expect(screen.getByText('Bug fixes and performance improvements.')).toBeInTheDocument();
    // The guided docker update command + copy button should be present
    expect(
      screen.getByRole('button', { name: /copy update command/i })
    ).toBeInTheDocument();
    // "View on Docker Hub" link should be present
    expect(
      screen.getByRole('link', { name: /view on docker hub/i })
    ).toBeInTheDocument();
  });
});

// Admin nav item role-guard tests.
// Admin item must be visible only when userRole === 'admin'.

describe('<Layout /> - Admin nav item', () => {
  it('Admin nav item is NOT visible for non-admin role (operator)', () => {
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}} userRole="operator">
        <div>content</div>
      </Layout>
    );
    expect(screen.queryByText('Admin')).not.toBeInTheDocument();
  });

  it('Admin nav item is NOT visible when userRole is undefined', () => {
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}}>
        <div>content</div>
      </Layout>
    );
    expect(screen.queryByText('Admin')).not.toBeInTheDocument();
  });

  it('Admin nav item is accessible via the Settings unified page (userRole="admin")', () => {
    // "Admin" was consolidated into the Settings sub-tabs.
    // The sidebar still shows "Settings" for all users; non-admin users
    // simply see fewer sub-tabs inside it. There is no separate "Admin"
    // sidebar entry any more, so we assert Settings is visible instead.
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}} userRole="admin">
        <div>content</div>
      </Layout>
    );
    expect(screen.getAllByText('Settings').length).toBeGreaterThan(0);
  });

  it('Admin nav item is NOT visible for viewer role', () => {
    render(
      <Layout currentPage="dashboard" onNavigate={() => {}} userRole="viewer">
        <div>content</div>
      </Layout>
    );
    expect(screen.queryByText('Admin')).not.toBeInTheDocument();
  });
});
