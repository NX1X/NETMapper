// FirewallChannelsAdmin tests
// Covers:
//   - Admin tab 5 renders "Firewall / ARP".
//   - Firewall channels grid renders loaded channels.
//   - "Add Firewall" button opens dialog.
//   - Filling and saving a Checkpoint config calls notificationChannelApi.create.
//   - Test connection button calls notificationChannelApi.test.

import React from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Admin } from './Admin';
import { ToastProvider } from '../components/ToastProvider';
import { renderFast } from '../test/fastMui';

vi.mock('../services/api', () => ({
  adminApi: {
    listUsers: vi.fn().mockResolvedValue([]),
    createUser: vi.fn(),
    updateUser: vi.fn(),
    deleteUser: vi.fn(),
    resetPassword: vi.fn(),
    forcePasswordRotation: vi.fn(),
    getRoles: vi.fn().mockResolvedValue({}),
    getPermissions: vi.fn().mockResolvedValue({ permission_to_roles: {}, route_permissions: {} }),
    getAuditLog: vi.fn().mockResolvedValue({ total: 0, limit: 100, offset: 0, rows: [] }),
    getSystem: vi.fn().mockResolvedValue({ version: '0.1.0', python_version: '3.13', db_url_kind: 'postgresql', db_size_mb: 10, uptime_seconds: 100, scan_count: 0, switch_count: 0, device_count: 0, user_count: 1, alert_rule_count: 0, channel_count: 1, scheduler_jobs: [] }),
  },
  auditLogApi: {
    recent: vi.fn().mockResolvedValue([]),
    getRetention: vi.fn().mockResolvedValue({ retention_days: 90, source: 'default', last_prune_at: null, last_prune_count: null, legal_hold_active: false }),
    pruneNow: vi.fn(),
  },
  rbacApi: {
    permissions: vi.fn().mockResolvedValue([]),
    roles: vi.fn().mockResolvedValue([]),
    createRole: vi.fn(),
    updateRole: vi.fn(),
    deleteRole: vi.fn(),
    assignRoleToUser: vi.fn(),
  },
  notificationChannelApi: {
    getAll: vi.fn(),
    create: vi.fn(),
    delete: vi.fn(),
    test: vi.fn(),
    update: vi.fn(),
  },
  vlanArpPriorityApi: {
    list: vi.fn(),
    create: vi.fn(),
    delete: vi.fn(),
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

// Every test renders the whole Admin page: the Users tab with its DataGrid,
// then the Firewall / ARP tab with two more grids. The real grid is the
// slowest part of that render. The stub still calls renderCell, so the row
// action buttons are in the DOM. See src/test/dataGridStub.tsx.
vi.mock('@mui/x-data-grid', () => import('../test/dataGridStub'));

import { usePolling } from '../hooks/usePolling';
import { notificationChannelApi, vlanArpPriorityApi } from '../services/api';

const MOCK_FIREWALL_CHANNEL = {
  id: 99,
  name: 'checkpoint-main',
  type: 'checkpoint',
  is_active: true,
  config: { hostname: '10.0.0.254', username: 'admin', verify_ssl: true },
  quiet_hours_start: null,
  quiet_hours_end: null,
  created_at: '2026-06-01T00:00:00Z',
  updated_at: '2026-06-01T00:00:00Z',
};

// Each usePolling caller gets its own data. One shared return value would
// give the firewall channels to every usePolling caller on the page, so the
// Users grid would get channel rows in place of user rows.
function setupPolling(channels: unknown[] = []) {
  vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
    const data = fetcher === (notificationChannelApi.getAll as unknown) ? channels : [];
    return { data, loading: false, error: null, refetch: vi.fn() } as ReturnType<
      typeof usePolling
    >;
  });
}

afterEach(() => {
  vi.clearAllMocks();
});

function renderAdmin(userRole = 'admin') {
  // renderFast() turns off MUI transitions and ripples. See src/test/fastMui.tsx.
  return renderFast(
    <ToastProvider>
      <Admin userRole={userRole} />
    </ToastProvider>
  );
}

// fireEvent, not user-event: this is navigation, not the behaviour under
// test, and user-event runs a pointer-events check up the whole MUI tree.
async function navigateToFirewallTab() {
  fireEvent.click(screen.getByRole('tab', { name: /firewall \/ arp/i }));
  await screen.findByTestId('firewall-channels-grid');
}

describe('<Admin /> Firewall / ARP tab', () => {
  beforeEach(() => {
    setupPolling();
    vi.mocked(notificationChannelApi.getAll).mockResolvedValue([MOCK_FIREWALL_CHANNEL]);
    vi.mocked(vlanArpPriorityApi.list).mockResolvedValue([]);
  });

  it('renders "Firewall / ARP" tab label', () => {
    renderAdmin();
    expect(screen.getByRole('tab', { name: /firewall \/ arp/i })).toBeDefined();
  });

  it('renders the firewall channels grid after clicking the tab', async () => {
    renderAdmin();
    await navigateToFirewallTab();
    expect(screen.getByTestId('firewall-channels-grid')).toBeDefined();
  });

  it('opens "Add Firewall" dialog when button clicked', async () => {
    renderAdmin();
    await navigateToFirewallTab();

    fireEvent.click(await screen.findByRole('button', { name: /add firewall/i }));

    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('heading', { name: 'Add Firewall' })).toBeDefined();
  });

  it('fills and saves a Checkpoint config', async () => {
    vi.mocked(notificationChannelApi.create).mockResolvedValue({
      id: 100,
      name: 'cp-test',
      type: 'checkpoint',
      is_active: true,
      config: {},
      quiet_hours_start: null,
      quiet_hours_end: null,
      created_at: '2026-06-12T00:00:00Z',
      updated_at: '2026-06-12T00:00:00Z',
    });

    renderAdmin();
    await navigateToFirewallTab();

    fireEvent.click(await screen.findByRole('button', { name: /add firewall/i }));
    const dialog = await screen.findByRole('dialog');

    // One change event per field: typing key by key re-renders the whole
    // Admin tree per keystroke and made this the slowest test under load.
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'cp-test' } });
    fireEvent.change(within(dialog).getByLabelText(/hostname \/ ip/i), { target: { value: '10.0.0.254' } });
    fireEvent.change(within(dialog).getByLabelText(/^Username/i), { target: { value: 'admin' } });
    fireEvent.change(within(dialog).getByLabelText(/^Password/i), { target: { value: 'secret' } });

    fireEvent.click(within(dialog).getByRole('button', { name: /add firewall$/i }));

    await waitFor(() => {
      expect(notificationChannelApi.create).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'cp-test',
          type: 'checkpoint',
          config: expect.objectContaining({ hostname: '10.0.0.254' }),
        })
      );
    });
  });

  it('shows the VLAN ARP priority grid', async () => {
    renderAdmin();
    await navigateToFirewallTab();
    expect(await screen.findByTestId('vlan-arp-priority-grid')).toBeDefined();
  });

  it('renders "Add Priority Rule" button', async () => {
    renderAdmin();
    await navigateToFirewallTab();
    expect(await screen.findByRole('button', { name: /add priority rule/i })).toBeDefined();
  });

  it('calls test API when test connection button clicked', async () => {
    vi.mocked(notificationChannelApi.test).mockResolvedValue({
      delivered: true,
      channel_type: 'checkpoint',
      channel_name: 'checkpoint-main',
    });
    setupPolling([MOCK_FIREWALL_CHANNEL]);

    renderAdmin();
    await navigateToFirewallTab();

    fireEvent.click(
      await screen.findByRole('button', { name: /test firewall checkpoint-main/i })
    );

    expect(
      await screen.findByText(/connection test passed for checkpoint-main/i)
    ).toBeDefined();
    expect(notificationChannelApi.test).toHaveBeenCalledWith(99, expect.any(Object));
  });
});
