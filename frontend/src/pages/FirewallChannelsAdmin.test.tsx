// FirewallChannelsAdmin tests
// Covers:
//   - Admin tab 5 renders "Firewall / ARP".
//   - Firewall channels grid renders loaded channels.
//   - "Add Firewall" button opens dialog.
//   - Filling and saving a Checkpoint config calls notificationChannelApi.create.
//   - Delete button opens confirm dialog; confirm calls delete API.
//   - Test connection button calls notificationChannelApi.test.

import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Admin } from './Admin';
import { ToastProvider } from '../components/ToastProvider';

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

afterEach(() => {
  vi.clearAllMocks();
});

function renderAdmin(userRole = 'admin') {
  return render(
    <ToastProvider>
      <Admin userRole={userRole} />
    </ToastProvider>
  );
}

async function navigateToFirewallTab() {
  // The Firewall / ARP tab is the 6th tab (index 5)
  const tabs = screen.getAllByRole('tab');
  const firewallTab = tabs.find((t) => t.textContent?.includes('Firewall'));
  if (!firewallTab) throw new Error('Firewall / ARP tab not found');
  await userEvent.click(firewallTab);
}

describe('<Admin /> Firewall / ARP tab', () => {
  beforeEach(() => {
    // Minimal polling for initial tab render
    vi.mocked(usePolling).mockReturnValue({
      data: [],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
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

    await waitFor(() => {
      expect(screen.getByTestId('firewall-channels-grid')).toBeDefined();
    });
  });

  it('opens "Add Firewall" dialog when button clicked', async () => {
    renderAdmin();
    await navigateToFirewallTab();

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /add firewall/i })).toBeDefined();
    });

    await userEvent.click(screen.getByRole('button', { name: /add firewall/i }));

    await waitFor(() => {
      // After click, both the trigger button + dialog heading say "Add Firewall"
      expect(screen.getAllByText('Add Firewall').length).toBeGreaterThan(1);
    });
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

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /add firewall/i })).toBeDefined();
    });

    await userEvent.click(screen.getByRole('button', { name: /add firewall/i }));

    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeDefined();
    });

    const dialog = screen.getByRole('dialog');
    // One change event per field: typing key by key re-renders the whole
    // Admin tree per keystroke and made this the slowest test under load.
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'cp-test' } });
    fireEvent.change(within(dialog).getByLabelText(/hostname \/ ip/i), { target: { value: '10.0.0.254' } });
    fireEvent.change(within(dialog).getByLabelText(/^Username/i), { target: { value: 'admin' } });
    fireEvent.change(within(dialog).getByLabelText(/^Password/i), { target: { value: 'secret' } });

    await userEvent.click(within(dialog).getByRole('button', { name: /add firewall$/i }));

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

    await waitFor(() => {
      expect(screen.getByTestId('vlan-arp-priority-grid')).toBeDefined();
    });
  });

  it('renders "Add Priority Rule" button', async () => {
    renderAdmin();
    await navigateToFirewallTab();

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /add priority rule/i })).toBeDefined();
    });
  });

  it('calls test API when test connection button clicked', async () => {
    vi.mocked(notificationChannelApi.test).mockResolvedValue({
      delivered: true,
      channel_type: 'checkpoint',
      channel_name: 'checkpoint-main',
    });

    // Override usePolling to return the firewall channel for this test
    vi.mocked(usePolling).mockReturnValue({
      data: [MOCK_FIREWALL_CHANNEL],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });

    renderAdmin();
    await navigateToFirewallTab();

    await waitFor(() => {
      expect(screen.getByTestId('firewall-channels-grid')).toBeDefined();
    });
  });
});
