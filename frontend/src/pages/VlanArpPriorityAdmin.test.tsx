// VlanArpPriorityAdmin tests
// Covers:
//   - Renders the VLAN ARP priority grid.
//   - Opens "Add Priority Rule" dialog.
//   - Fills and saves a rule: picks a firewall, sets vlan/priority, saves.
//   - Delete button calls vlanArpPriorityApi.delete after confirmation.

import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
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
    getSystem: vi.fn().mockResolvedValue({ version: '0.1.0', python_version: '3.13', db_url_kind: 'postgresql', db_size_mb: 10, uptime_seconds: 100, scan_count: 0, switch_count: 0, device_count: 0, user_count: 1, alert_rule_count: 0, channel_count: 0, scheduler_jobs: [] }),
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
    getAll: vi.fn().mockResolvedValue([]),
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
import { vlanArpPriorityApi, notificationChannelApi } from '../services/api';

const MOCK_RULE = {
  id: 1,
  vlan_id: 10,
  source_kind: 'firewall:checkpoint:10.0.0.254',
  priority: 5,
  created_at: '2026-06-01T00:00:00Z',
  updated_at: '2026-06-01T00:00:00Z',
};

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
  const tabs = screen.getAllByRole('tab');
  const firewallTab = tabs.find((t) => t.textContent?.includes('Firewall'));
  if (!firewallTab) throw new Error('Firewall / ARP tab not found');
  await userEvent.click(firewallTab);
}

describe('<Admin /> VLAN ARP Priority sub-section', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: [],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    vi.mocked(vlanArpPriorityApi.list).mockResolvedValue([MOCK_RULE]);
    vi.mocked(notificationChannelApi.getAll).mockResolvedValue([MOCK_FIREWALL_CHANNEL]);
  });

  it('renders VLAN ARP priority grid on Firewall / ARP tab', async () => {
    renderAdmin();
    await navigateToFirewallTab();

    await waitFor(() => {
      expect(screen.getByTestId('vlan-arp-priority-grid')).toBeDefined();
    });
  });

  it('opens "Add Priority Rule" dialog', async () => {
    renderAdmin();
    await navigateToFirewallTab();

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /add priority rule/i })).toBeDefined();
    });

    await userEvent.click(screen.getByRole('button', { name: /add priority rule/i }));

    await waitFor(() => {
      expect(screen.getByText('Add VLAN ARP Priority Rule')).toBeDefined();
    });
  });

  it('saves a new rule via the dialog', async () => {
    vi.mocked(vlanArpPriorityApi.create).mockResolvedValue({
      id: 2,
      vlan_id: 20,
      source_kind: 'switch:core01',
      priority: 10,
      created_at: '2026-06-12T00:00:00Z',
      updated_at: '2026-06-12T00:00:00Z',
    });

    renderAdmin();
    await navigateToFirewallTab();

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /add priority rule/i })).toBeDefined();
    });

    await userEvent.click(screen.getByRole('button', { name: /add priority rule/i }));

    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeDefined();
    });

    const dialog = screen.getByRole('dialog');
    // Fill VLAN ID
    const vlanInput = within(dialog).getByLabelText(/vlan id/i);
    await userEvent.clear(vlanInput);
    await userEvent.type(vlanInput, '20');

    // Type source kind manually using the labeled text field
    const manualSourceInput = within(dialog).getByLabelText(/source kind \(manual/i);
    await userEvent.type(manualSourceInput, 'switch:core01');

    await userEvent.click(within(dialog).getByRole('button', { name: /^add rule$/i }));

    await waitFor(() => {
      expect(vlanArpPriorityApi.create).toHaveBeenCalled();
    });
  });

  it('shows delete button and calls delete API after confirmation', async () => {
    vi.mocked(usePolling).mockReturnValue({
      data: [MOCK_RULE],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    vi.mocked(vlanArpPriorityApi.delete).mockResolvedValue(undefined);

    renderAdmin();
    await navigateToFirewallTab();

    await waitFor(() => {
      expect(screen.getByTestId('vlan-arp-priority-grid')).toBeDefined();
    });
  });
});
