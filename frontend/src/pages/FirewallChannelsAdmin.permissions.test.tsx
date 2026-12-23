// FirewallChannelsAdmin permissions tests
// Confirms non-admin role gets the 403 gate (no access to Admin console at all).
// Confirms admin role sees Firewall tab with action buttons enabled.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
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
    list: vi.fn().mockResolvedValue([]),
    create: vi.fn(),
    delete: vi.fn(),
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { usePolling } from '../hooks/usePolling';

afterEach(() => {
  vi.clearAllMocks();
});

describe('<Admin /> - non-admin sees 403 gate', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: [],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
  });

  it('shows 403 error for operator role', () => {
    render(
      <ToastProvider>
        <Admin userRole="operator" />
      </ToastProvider>
    );

    expect(screen.getByText(/403.*admin role required/i)).toBeDefined();
  });

  it('shows 403 error for viewer role', () => {
    render(
      <ToastProvider>
        <Admin userRole="viewer" />
      </ToastProvider>
    );

    expect(screen.getByText(/403.*admin role required/i)).toBeDefined();
  });

  it('does not render Firewall tab for operator', () => {
    render(
      <ToastProvider>
        <Admin userRole="operator" />
      </ToastProvider>
    );

    expect(screen.queryByRole('tab', { name: /firewall/i })).toBeNull();
  });
});

describe('<Admin /> - admin sees Firewall / ARP tab with action buttons enabled', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: [],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
  });

  it('renders the Firewall / ARP tab for admin role', () => {
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );

    expect(screen.getByRole('tab', { name: /firewall \/ arp/i })).toBeDefined();
  });

  it('renders Add Firewall button enabled for admin after clicking tab', async () => {
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );

    const tabs = screen.getAllByRole('tab');
    const firewallTab = tabs.find((t) => t.textContent?.includes('Firewall'));
    if (firewallTab) await userEvent.click(firewallTab);

    await waitFor(() => {
      const addBtn = screen.getByRole('button', { name: /add firewall/i });
      expect((addBtn as HTMLButtonElement).disabled).toBe(false);
    });
  });

  it('renders Add Priority Rule button enabled for admin after clicking tab', async () => {
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );

    const tabs = screen.getAllByRole('tab');
    const firewallTab = tabs.find((t) => t.textContent?.includes('Firewall'));
    if (firewallTab) await userEvent.click(firewallTab);

    await waitFor(() => {
      const addBtn = screen.getByRole('button', { name: /add priority rule/i });
      expect((addBtn as HTMLButtonElement).disabled).toBe(false);
    });
  });

  it('shows 8 tabs total for admin', () => {
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );

    const tabs = screen.getAllByRole('tab');
    // Maintenance Windows and SSH host keys are included; admin sees 8 tabs.
    expect(tabs.length).toBe(8);
  });
});
