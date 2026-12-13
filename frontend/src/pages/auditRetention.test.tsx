// AuditRetentionPanel tests.
//
// Covers:
//   - Panel renders correctly with env-sourced 90-day retention.
//   - Source chip label is correct for each source value.
//   - "Prune now" click calls auditLogApi.pruneNow and shows a success toast.
//   - Legal hold banner + disabled prune button + 423 toast.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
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
    getAuditLog: vi.fn().mockResolvedValue({ total: 0, limit: 50, offset: 0, rows: [] }),
    getSystem: vi.fn().mockResolvedValue(null),
  },
  auditLogApi: {
    recent: vi.fn().mockResolvedValue([]),
    getRetention: vi.fn(),
    pruneNow: vi.fn(),
  },
  // rbacApi is imported by Admin.tsx (used in AdminUsers for AssignRoleDialog).
  rbacApi: {
    permissions: vi.fn().mockResolvedValue([]),
    roles: vi.fn().mockResolvedValue([]),
    createRole: vi.fn(),
    updateRole: vi.fn(),
    deleteRole: vi.fn(),
    assignRoleToUser: vi.fn(),
  },
}));

vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { usePolling } from '../hooks/usePolling';
import { auditLogApi } from '../services/api';

type RetentionData = {
  retention_days: number;
  source: 'env' | 'db' | 'default';
  last_prune_at: string | null;
  last_prune_count: number | null;
  legal_hold_active: boolean;
};

const MOCK_RETENTION_ENV: RetentionData = {
  retention_days: 90,
  source: 'env',
  last_prune_at: '2026-06-01T03:00:00Z',
  last_prune_count: 12,
  legal_hold_active: false,
};

const MOCK_RETENTION_LEGAL_HOLD: RetentionData = {
  ...MOCK_RETENTION_ENV,
  legal_hold_active: true,
};

afterEach(() => {
  vi.clearAllMocks();
});

import { rbacApi } from '../services/api';

// Sets up usePolling so that the AuditRetentionPanel call returns retentionData
// and all other calls return safe empty defaults.
function setupPollingMock(retentionData: RetentionData | null = MOCK_RETENTION_ENV) {
  vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
    // AuditRetentionPanel passes auditLogApi.getRetention directly.
    if (fetcher === (auditLogApi.getRetention as unknown)) {
      return { data: retentionData, loading: false, error: null, refetch: vi.fn() };
    }
    // AdminUsers calls usePolling(rbacApi.roles) - must return an array.
    if (fetcher === (rbacApi.roles as unknown)) {
      return { data: [], loading: false, error: null, refetch: vi.fn() };
    }
    // AdminUsers calls usePolling(adminApi.listUsers) - must return an array.
    // AdminRoles / AdminAuditLog - return an audit-log envelope for the audit
    // log DataGrid or empty array for others.
    return {
      data: { total: 0, limit: 50, offset: 0, rows: [] },
      loading: false,
      error: null,
      refetch: vi.fn(),
    };
  });
}

// Helper - renders Admin at the Audit Log tab with ToastProvider.
async function renderAdminAuditTab(retentionData: RetentionData | null = MOCK_RETENTION_ENV) {
  // The Users tab is shown first; AdminUsers calls usePolling(adminApi.listUsers).
  // We need the mock set up BEFORE render.
  setupPollingMock(retentionData);

  const utils = render(
    <ToastProvider>
      <Admin userRole="admin" />
    </ToastProvider>
  );

  // Navigate to Audit Log tab (index 3, label "Audit Log").
  const auditTab = utils.getByRole('tab', { name: /audit log/i });
  await userEvent.click(auditTab);

  return utils;
}

describe('AuditRetentionPanel - renders with env source', () => {
  it('shows the retention days', async () => {
    await renderAdminAuditTab();
    // Body text is "<strong>Retention:</strong> 90 days" so the parent has "Retention: 90 days".
    expect(screen.getByText(/90 days/i)).toBeInTheDocument();
  });

  it('shows the env source chip', async () => {
    await renderAdminAuditTab();
    expect(screen.getByText('env')).toBeInTheDocument();
  });

  it('shows the last prune relative date section', async () => {
    await renderAdminAuditTab();
    expect(screen.getByText(/last prune/i)).toBeInTheDocument();
  });

  it('shows the prune count', async () => {
    await renderAdminAuditTab();
    expect(screen.getByText(/12 row/i)).toBeInTheDocument();
  });

  it('renders the Prune now button', async () => {
    await renderAdminAuditTab();
    expect(screen.getByRole('button', { name: /prune audit log now/i })).toBeInTheDocument();
  });

  it('shows the env var explanation note', async () => {
    await renderAdminAuditTab();
    expect(screen.getByText(/NETMAPPER_AUDIT_RETENTION_DAYS/)).toBeInTheDocument();
  });

  it('Prune now button is enabled when legal hold is off', async () => {
    await renderAdminAuditTab();
    const pruneBtn = screen.getByRole('button', { name: /prune audit log now/i });
    expect(pruneBtn).not.toBeDisabled();
  });
});

describe('AuditRetentionPanel - Prune now action', () => {
  it('calls pruneNow and shows success toast on click', async () => {
    vi.mocked(auditLogApi.pruneNow).mockResolvedValue({ deleted: 5, retention_days: 90 });
    await renderAdminAuditTab();

    const pruneBtn = screen.getByRole('button', { name: /prune audit log now/i });
    await userEvent.click(pruneBtn);

    await waitFor(() => {
      expect(auditLogApi.pruneNow).toHaveBeenCalledTimes(1);
    });

    // Toast should appear with delete count.
    await waitFor(() => {
      expect(screen.getByText(/pruned 5 rows/i)).toBeInTheDocument();
    });
  });
});

describe('AuditRetentionPanel - source chip labels', () => {
  it('shows db source chip', async () => {
    await renderAdminAuditTab({
      retention_days: 30,
      source: 'db',
      last_prune_at: null,
      last_prune_count: null,
      legal_hold_active: false,
    });
    expect(screen.getByText('db')).toBeInTheDocument();
  });

  it('shows default source chip', async () => {
    await renderAdminAuditTab({
      retention_days: 90,
      source: 'default',
      last_prune_at: null,
      last_prune_count: null,
      legal_hold_active: false,
    });
    expect(screen.getByText('default')).toBeInTheDocument();
  });
});

describe('AuditRetentionPanel - legal hold', () => {
  it('shows legal hold banner when legal_hold_active is true', async () => {
    await renderAdminAuditTab(MOCK_RETENTION_LEGAL_HOLD);
    expect(screen.getByTestId('retention-legal-hold-alert')).toBeInTheDocument();
    expect(screen.getByText(/Legal hold is active/i)).toBeInTheDocument();
  });

  it('does not show legal hold banner when legal_hold_active is false', async () => {
    await renderAdminAuditTab(MOCK_RETENTION_ENV);
    expect(screen.queryByTestId('retention-legal-hold-alert')).not.toBeInTheDocument();
  });

  it('Prune now button is disabled when legal hold is active', async () => {
    await renderAdminAuditTab(MOCK_RETENTION_LEGAL_HOLD);
    const pruneBtn = screen.getByRole('button', { name: /prune audit log now/i });
    expect(pruneBtn).toBeDisabled();
  });

  it('shows backend 423 detail as toast when prune-now returns 423', async () => {
    // Simulate race condition: hold activates between render and click.
    setupPollingMock(MOCK_RETENTION_ENV);
    const utils = render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );
    const auditTab = utils.getByRole('tab', { name: /audit log/i });
    await userEvent.click(auditTab);

    vi.mocked(auditLogApi.pruneNow).mockRejectedValue(
      new Error(
        'Audit log prune blocked: organization legal hold is active. Toggle Settings > Organization > Compliance > Legal hold to release.'
      )
    );

    const pruneBtn = screen.getByRole('button', { name: /prune audit log now/i });
    await userEvent.click(pruneBtn);

    await waitFor(() => {
      expect(screen.getByText(/Audit log prune blocked/i)).toBeInTheDocument();
    });
  });

  it('legal hold banner contains navigation hint to settings', async () => {
    await renderAdminAuditTab(MOCK_RETENTION_LEGAL_HOLD);
    const alert = screen.getByTestId('retention-legal-hold-alert');
    expect(alert).toHaveTextContent(/Settings/i);
    expect(alert).toHaveTextContent(/Compliance/i);
  });
});
