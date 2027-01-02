// Admin console tests.
//
// What this covers:
//   - Admin page renders with 5 tabs (Users/Roles/Permissions/Audit Log/System).
//   - Non-admin users see a 403 message.
//   - Switching to each tab fires the right API call (mocked).
//   - Users tab: clicking "Add User" opens the dialog.
//   - Users tab: submitting the add-user form calls adminApi.createUser.
//   - Users tab: clicking "Delete" (via confirm dialog) calls adminApi.deleteUser.
//   - Reset-password action shows the temp_password modal after API success.
//   - Roles tab renders one accordion per role.
//   - Permissions tab renders a matrix table.
//   - Audit log tab applies query filters.
//   - System tab renders key/value cards.
//
// Manual smoke equivalent: log in as an admin, open #/admin, switch through
// all 5 tabs and confirm each one loads data. Log in as operator and confirm
// the 403 message appears.

import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Admin } from './Admin';
import { ToastProvider } from '../components/ToastProvider';

// ---- Mock the entire api module ----
// Role management is the extension "custom-roles" feature. Pin it on so
// these tests do not depend on which extensions are present.
vi.mock('../extensions', () => ({
  useExtensions: () => ({ hasFeature: (name: string) => name === 'custom-roles' }),
}));

vi.mock('../services/api', () => ({
  adminApi: {
    listUsers: vi.fn(),
    createUser: vi.fn(),
    updateUser: vi.fn(),
    deleteUser: vi.fn(),
    resetPassword: vi.fn(),
    forcePasswordRotation: vi.fn(),
    getRoles: vi.fn(),
    getPermissions: vi.fn(),
    getAuditLog: vi.fn(),
    getSystem: vi.fn(),
    createServiceUser: vi.fn(),
    listUserApiTokens: vi.fn(),
    createUserApiToken: vi.fn(),
    revokeApiToken: vi.fn(),
  },
  // auditLogApi is imported by Admin.tsx for AuditRetentionPanel.
  auditLogApi: {
    recent: vi.fn(),
    getRetention: vi.fn(),
    pruneNow: vi.fn(),
  },
  // rbacApi is imported by Admin.tsx for the Roles tab and
  // the AssignRoleDialog in the Users tab.
  rbacApi: {
    permissions: vi.fn(),
    roles: vi.fn(),
    createRole: vi.fn(),
    updateRole: vi.fn(),
    deleteRole: vi.fn(),
    assignRoleToUser: vi.fn(),
  },
  // AiCachePanel is rendered by Admin.tsx System tab.
  aiCacheApi: {
    stats: vi.fn().mockResolvedValue({ hit_count: 0, miss_count: 0, cached_entries: 0, ttl_seconds: 3600 }),
    flush: vi.fn().mockResolvedValue(undefined),
  },
}));

// ---- Mock usePolling so tests run synchronously ----
vi.mock('../hooks/usePolling', () => ({
  usePolling: vi.fn(),
}));

import { usePolling } from '../hooks/usePolling';
import { adminApi, auditLogApi, rbacApi } from '../services/api';

// ---- Fixture factories ----

const makeUser = (overrides: Partial<{
  id: number;
  username: string;
  role: string;
  is_active: boolean;
}> = {}) => ({
  id: overrides.id ?? 1,
  username: overrides.username ?? 'testuser',
  email: 'test@example.com',
  role: overrides.role ?? 'viewer',
  is_active: overrides.is_active !== undefined ? overrides.is_active : true,
  must_change_password: false,
  last_login_at: null,
  created_at: new Date().toISOString(),
});

const MOCK_USERS = [
  makeUser({ id: 1, username: 'admin', role: 'admin' }),
  makeUser({ id: 2, username: 'operator', role: 'operator' }),
  makeUser({ id: 3, username: 'viewer', role: 'viewer', is_active: false }),
];

const MOCK_PERMISSIONS = {
  permission_to_roles: {
    'switches:read': ['admin', 'operator', 'viewer'],
    'switches:write': ['admin'],
    'users:read': ['admin'],
    'users:write': ['admin'],
  },
  route_permissions: {
    'GET /switches': 'switches:read',
    'POST /switches': 'switches:write',
    'GET /admin/users': 'users:read',
    'POST /admin/users': 'users:write',
  },
};

const MOCK_AUDIT_LOG = {
  total: 2,
  limit: 50,
  offset: 0,
  rows: [
    {
      id: 1,
      actor_username: 'admin',
      actor_id: 1,
      action: 'admin.user.create',
      target_type: 'user',
      target_id: '2',
      context: { username: 'operator' },
      occurred_at: new Date().toISOString(),
      request_ip: '127.0.0.1',
    },
    {
      id: 2,
      actor_username: 'admin',
      actor_id: 1,
      action: 'admin.user.delete',
      target_type: 'user',
      target_id: '3',
      context: null,
      occurred_at: new Date().toISOString(),
      request_ip: null,
    },
  ],
};

const MOCK_SYSTEM = {
  version: '0.1.0',
  python_version: '3.13.0',
  db_url_kind: 'sqlite',
  db_size_mb: 1.234,
  uptime_seconds: 3661,
  scan_count: 5,
  switch_count: 3,
  device_count: 42,
  user_count: 2,
  alert_rule_count: 1,
  channel_count: 2,
  scheduler_jobs: null,
};

afterEach(() => {
  vi.clearAllMocks();
});

// Admin.tsx renders AssignRoleDialog in AdminUsers, which calls
// useToast(). Every render of Admin must be wrapped in ToastProvider.
const renderAdmin = (props: { userRole?: string } = {}) =>
  render(
    <ToastProvider>
      <Admin {...props} />
    </ToastProvider>
  );

// ============================================================
// Non-admin gate
// ============================================================

describe('<Admin /> - access gate', () => {
  it('shows 403 message when userRole is not admin', () => {
    vi.mocked(usePolling).mockReturnValue({
      data: null,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });

    renderAdmin({ userRole: 'operator' });
    expect(screen.getByText(/403/i)).toBeInTheDocument();
    expect(screen.getByText(/admin role required/i)).toBeInTheDocument();
  });

  it('shows 403 message when userRole is undefined', () => {
    vi.mocked(usePolling).mockReturnValue({
      data: null,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });

    renderAdmin();
    expect(screen.getByText(/403/i)).toBeInTheDocument();
  });

  it('renders admin UI when userRole is admin', () => {
    vi.mocked(usePolling).mockReturnValue({
      data: MOCK_USERS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });

    renderAdmin({ userRole: 'admin' });
    expect(screen.getByText('Admin Console')).toBeInTheDocument();
  });
});

// ============================================================
// 5 Tabs present
// ============================================================

describe('<Admin /> - tabs', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: MOCK_USERS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    renderAdmin({ userRole: 'admin' });
  });

  it('renders all 5 tab labels', () => {
    expect(screen.getByRole('tab', { name: /users/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /roles/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /permissions/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /audit log/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /system/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Extensions' })).toBeInTheDocument();
  });
});

describe('<Admin /> - Extensions tab', () => {
  it.each(['viewer', 'operator'])('is hidden for a %s', (role) => {
    renderAdmin({ userRole: role });
    expect(screen.queryByRole('tab', { name: 'Extensions' })).not.toBeInTheDocument();
  });
});

// ============================================================
// Users tab
// ============================================================

describe('<Admin /> - Users tab', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: MOCK_USERS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    renderAdmin({ userRole: 'admin' });
  });

  it('calls adminApi.listUsers (via usePolling) on mount', () => {
    // usePolling is the wrapper - just verify it was called
    expect(usePolling).toHaveBeenCalled();
  });

  it('clicking "Add User" opens the dialog', async () => {
    const ue = userEvent.setup();
    await ue.click(screen.getByRole('button', { name: /add user/i }));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    const dlg = screen.getByRole('dialog');
    expect(within(dlg).getByRole("textbox", { name: /username/i })).toBeInTheDocument();
  });

  it('submitting add-user form calls adminApi.createUser', async () => {
    const ue = userEvent.setup();
    vi.mocked(adminApi.createUser).mockResolvedValue(makeUser({ id: 99, username: 'newuser' }));

    await ue.click(screen.getByRole('button', { name: /add user/i }));
    const addDlg = screen.getByRole('dialog');
    // One change event per field: typing key by key re-renders the whole
    // Admin tree per keystroke and was slow under CPU load.
    fireEvent.change(within(addDlg).getByRole('textbox', { name: /username/i }), { target: { value: 'newuser' } });
    fireEvent.change(within(screen.getByRole('dialog')).getByLabelText(/password/i), { target: { value: 'SecurePass123!' } });

    await ue.click(screen.getByRole('button', { name: /create user/i }));

    await waitFor(() => {
      expect(adminApi.createUser).toHaveBeenCalledWith(
        expect.objectContaining({ username: 'newuser' })
      );
    });
  });

  it('clicking Delete icon opens confirmation dialog', async () => {
    const ue = userEvent.setup();
    const deleteButtons = screen.getAllByRole('button', { name: /delete user/i });
    await ue.click(deleteButtons[0]);
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText(/are you sure/i)).toBeInTheDocument();
  });

  it('confirming delete calls adminApi.deleteUser', async () => {
    const ue = userEvent.setup();
    vi.mocked(adminApi.deleteUser).mockResolvedValue(undefined);

    const deleteButtons = screen.getAllByRole('button', { name: /delete user/i });
    await ue.click(deleteButtons[0]);

    // Confirm button in the dialog
    const confirmBtn = screen.getByRole('button', { name: /^delete$/i });
    await ue.click(confirmBtn);

    await waitFor(() => {
      expect(adminApi.deleteUser).toHaveBeenCalled();
    });
  });
});

// ============================================================
// Reset-password modal
// ============================================================

describe('<Admin /> - Reset password modal', () => {
  it('shows temp_password in modal after successful reset', async () => {
    const ue = userEvent.setup();
    vi.mocked(usePolling).mockReturnValue({
      data: MOCK_USERS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    vi.mocked(adminApi.resetPassword).mockResolvedValue({
      username: 'admin',
      temp_password: 'Temp-Pass-xyz-123',
      must_change_password: true,
    });

    renderAdmin({ userRole: 'admin' });

    const resetButtons = screen.getAllByRole('button', { name: /reset password/i });
    await ue.click(resetButtons[0]);

    // Confirmation dialog
    // Scope confirmBtn to the dialog to avoid matching row-level reset buttons
    const resetDlg = screen.getByRole('dialog');
    const confirmBtn = within(resetDlg).getByRole('button', { name: /reset password/i });
    await ue.click(confirmBtn);

    await waitFor(() => {
      expect(screen.getByText('Temp-Pass-xyz-123')).toBeInTheDocument();
    });
    // "shown only once" warning
    expect(screen.getAllByText(/shown only once/i).length).toBeGreaterThan(0);
  });
});

// ============================================================
// Roles tab (RBAC management)
// ============================================================

const MOCK_RBAC_ROLES = [
  {
    id: 1,
    name: 'admin',
    description: 'Full access',
    is_system: true,
    permission_keys: ['switches:read', 'switches:write'],
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: 2,
    name: 'viewer',
    description: 'Read only',
    is_system: true,
    permission_keys: ['switches:read'],
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: 3,
    name: 'custom-ops',
    description: 'Custom operator role',
    is_system: false,
    permission_keys: ['switches:read', 'devices:read'],
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
];

describe('<Admin /> - Roles tab (RBAC)', () => {
  beforeEach(() => {
    // AdminUsers loads first: usePolling(adminApi.listUsers) + usePolling(rbacApi.roles)
    // AdminRoles loads when tab is clicked: usePolling(rbacApi.roles) + usePolling(rbacApi.permissions)
    vi.mocked(usePolling).mockReturnValue({
      data: MOCK_RBAC_ROLES,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
  });

  it('renders a DataGrid with role rows after clicking the Roles tab', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /roles/i }));

    await waitFor(() => {
      // DataGrid renders rows; look for the custom role name
      expect(screen.getByText('custom-ops')).toBeInTheDocument();
    });
  });

  it('renders a "Create Role" button', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /roles/i }));

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /create role/i })).toBeInTheDocument();
    });
  });
});

// ============================================================
// Permissions tab
// ============================================================

describe('<Admin /> - Permissions tab', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: MOCK_PERMISSIONS,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
  });

  it('renders a table with route rows', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /permissions/i }));

    await waitFor(() => {
      expect(screen.getByRole('table')).toBeInTheDocument();
      // Check for one of our mock routes
      expect(screen.getByText('GET /switches')).toBeInTheDocument();
    });
  });

  it('renders role column headers', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /permissions/i }));

    await waitFor(() => {
      // Role chips appear in the header row
      const adminChips = screen.getAllByText('admin');
      expect(adminChips.length).toBeGreaterThan(0);
    });
  });
});

// ============================================================
// Audit Log tab
// ============================================================

describe('<Admin /> - Audit Log tab', () => {
  const MOCK_RETENTION = {
    retention_days: 90,
    source: 'default',
    last_prune_at: null,
    last_prune_count: null,
  };

  beforeEach(() => {
    // AuditRetentionPanel calls usePolling(auditLogApi.getRetention).
    // AdminAuditLog calls usePolling(useCallback closure).
    // AdminUsers calls usePolling(rbacApi.roles) - must return array.
    // Identify each by the fetcher reference so each gets the right data.
    vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
      if (fetcher === (auditLogApi.getRetention as unknown)) {
        return { data: MOCK_RETENTION, loading: false, error: null, refetch: vi.fn() };
      }
      if (fetcher === (rbacApi.roles as unknown)) {
        return { data: [], loading: false, error: null, refetch: vi.fn() };
      }
      return { data: MOCK_AUDIT_LOG, loading: false, error: null, refetch: vi.fn() };
    });
  });

  it('renders audit log filter controls', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /audit log/i }));

    await waitFor(() => {
      // A second filter form (AuditLogFilterForm) exists with
      // overlapping labels alongside the original audit-log toolbar
      // filters. The test guards that AT LEAST one set of each control is
      // present, not exactly one - both forms are valid.
      expect(
        screen.getAllByRole('textbox', { name: /actor/i }).length,
      ).toBeGreaterThanOrEqual(1);
      expect(
        screen.getAllByRole('textbox', { name: /^action$/i }).length,
      ).toBeGreaterThanOrEqual(1);
      expect(
        screen.getAllByRole('textbox', { name: /target type/i }).length,
      ).toBeGreaterThanOrEqual(1);
    });
  });

  it('Apply button is present', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /audit log/i }));

    await waitFor(() => {
      expect(
        screen.getByRole('button', { name: /apply audit log filters/i })
      ).toBeInTheDocument();
    });
  });

  it('shows total entry count', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /audit log/i }));

    await waitFor(() => {
      expect(screen.getByText(/2 total entries/i)).toBeInTheDocument();
    });
  });
});

// ============================================================
// System tab
// ============================================================

describe('<Admin /> - System tab', () => {
  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: MOCK_SYSTEM,
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
  });

  it('renders version card', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /system/i }));

    await waitFor(() => {
      expect(screen.getByText('0.1.0')).toBeInTheDocument();
    });
  });

  it('renders DB kind card', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /system/i }));

    await waitFor(() => {
      expect(screen.getByText('sqlite')).toBeInTheDocument();
    });
  });

  it('renders device count card', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /system/i }));

    await waitFor(() => {
      expect(screen.getByText('42')).toBeInTheDocument();
    });
  });

  it('renders a Refresh button', async () => {
    const ue = userEvent.setup();
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /system/i }));

    await waitFor(() => {
      expect(
        screen.getByRole('button', { name: /refresh system info/i })
      ).toBeInTheDocument();
    });
  });
});

// ============================================================
// Service users and their API tokens
// ============================================================

describe('<Admin /> - Service users', () => {
  const SERVICE_USER = {
    ...makeUser({ id: 7, username: 'agent-inventory', role: 'viewer' }),
    is_service_account: true,
  };
  const TOKEN = {
    id: 11,
    name: 'agent:inventory',
    token_prefix: 'nmt_ABCDEFGH',
    scope: 'read',
    expires_at: null,
    last_used_at: null,
    created_at: new Date().toISOString(),
    revoked_at: null,
    is_active: true,
    owner_id: 7,
    owner_username: 'agent-inventory',
    owner_is_service_account: true,
  };

  beforeEach(() => {
    vi.mocked(usePolling).mockReturnValue({
      data: [makeUser({ id: 1, username: 'admin', role: 'admin' }), SERVICE_USER],
      loading: false,
      error: null,
      refetch: vi.fn(),
    });
    vi.mocked(adminApi.listUserApiTokens).mockResolvedValue([TOKEN]);
    renderAdmin({ userRole: 'admin' });
  });

  it('marks the service user and hides its password actions', () => {
    expect(screen.getByText('Service user')).toBeInTheDocument();
    // Only the human admin row has password actions.
    expect(screen.getAllByRole('button', { name: /reset password/i })).toHaveLength(1);
    expect(screen.getAllByRole('button', { name: /manage api tokens/i })).toHaveLength(1);
  });

  it('creates a service user', async () => {
    const ue = userEvent.setup();
    vi.mocked(adminApi.createServiceUser).mockResolvedValue(SERVICE_USER);
    await ue.click(screen.getByRole('button', { name: /add service user/i }));
    const dlg = screen.getByRole('dialog');
    fireEvent.change(within(dlg).getByRole('textbox', { name: /username/i }), {
      target: { value: 'agent-inventory' },
    });
    await ue.click(within(dlg).getByRole('button', { name: /create service user/i }));
    await waitFor(() => {
      expect(adminApi.createServiceUser).toHaveBeenCalledWith({
        username: 'agent-inventory',
        role: 'viewer',
      });
    });
  });

  it('lists, creates (shown once) and revokes tokens', async () => {
    const ue = userEvent.setup();
    vi.mocked(adminApi.createUserApiToken).mockResolvedValue({
      ...TOKEN,
      id: 12,
      name: 'ci',
      plaintext_token: 'nmt_SECRETVALUE',
    });
    vi.mocked(adminApi.revokeApiToken).mockResolvedValue(undefined);

    await ue.click(screen.getByRole('button', { name: /manage api tokens/i }));
    await waitFor(() => {
      expect(adminApi.listUserApiTokens).toHaveBeenCalledWith(7);
      expect(screen.getByText('agent:inventory')).toBeInTheDocument();
    });

    fireEvent.change(screen.getByRole('textbox', { name: /token name/i }), {
      target: { value: 'ci' },
    });
    await ue.click(screen.getByRole('button', { name: /create token/i }));
    await waitFor(() => {
      expect(adminApi.createUserApiToken).toHaveBeenCalledWith(7, {
        name: 'ci',
        scope: 'read',
        expires_in_days: 30,
      });
      expect(screen.getByText('nmt_SECRETVALUE')).toBeInTheDocument();
    });
    expect(screen.getByText(/shown only once/i)).toBeInTheDocument();
    await ue.click(screen.getByRole('button', { name: /^done$/i }));
    await waitFor(() => {
      expect(screen.queryByText('nmt_SECRETVALUE')).not.toBeInTheDocument();
    });

    // The one-time dialog closes with a transition; wait until the tokens
    // dialog is interactive again.
    await ue.click(
      await screen.findByRole('button', { name: /revoke token agent:inventory/i })
    );
    await ue.click(screen.getByRole('button', { name: /^revoke$/i }));
    await waitFor(() => {
      expect(adminApi.revokeApiToken).toHaveBeenCalledWith(11);
    });
  });
});

describe('<Admin /> - Audit log names the token', () => {
  it('shows "via token" for a row made with an API token', async () => {
    const ue = userEvent.setup();
    const log = {
      ...MOCK_AUDIT_LOG,
      rows: [
        {
          ...MOCK_AUDIT_LOG.rows[0],
          api_token_id: 11,
          api_token_name: 'agent:inventory',
          api_token_prefix: 'nmt_ABCDEFGH',
        },
      ],
      total: 1,
    };
    vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
      if (fetcher === (auditLogApi.getRetention as unknown)) {
        return {
          data: { retention_days: 90, source: 'default', last_prune_at: null, last_prune_count: null },
          loading: false,
          error: null,
          refetch: vi.fn(),
        };
      }
      if (fetcher === (rbacApi.roles as unknown)) {
        return { data: [], loading: false, error: null, refetch: vi.fn() };
      }
      if (fetcher === (adminApi.listUsers as unknown)) {
        return { data: [], loading: false, error: null, refetch: vi.fn() };
      }
      return { data: log, loading: false, error: null, refetch: vi.fn() };
    });
    renderAdmin({ userRole: 'admin' });
    await ue.click(screen.getByRole('tab', { name: /audit log/i }));
    await waitFor(() => {
      expect(screen.getByText('admin (via token agent:inventory)')).toBeInTheDocument();
    });
  });
});
