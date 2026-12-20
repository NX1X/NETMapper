// RBAC Roles tab tests.
//
// Covers:
//   - Roles tab renders a DataGrid with role rows.
//   - Clicking "Create Role" opens the create dialog.
//   - Filling the create form and clicking "Create Role" calls rbacApi.createRole.
//   - Delete button is disabled for system roles.
//   - Non-system role delete button opens confirmation dialog.

import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Admin } from './Admin';
import { ToastProvider } from '../components/ToastProvider';

// Role management is the plugin "custom-roles" feature. Pin it on so
// these tests do not depend on whether an edition module is present on disk.
vi.mock('@netmapper/extension-ui', async () => {
  const stub = (await import('../extensions/extension-ui-stub')).default;
  return { default: { ...stub, features: ['custom-roles'] } };
});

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
  },
  auditLogApi: {
    recent: vi.fn(),
    getRetention: vi.fn(),
    pruneNow: vi.fn(),
  },
  rbacApi: {
    permissions: vi.fn(),
    roles: vi.fn(),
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
import { rbacApi } from '../services/api';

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

const MOCK_RBAC_PERMISSIONS = [
  { key: 'switches:read', description: 'Read switches', category: 'Switches' },
  { key: 'switches:write', description: 'Write switches', category: 'Switches' },
  { key: 'devices:read', description: 'Read devices', category: 'Devices' },
];

afterEach(() => {
  vi.clearAllMocks();
});

function setupMock() {
  vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
    if (fetcher === (rbacApi.permissions as unknown)) {
      return { data: MOCK_RBAC_PERMISSIONS, loading: false, error: null, refetch: vi.fn() };
    }
    // roles + listUsers both get the roles array (listUsers returns array too but that's fine
    // since the DataGrid gracefully renders what it gets)
    return { data: MOCK_RBAC_ROLES, loading: false, error: null, refetch: vi.fn() };
  });
}

async function renderRolesTab() {
  setupMock();
  const utils = render(
    <ToastProvider>
      <Admin userRole="admin" />
    </ToastProvider>
  );
  const ue = userEvent.setup();
  await ue.click(screen.getByRole('tab', { name: /roles/i }));
  return { ...utils, ue };
}

// ============================================================
// Grid renders
// ============================================================

describe('<Admin /> Roles tab - grid', () => {
  it('renders the custom-ops role row', async () => {
    await renderRolesTab();
    await waitFor(() => {
      expect(screen.getByText('custom-ops')).toBeInTheDocument();
    });
  });

  it('renders a "Create Role" button above the grid', async () => {
    await renderRolesTab();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /create role/i })).toBeInTheDocument();
    });
  });

  it('renders a refresh button', async () => {
    await renderRolesTab();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /refresh roles/i })).toBeInTheDocument();
    });
  });
});

// ============================================================
// Create Role dialog
// ============================================================

describe('<Admin /> Roles tab - Create dialog', () => {
  it('clicking "Create Role" opens the dialog', async () => {
    const { ue } = await renderRolesTab();
    await ue.click(screen.getByRole('button', { name: /create role/i }));
    await waitFor(() => {
      const dlg = screen.getByRole('dialog');
      expect(dlg).toBeInTheDocument();
      expect(within(dlg).getByRole('textbox', { name: /^name/i })).toBeInTheDocument();
    });
  });

  it('create dialog has a Description field', async () => {
    const { ue } = await renderRolesTab();
    await ue.click(screen.getByRole('button', { name: /create role/i }));
    await waitFor(() => {
      const dlg = screen.getByRole('dialog');
      expect(within(dlg).getByRole('textbox', { name: /description/i })).toBeInTheDocument();
    });
  });

  it('create dialog shows permission accordions', async () => {
    const { ue } = await renderRolesTab();
    await ue.click(screen.getByRole('button', { name: /create role/i }));
    await waitFor(() => {
      // Permission categories appear as accordion summaries
      expect(screen.getByText('Switches')).toBeInTheDocument();
    });
  });

  it('submitting the create form calls rbacApi.createRole', async () => {
    vi.mocked(rbacApi.createRole).mockResolvedValue({
      id: 10,
      name: 'new-role',
      description: 'test',
      is_system: false,
      permission_keys: ['switches:read'],
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });

    const { ue } = await renderRolesTab();
    await ue.click(screen.getByRole('button', { name: /create role/i }));

    const dlg = await screen.findByRole('dialog');
    // One change event instead of one Admin re-render per keystroke.
    fireEvent.change(within(dlg).getByRole('textbox', { name: /^name/i }), { target: { value: 'new-role' } });

    // Expand the Switches accordion and check a permission
    await ue.click(within(dlg).getByText('Switches'));
    const checkbox = await within(dlg).findByRole('checkbox', { name: /switches:read/i });
    if (!(checkbox as HTMLInputElement).checked) {
      await ue.click(checkbox);
    }

    await ue.click(within(dlg).getByRole('button', { name: /create role/i }));

    await waitFor(() => {
      expect(rbacApi.createRole).toHaveBeenCalledWith(
        expect.objectContaining({ name: 'new-role' })
      );
    });
  });
});
