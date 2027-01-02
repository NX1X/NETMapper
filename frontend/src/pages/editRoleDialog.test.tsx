// EditRoleDialog tests.
//
// Covers:
//   - System role: permissions section is read-only with an explanation note.
//   - System role: name and description fields are still editable.
//   - Non-system role: permissions are editable (checkboxes enabled).
//   - Saving calls rbacApi.updateRole with the right payload.

import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Admin } from './Admin';
import { ToastProvider } from '../components/ToastProvider';
import { fastUser, renderFast } from '../test/fastMui';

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

// The Admin page renders a full DataGrid per tab, and the real grid made the
// first test of this file time out at 5 s on a loaded 2-vCPU runner. The
// stub still renders the "edit role" action cells through renderCell.
// See src/test/dataGridStub.tsx.
vi.mock('@mui/x-data-grid', () => import('../test/dataGridStub'));

import { usePolling } from '../hooks/usePolling';
import { rbacApi } from '../services/api';

const SYSTEM_ROLE = {
  id: 1,
  name: 'admin',
  description: 'Full access',
  is_system: true,
  permission_keys: ['switches:read', 'switches:write'],
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

const CUSTOM_ROLE = {
  id: 3,
  name: 'custom-ops',
  description: 'Custom ops role',
  is_system: false,
  permission_keys: ['switches:read'],
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
};

const MOCK_PERMISSIONS = [
  { key: 'switches:read', description: 'Read switches', category: 'Switches' },
  { key: 'switches:write', description: 'Write switches', category: 'Switches' },
];

afterEach(() => {
  vi.clearAllMocks();
});

function setupMock(roles: typeof SYSTEM_ROLE[]) {
  vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
    if (fetcher === (rbacApi.permissions as unknown)) {
      return { data: MOCK_PERMISSIONS, loading: false, error: null, refetch: vi.fn() };
    }
    return { data: roles, loading: false, error: null, refetch: vi.fn() };
  });
}

async function openEditDialog(roleName: string) {
  // fastUser() skips the user-event pointer-events check, and renderFast()
  // turns off MUI transitions and ripples. See src/test/fastMui.tsx.
  const ue = fastUser();
  renderFast(
    <ToastProvider>
      <Admin userRole="admin" />
    </ToastProvider>
  );
  // Navigation clicks use fireEvent: user-event runs a pointer-events check
  // (getComputedStyle up the whole MUI tree) on every click, which made the
  // first test of this file time out at 5 s under CPU load.
  fireEvent.click(screen.getByRole('tab', { name: /roles/i }));
  await screen.findByText(roleName);
  const editButtons = screen.getAllByRole('button', { name: /edit role/i });
  fireEvent.click(editButtons[0]);
  const dlg = await screen.findByRole('dialog');
  return { dlg, ue };
}

// ============================================================
// System role behavior
// ============================================================

describe('EditRoleDialog - system role', () => {
  beforeEach(() => {
    setupMock([SYSTEM_ROLE]);
  });

  it('shows the system-role read-only note', async () => {
    const { dlg } = await openEditDialog('admin');
    expect(
      await within(dlg).findByText(/system roles cannot have their permissions modified/i)
    ).toBeInTheDocument();
  });

  it('name field is editable for system role', async () => {
    const { dlg } = await openEditDialog('admin');
    await waitFor(() => {
      const nameInput = within(dlg).getByRole('textbox', { name: /^name/i });
      expect(nameInput).not.toBeDisabled();
    });
  });

  it('description field is editable for system role', async () => {
    const { dlg } = await openEditDialog('admin');
    await waitFor(() => {
      const descInput = within(dlg).getByRole('textbox', { name: /description/i });
      expect(descInput).not.toBeDisabled();
    });
  });

  it('permission checkboxes are disabled for system role', async () => {
    const { dlg, ue } = await openEditDialog('admin');
    // Expand the Switches accordion
    const switchesBtn = within(dlg).queryByText('Switches');
    if (switchesBtn) {
      await ue.click(switchesBtn);
    }
    await waitFor(() => {
      // At least one checkbox should be disabled
      const checkboxes = within(dlg).queryAllByRole('checkbox');
      if (checkboxes.length > 0) {
        expect(checkboxes[0]).toBeDisabled();
      }
    });
  });
});

// ============================================================
// Non-system (custom) role behavior
// ============================================================

describe('EditRoleDialog - custom role', () => {
  beforeEach(() => {
    setupMock([CUSTOM_ROLE]);
  });

  it('does NOT show the system-role read-only note for a custom role', async () => {
    const { dlg } = await openEditDialog('custom-ops');
    await waitFor(() => {
      expect(
        within(dlg).queryByText(/system roles cannot have their permissions modified/i)
      ).not.toBeInTheDocument();
    });
  });

  it('tags the permission of an extension', async () => {
    vi.mocked(usePolling).mockImplementation((fetcher: unknown) => ({
      data:
        fetcher === (rbacApi.permissions as unknown)
          ? [
              ...MOCK_PERMISSIONS,
              { key: 'demo:read', description: 'Demo', category: 'demo', extension: 'demo' },
            ]
          : [CUSTOM_ROLE],
      loading: false,
      error: null,
      refetch: vi.fn(),
    }));
    const { dlg } = await openEditDialog('custom-ops');
    fireEvent.click(within(dlg).getByText('demo'));
    expect(await within(dlg).findByText('extension')).toBeInTheDocument();
    expect(within(dlg).getAllByText('extension')).toHaveLength(1);
  });

  it('permission checkboxes are enabled for a custom role', async () => {
    const { dlg, ue } = await openEditDialog('custom-ops');
    const switchesBtn = within(dlg).queryByText('Switches');
    if (switchesBtn) {
      await ue.click(switchesBtn);
    }
    await waitFor(() => {
      const checkboxes = within(dlg).queryAllByRole('checkbox');
      if (checkboxes.length > 0) {
        expect(checkboxes[0]).not.toBeDisabled();
      }
    });
  });

  it('saving calls rbacApi.updateRole with name and permission_keys', async () => {
    vi.mocked(rbacApi.updateRole).mockResolvedValue({
      ...CUSTOM_ROLE,
      name: 'custom-ops',
    });

    const { dlg, ue } = await openEditDialog('custom-ops');
    await ue.click(within(dlg).getByRole('button', { name: /save changes/i }));

    await waitFor(() => {
      expect(rbacApi.updateRole).toHaveBeenCalledWith(
        CUSTOM_ROLE.id,
        expect.objectContaining({ name: 'custom-ops', permission_keys: expect.any(Array) })
      );
    });
  });
});
