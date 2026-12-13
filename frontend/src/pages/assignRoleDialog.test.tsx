// AssignRoleDialog tests.
//
// Covers:
//   - "Change role" button appears in the Users tab action column.
//   - Clicking it opens the AssignRoleDialog with a role selector.
//   - Selecting a role and clicking Save calls rbacApi.assignRoleToUser.

import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Admin } from './Admin';
import { ToastProvider } from '../components/ToastProvider';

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

const MOCK_USER = {
  id: 5,
  username: 'testop',
  email: 'testop@example.com',
  role: 'viewer',
  is_active: true,
  must_change_password: false,
  last_login_at: null,
  created_at: new Date().toISOString(),
};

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
    name: 'operator',
    description: 'Operator access',
    is_system: false,
    permission_keys: ['switches:read'],
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
];

afterEach(() => {
  vi.clearAllMocks();
});

beforeEach(() => {
  vi.mocked(usePolling).mockImplementation((fetcher: unknown) => {
    if (fetcher === (rbacApi.roles as unknown)) {
      return { data: MOCK_RBAC_ROLES, loading: false, error: null, refetch: vi.fn() };
    }
    // AdminUsers - return the mock user
    return { data: [MOCK_USER], loading: false, error: null, refetch: vi.fn() };
  });
});

// ============================================================
// Change role button presence
// ============================================================

describe('AssignRoleDialog - Users tab action button', () => {
  it('renders a "change role" button in the Actions column', async () => {
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /change role/i })).toBeInTheDocument();
    });
  });
});

// ============================================================
// Dialog opens and renders role dropdown
// ============================================================

describe('AssignRoleDialog - dialog content', () => {
  it('clicking change role opens the dialog', async () => {
    const ue = userEvent.setup();
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /change role/i })).toBeInTheDocument();
    });
    await ue.click(screen.getByRole('button', { name: /change role/i }));
    await waitFor(() => {
      expect(screen.getByRole('dialog')).toBeInTheDocument();
    });
  });

  it('dialog title mentions the user being assigned', async () => {
    const ue = userEvent.setup();
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );
    await waitFor(() => screen.getByRole('button', { name: /change role/i }));
    await ue.click(screen.getByRole('button', { name: /change role/i }));
    await waitFor(() => {
      expect(screen.getByText(/change role for testop/i)).toBeInTheDocument();
    });
  });

  it('Save button is disabled until a role is selected', async () => {
    const ue = userEvent.setup();
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );
    await waitFor(() => screen.getByRole('button', { name: /change role/i }));
    await ue.click(screen.getByRole('button', { name: /change role/i }));
    const dlg = await screen.findByRole('dialog');
    await waitFor(() => {
      const saveBtn = within(dlg).getByRole('button', { name: /^save$/i });
      expect(saveBtn).toBeDisabled();
    });
  });
});

// ============================================================
// API call on Save
// ============================================================

describe('AssignRoleDialog - API call', () => {
  it('clicking Save calls rbacApi.assignRoleToUser with correct args', async () => {
    vi.mocked(rbacApi.assignRoleToUser).mockResolvedValue({
      ...MOCK_USER,
      role: 'operator',
    });

    const ue = userEvent.setup();
    render(
      <ToastProvider>
        <Admin userRole="admin" />
      </ToastProvider>
    );
    await waitFor(() => screen.getByRole('button', { name: /change role/i }));
    await ue.click(screen.getByRole('button', { name: /change role/i }));

    const dlg = await screen.findByRole('dialog');

    // Open the role select dropdown and choose 'operator' (id=2)
    const roleSelect = within(dlg).getByRole('combobox');
    await ue.click(roleSelect);

    // MUI Select renders options as listbox items
    const listbox = await screen.findByRole('listbox');
    const operatorOption = within(listbox).getByText('operator');
    await ue.click(operatorOption);

    const saveBtn = within(dlg).getByRole('button', { name: /^save$/i });
    await ue.click(saveBtn);

    await waitFor(() => {
      expect(rbacApi.assignRoleToUser).toHaveBeenCalledWith(MOCK_USER.id, 2);
    });
  });
});
