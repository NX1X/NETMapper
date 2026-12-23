// Roles tab in NETMapper Core: built-in roles are listed read-only.

import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Admin } from './Admin';
import { ToastProvider } from '../components/ToastProvider';

// NETMapper Core: the empty edition manifest, so no "custom-roles" feature.
vi.mock('@netmapper/extension-ui', async () => await import('../extensions/extension-ui-stub'));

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

describe('<Admin /> Roles tab (Core)', () => {
  it('lists roles but offers no create, edit or delete actions', async () => {
    await renderRolesTab();
    await waitFor(() => {
      expect(screen.getByText('custom-ops')).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /refresh roles/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /create role/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /edit role/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /delete role/i })).not.toBeInTheDocument();
  });
});
