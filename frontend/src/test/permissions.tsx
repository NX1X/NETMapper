// Test helpers: render a component as a viewer, operator or admin.
//
//   render(<Dashboard ... />, { wrapper: asUser(VIEWER) });
//
// The permission lists mirror the seed roles in backend permissions.py, as
// GET /auth/me returns them.

import React from 'react';
import { PermissionsProvider } from '../components/PermissionsProvider';
import type { PermissionsUser } from '../contexts/permissionsContextValue';

export const VIEWER: PermissionsUser = {
  role: 'viewer',
  is_superuser: false,
  permissions: [
    'devices:read', 'switches:read', 'alerts:read', 'alert_rules:read',
    'notifications:read', 'schedules:read', 'users:read', 'roles:read',
    'audit:read',
  ],
};

export const OPERATOR: PermissionsUser = {
  role: 'operator',
  is_superuser: false,
  permissions: [
    'devices:read', 'devices:write', 'switches:read', 'switches:write',
    'scan:trigger', 'tools:run', 'alerts:read', 'alerts:acknowledge',
    'alert_rules:read', 'notifications:read', 'schedules:read', 'users:read',
    'roles:read', 'audit:read', 'ai:query',
  ],
};

export const ADMIN: PermissionsUser = {
  role: 'admin',
  is_superuser: false,
  permissions: [],
};

/** A render `wrapper` that provides `user` to usePermissions. */
export const asUser = (user: PermissionsUser) => {
  const Wrapper = ({ children }: { children: React.ReactNode }) => (
    <PermissionsProvider user={user}>{children}</PermissionsProvider>
  );
  return Wrapper;
};
