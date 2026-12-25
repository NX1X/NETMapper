// Gives every page the signed-in user's permissions (GET /auth/me), so
// controls for actions the user cannot run can hide themselves.

import React from 'react';
import { PermissionsContext, type PermissionsUser } from '../contexts/permissionsContextValue';

export const PermissionsProvider: React.FC<{
  user: PermissionsUser | null;
  children: React.ReactNode;
}> = ({ user, children }) => (
  <PermissionsContext.Provider value={user}>{children}</PermissionsContext.Provider>
);
