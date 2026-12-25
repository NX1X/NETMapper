// Hook for the signed-in user's permissions.
//
//   const { can, isAdmin } = usePermissions();
//   {can('scan:trigger') && <Button>Start Scan</Button>}
//
// `can(key)` follows the permission keys of GET /auth/me. `isAdmin` matches
// the backend `require_admin` dependency (admin role or superuser). Both only
// hide or disable controls; the API checks every request on its own.
//
// Without a PermissionsProvider (components rendered on their own, as in
// most unit tests) every check returns true, so nothing is hidden.

import { useCallback, useContext, useMemo } from 'react';
import { PermissionsContext } from '../contexts/permissionsContextValue';
import { hasPermission, isAdminUser, type PermissionKey } from '../types';

export interface Permissions {
  can: (key: PermissionKey) => boolean;
  isAdmin: boolean;
}

export const usePermissions = (): Permissions => {
  const user = useContext(PermissionsContext);
  const can = useCallback(
    (key: PermissionKey) => (user === undefined ? true : hasPermission(user, key)),
    [user],
  );
  const isAdmin = user === undefined ? true : isAdminUser(user);
  return useMemo(() => ({ can, isAdmin }), [can, isAdmin]);
};
