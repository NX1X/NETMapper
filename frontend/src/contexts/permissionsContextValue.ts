// Context value for the signed-in user's permissions.
// Kept in its own file so PermissionsProvider only exports React components.

import { createContext } from 'react';
import type { AuthUser } from '../types';

export type PermissionsUser = Pick<AuthUser, 'role' | 'permissions' | 'is_superuser'>;

/**
 * Undefined means "no provider": components rendered outside the app
 * shell (and most unit tests) keep every control. The server still checks
 * every request, so this default only affects what is shown.
 */
export const PermissionsContext = createContext<PermissionsUser | null | undefined>(undefined);
