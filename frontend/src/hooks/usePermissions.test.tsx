// usePermissions / hasPermission tests.
//
// Covers: no provider keeps everything, viewer / operator / admin from the
// /auth/me permission list, superuser, signed-out user, and the role
// fallback for an older backend that sends no permission list.

import { renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { usePermissions } from './usePermissions';
import { hasPermission, isAdminUser } from '../types';
import { ADMIN, OPERATOR, VIEWER, asUser } from '../test/permissions';
import { PermissionsProvider } from '../components/PermissionsProvider';

describe('usePermissions', () => {
  it('allows everything without a provider', () => {
    const { result } = renderHook(() => usePermissions());
    expect(result.current.can('scan:trigger')).toBe(true);
    expect(result.current.isAdmin).toBe(true);
  });

  it('gives a viewer only read permissions', () => {
    const { result } = renderHook(() => usePermissions(), { wrapper: asUser(VIEWER) });
    expect(result.current.can('switches:read')).toBe(true);
    expect(result.current.can('scan:trigger')).toBe(false);
    expect(result.current.can('switches:write')).toBe(false);
    expect(result.current.can('ai:query')).toBe(false);
    expect(result.current.isAdmin).toBe(false);
  });

  it('gives an operator scan and switch writes but not schedules', () => {
    const { result } = renderHook(() => usePermissions(), { wrapper: asUser(OPERATOR) });
    expect(result.current.can('scan:trigger')).toBe(true);
    expect(result.current.can('switches:write')).toBe(true);
    expect(result.current.can('schedules:manage')).toBe(false);
    expect(result.current.isAdmin).toBe(false);
  });

  it('gives an admin every permission, even with an empty list', () => {
    const { result } = renderHook(() => usePermissions(), { wrapper: asUser(ADMIN) });
    expect(result.current.can('schedules:manage')).toBe(true);
    expect(result.current.can('legal:manage')).toBe(true);
    expect(result.current.isAdmin).toBe(true);
  });

  it('allows nothing for a signed-out user (provider with null)', () => {
    const { result } = renderHook(() => usePermissions(), {
      wrapper: ({ children }) => <PermissionsProvider user={null}>{children}</PermissionsProvider>,
    });
    expect(result.current.can('devices:read')).toBe(false);
    expect(result.current.isAdmin).toBe(false);
  });
});

describe('hasPermission', () => {
  it('treats a superuser as admin', () => {
    const su = { role: 'viewer', is_superuser: true, permissions: [] };
    expect(isAdminUser(su)).toBe(true);
    expect(hasPermission(su, 'scan:trigger')).toBe(true);
  });

  it('falls back to the seed role permissions without a list', () => {
    expect(hasPermission({ role: 'viewer' }, 'devices:read')).toBe(true);
    expect(hasPermission({ role: 'viewer' }, 'scan:trigger')).toBe(false);
    expect(hasPermission({ role: 'operator' }, 'scan:trigger')).toBe(true);
    expect(hasPermission({ role: 'custom' }, 'devices:read')).toBe(false);
  });

  it('follows the list for a custom role', () => {
    const custom = { role: 'auditor', permissions: ['audit:read'] };
    expect(hasPermission(custom, 'audit:read')).toBe(true);
    expect(hasPermission(custom, 'devices:read')).toBe(false);
  });
});
