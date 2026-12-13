import { describe, expect, it } from 'vitest';
import { canRunTools } from './index';

describe('canRunTools', () => {
  it('follows the permission list from /auth/me', () => {
    expect(canRunTools({ role: 'viewer', permissions: ['devices:read'] })).toBe(false);
    expect(canRunTools({ role: 'custom', permissions: ['tools:run'] })).toBe(true);
    // The list wins over the role name.
    expect(canRunTools({ role: 'operator', permissions: [] })).toBe(false);
  });

  it('falls back to the role when no list is sent', () => {
    expect(canRunTools({ role: 'admin' })).toBe(true);
    expect(canRunTools({ role: 'operator' })).toBe(true);
    expect(canRunTools({ role: 'viewer' })).toBe(false);
    expect(canRunTools(null)).toBe(false);
  });
});
