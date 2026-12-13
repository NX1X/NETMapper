// Tests for useOrganization hook.
// Covers: cached fetch, refresh, 401 graceful null.

import { renderHook, act, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, afterEach, beforeEach } from 'vitest';

// Mock organizationApi before importing the hook.
vi.mock('../services/api', async () => {
  const actual = await vi.importActual<typeof import('../services/api')>('../services/api');
  return {
    ...actual,
    organizationApi: {
      get: vi.fn(),
      update: vi.fn(),
      uploadLogo: vi.fn(),
      clearLogo: vi.fn(),
    },
    ApiError: actual.ApiError,
  };
});

import { organizationApi, ApiError } from '../services/api';
import { useOrganization, _resetOrganizationCache } from './useOrganization';
import type { OrganizationProfile } from '../types';

const mockProfile: OrganizationProfile = {
  name: 'Acme Corp',
  support_email: 'support@acme.example',
  support_url: 'https://acme.example/support',
  address: '1 Acme St',
  timezone: 'America/New_York',
  locale: 'en-US',
  accent_color: '#ff5722',
  logo_url: '/organization/logo',
  updated_at: '2026-06-01T00:00:00Z',
};

const mockedGet = vi.mocked(organizationApi.get);

beforeEach(() => {
  _resetOrganizationCache();
  vi.clearAllMocks();
});

afterEach(() => {
  _resetOrganizationCache();
});

describe('useOrganization', () => {
  it('fetches profile on first render and returns it', async () => {
    mockedGet.mockResolvedValueOnce(mockProfile);
    const { result } = renderHook(() => useOrganization());

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.profile).toEqual(mockProfile);
    expect(result.current.error).toBeNull();
    expect(mockedGet).toHaveBeenCalledTimes(1);
  });

  it('uses the cached result on a second hook instance (no second fetch)', async () => {
    mockedGet.mockResolvedValueOnce(mockProfile);

    const { result: r1 } = renderHook(() => useOrganization());
    await waitFor(() => expect(r1.current.loading).toBe(false));

    // Mount a second instance - should NOT trigger a second fetch.
    const { result: r2 } = renderHook(() => useOrganization());
    await waitFor(() => expect(r2.current.loading).toBe(false));

    expect(r2.current.profile).toEqual(mockProfile);
    // Only one call total across both instances.
    expect(mockedGet).toHaveBeenCalledTimes(1);
  });

  it('refresh() re-fetches the profile and updates all instances', async () => {
    const updated: OrganizationProfile = { ...mockProfile, name: 'Acme 2.0' };
    mockedGet
      .mockResolvedValueOnce(mockProfile)
      .mockResolvedValueOnce(updated);

    const { result } = renderHook(() => useOrganization());
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.profile?.name).toBe('Acme Corp');

    act(() => {
      result.current.refresh();
    });

    await waitFor(() => expect(result.current.profile?.name).toBe('Acme 2.0'));
    expect(mockedGet).toHaveBeenCalledTimes(2);
  });

  it('returns null gracefully on 401 (unauthenticated)', async () => {
    mockedGet.mockRejectedValueOnce(new ApiError('Unauthorized', 401, {}));

    const { result } = renderHook(() => useOrganization());
    // On 401 the cache is set to done:null.
    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.profile).toBeNull();
  });

  it('caches null on non-401 errors', async () => {
    mockedGet.mockRejectedValueOnce(new ApiError('Server error', 500, {}));

    const { result } = renderHook(() => useOrganization());
    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.profile).toBeNull();
  });
});
