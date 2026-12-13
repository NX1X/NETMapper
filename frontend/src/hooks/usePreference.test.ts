import { renderHook, act, waitFor } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import React from 'react';
import { ToastProvider } from '../components/ToastProvider';
import { usePreference } from './usePreference';

vi.mock('../services/preferencesApi', () => ({
  preferencesApi: {
    get: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    listAll: vi.fn(),
  },
  PREFERENCE_KINDS: {
    topology_bookmarks: 'netmapper.topology.bookmarks',
    device_tags: 'netmapper.device_tags',
    dashboard_layout: 'netmapper.dashboard_order',
  },
}));

import { preferencesApi } from '../services/preferencesApi';
const mockGet = preferencesApi.get as ReturnType<typeof vi.fn>;
const mockPut = preferencesApi.put as ReturnType<typeof vi.fn>;

const wrapper = ({ children }: { children: React.ReactNode }) =>
  React.createElement(ToastProvider, null, children);

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
});

afterEach(() => {
  localStorage.clear();
});

describe('usePreference - 200 hydration', () => {
  it('hydrates value from server when GET returns 200', async () => {
    mockGet.mockResolvedValueOnce({
      kind: 'dashboard_layout',
      value: ['widget-a', 'widget-b'],
      updated_at: '2026-01-01T00:00:00Z',
    });

    const { result } = renderHook(
      () => usePreference('dashboard_layout', ['default']),
      { wrapper },
    );

    expect(result.current.loading).toBe(true);
    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.value).toEqual(['widget-a', 'widget-b']);
    expect(result.current.error).toBeNull();
    expect(mockPut).not.toHaveBeenCalled();
  });
});

describe('usePreference - 404 + no legacy', () => {
  it('falls back to defaultValue when GET 404 and no legacy localStorage', async () => {
    mockGet.mockResolvedValueOnce(null);

    const { result } = renderHook(
      () => usePreference('dashboard_layout', ['default-a']),
      { wrapper },
    );

    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.value).toEqual(['default-a']);
    expect(mockPut).not.toHaveBeenCalled();
  });
});

describe('usePreference - 404 + legacy localStorage migration', () => {
  it('migrates legacy localStorage value on 404: sets value, PUTs, removes key', async () => {
    const legacyValue = ['legacy-a', 'legacy-b'];
    localStorage.setItem('netmapper.dashboard_order', JSON.stringify(legacyValue));
    mockGet.mockResolvedValueOnce(null);
    mockPut.mockResolvedValueOnce({
      kind: 'dashboard_layout',
      value: legacyValue,
      updated_at: '2026-01-01T00:00:00Z',
    });

    const { result } = renderHook(
      () => usePreference('dashboard_layout', ['default']),
      { wrapper },
    );

    await waitFor(() => expect(result.current.loading).toBe(false));
    await waitFor(() => expect(mockPut).toHaveBeenCalledWith('dashboard_layout', legacyValue));
    await waitFor(() => expect(localStorage.getItem('netmapper.dashboard_order')).toBeNull());

    expect(result.current.value).toEqual(legacyValue);
  });

  it('keeps legacy key when PUT fails (retry on next mount)', async () => {
    const legacyValue = ['legacy-x'];
    localStorage.setItem('netmapper.dashboard_order', JSON.stringify(legacyValue));
    mockGet.mockResolvedValueOnce(null);
    mockPut.mockRejectedValueOnce(new Error('network error'));

    const { result } = renderHook(
      () => usePreference('dashboard_layout', ['default']),
      { wrapper },
    );

    await waitFor(() => expect(result.current.loading).toBe(false));
    await waitFor(() => expect(mockPut).toHaveBeenCalled());

    expect(result.current.value).toEqual(legacyValue);
    expect(localStorage.getItem('netmapper.dashboard_order')).not.toBeNull();
  });
});

describe('usePreference - loading transitions', () => {
  it('starts loading=true and transitions to false after hydration', async () => {
    mockGet.mockResolvedValueOnce({
      kind: 'topology_bookmarks',
      value: [],
      updated_at: '2026-01-01T00:00:00Z',
    });

    const { result } = renderHook(
      () => usePreference('topology_bookmarks', []),
      { wrapper },
    );

    expect(result.current.loading).toBe(true);
    await waitFor(() => expect(result.current.loading).toBe(false));
  });
});

describe('usePreference - debounced setValue', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('rapid sequential setValue calls result in a single PUT', async () => {
    mockGet.mockResolvedValueOnce({
      kind: 'dashboard_layout',
      value: ['a'],
      updated_at: '2026-01-01T00:00:00Z',
    });
    mockPut.mockResolvedValue({
      kind: 'dashboard_layout',
      value: ['c'],
      updated_at: '2026-01-01T00:00:01Z',
    });

    const { result } = renderHook(
      () => usePreference('dashboard_layout', ['default']),
      { wrapper },
    );
    await waitFor(() => expect(result.current.loading).toBe(false));

    await act(async () => {
      void result.current.setValue(['a']);
      void result.current.setValue(['b']);
      void result.current.setValue(['c']);
    });

    await act(async () => {
      vi.advanceTimersByTime(600);
    });

    await waitFor(() => expect(mockPut).toHaveBeenCalledTimes(1));
    expect(mockPut).toHaveBeenCalledWith('dashboard_layout', ['c']);
  });
});

describe('usePreference - toast on failure', () => {
  it('shows toast and rolls back state when PUT fails', async () => {
    const serverValue = ['widget-a'];
    mockGet.mockResolvedValueOnce({
      kind: 'dashboard_layout',
      value: serverValue,
      updated_at: '2026-01-01T00:00:00Z',
    });
    mockPut.mockRejectedValueOnce(new Error('server down'));
    mockGet.mockResolvedValueOnce({
      kind: 'dashboard_layout',
      value: serverValue,
      updated_at: '2026-01-01T00:00:00Z',
    });

    const { result } = renderHook(
      () => usePreference('dashboard_layout', ['default']),
      { wrapper },
    );
    await waitFor(() => expect(result.current.loading).toBe(false));

    await act(async () => {
      void result.current.setValue(['widget-new']);
    });

    await waitFor(() => expect(result.current.error).not.toBeNull(), { timeout: 2000 });
    await waitFor(() => expect(result.current.value).toEqual(serverValue), { timeout: 2000 });
  });
});
