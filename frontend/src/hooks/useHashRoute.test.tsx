// Vitest spec for useHashRoute.
//
// jsdom exposes window.location and window.addEventListener so we can
// exercise the real hook without mocking much. We reset location.hash
// before each test to keep them independent.

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { renderHook, act } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { useHashRoute } from './useHashRoute';
import { SETTINGS_HASH_MAP } from '../pages/settingsHash';

describe('useHashRoute', () => {
  beforeEach(() => {
    // Start each test with a clean hash.
    window.location.hash = '';
  });

  afterEach(() => {
    window.location.hash = '';
  });

  it('returns dashboard when hash is empty', () => {
    const { result } = renderHook(() => useHashRoute());
    expect(result.current[0]).toBe('dashboard');
  });

  it('parses a recognised page from the hash on mount', () => {
    window.location.hash = '#/devices';
    const { result } = renderHook(() => useHashRoute());
    expect(result.current[0]).toBe('devices');
  });

  it.each(['profile', 'organization', 'scan-diff'])(
    'opens #/%s instead of bouncing to dashboard',
    (page) => {
      window.location.hash = `#/${page}`;
      const { result } = renderHook(() => useHashRoute());
      expect(result.current[0]).toBe(page);
    },
  );

  it('accepts every page App.tsx renders', () => {
    // Every `case '<page>':` in App.tsx must survive the hash parser, or its
    // menu entry silently bounces to the Dashboard.
    const appSource = readFileSync(resolve(__dirname, '../App.tsx'), 'utf8');
    const pages = [...appSource.matchAll(/case '([a-z0-9/-]+)':/g)].map((m) => m[1]);
    expect(pages.length).toBeGreaterThan(10);
    for (const page of pages) {
      window.location.hash = `#/${page}`;
      const { result, unmount } = renderHook(() => useHashRoute());
      expect(result.current[0], `#/${page}`).toBe(page);
      unmount();
    }
  });

  it('routes every Settings hash that App.tsx maps to a sub-tab', () => {
    // A key in SETTINGS_HASH_MAP needs both a VALID_PAGES entry and an
    // App.tsx case, or the link bounces to the Dashboard.
    const appSource = readFileSync(resolve(__dirname, '../App.tsx'), 'utf8');
    const cases = new Set([...appSource.matchAll(/case '([a-z0-9/-]+)':/g)].map((m) => m[1]));
    for (const page of Object.keys(SETTINGS_HASH_MAP)) {
      expect(cases.has(page), `App.tsx case '${page}'`).toBe(true);
      window.location.hash = `#/${page}`;
      const { result, unmount } = renderHook(() => useHashRoute());
      expect(result.current[0], `#/${page}`).toBe(page);
      unmount();
    }
    expect(SETTINGS_HASH_MAP['advanced-settings']).toBe('advanced');
  });

  it('falls back to dashboard for an unrecognised hash', () => {
    window.location.hash = '#/nonexistent-page';
    const { result } = renderHook(() => useHashRoute());
    expect(result.current[0]).toBe('dashboard');
  });

  it('setCurrentPage writes the hash and updates state', async () => {
    const { result } = renderHook(() => useHashRoute());

    await act(async () => {
      result.current[1]('switches');
    });

    expect(window.location.hash).toBe('#/switches');
    expect(result.current[0]).toBe('switches');
  });

  it('setCurrentPage falls back to dashboard for unrecognised page', async () => {
    const { result } = renderHook(() => useHashRoute());

    await act(async () => {
      result.current[1]('totally-unknown');
    });

    expect(window.location.hash).toBe('#/dashboard');
    expect(result.current[0]).toBe('dashboard');
  });

  it('updates state when hashchange fires externally', async () => {
    const { result } = renderHook(() => useHashRoute());
    expect(result.current[0]).toBe('dashboard');

    await act(async () => {
      window.location.hash = '#/alerts';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });

    expect(result.current[0]).toBe('alerts');
  });

  it('removes the hashchange listener on unmount (no leak)', () => {
    // If the listener were not removed, changing the hash after unmount
    // would throw (no React tree to update). We verify no error is thrown.
    const { unmount } = renderHook(() => useHashRoute());
    unmount();
    // Should not throw.
    window.location.hash = '#/devices';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
  });
});
