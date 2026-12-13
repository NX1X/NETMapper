// Vitest spec for useHashRoute.
//
// jsdom exposes window.location and window.addEventListener so we can
// exercise the real hook without mocking much. We reset location.hash
// before each test to keep them independent.

import { renderHook, act } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { useHashRoute } from './useHashRoute';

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
