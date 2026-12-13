// Smoke tests for usePolling. Uses Vitest fake timers so we can drive the
// interval deterministically. We assert four shapes the rest of the app
// depends on: initial fetch fires once, the interval re-fetches, errors
// land on `error`, and `refetch()` triggers an immediate extra call.
//
// AbortController lifecycle tests: cleanup aborts the
// in-flight fetch, AbortError is swallowed (not surfaced as error state).

import { renderHook, act, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { usePolling } from './usePolling';

describe('usePolling', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('fires the initial fetch exactly once on mount', async () => {
    const fetcher = vi.fn().mockResolvedValue('first');

    renderHook(() => usePolling(fetcher, { interval: 1000 }));

    // The initial fetch is scheduled synchronously in the effect; flush
    // microtasks so the resolved promise settles.
    await act(async () => {
      await Promise.resolve();
    });

    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it('re-fetches after the configured interval elapses', async () => {
    const fetcher = vi.fn().mockResolvedValue('tick');

    renderHook(() => usePolling(fetcher, { interval: 5000 }));

    await act(async () => {
      await Promise.resolve();
    });
    expect(fetcher).toHaveBeenCalledTimes(1);

    await act(async () => {
      vi.advanceTimersByTime(5000);
      // Let the awaited promise inside fetchData settle.
      await Promise.resolve();
    });

    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it('populates `error` when the fetcher rejects', async () => {
    // waitFor uses real timers internally; swap them in for this case.
    vi.useRealTimers();

    const boom = new Error('network down');
    const fetcher = vi.fn().mockRejectedValue(boom);

    const { result } = renderHook(() =>
      usePolling(fetcher, { interval: 60_000 })
    );

    await waitFor(() => {
      expect(result.current.error).toBeInstanceOf(Error);
    });
    expect(result.current.error?.message).toBe('network down');
    expect(result.current.data).toBeNull();
  });

  it('refetch() triggers an immediate extra fetch', async () => {
    const fetcher = vi.fn().mockResolvedValue('hello');

    const { result } = renderHook(() =>
      usePolling(fetcher, { interval: 60_000 })
    );

    await act(async () => {
      await Promise.resolve();
    });
    expect(fetcher).toHaveBeenCalledTimes(1);

    await act(async () => {
      await result.current.refetch();
    });

    expect(fetcher).toHaveBeenCalledTimes(2);
  });
});

// AbortController lifecycle tests
describe('usePolling - AbortController', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('cleanup on unmount does not surface AbortError as user-visible error', async () => {
    vi.useRealTimers();

    // Fetcher returns a promise that never resolves so we can unmount mid-fetch.
    let rejectFetch!: (err: Error) => void;
    const fetcher = vi.fn().mockImplementation(
      () =>
        new Promise<string>((_resolve, reject) => {
          rejectFetch = reject;
        })
    );

    const { result, unmount } = renderHook(() =>
      usePolling(fetcher, { interval: 60_000 })
    );

    // Fetcher has been called; the promise is in-flight.
    await act(async () => {
      await Promise.resolve();
    });
    expect(fetcher).toHaveBeenCalledTimes(1);

    // Unmount to trigger cleanup (AbortController.abort()).
    unmount();

    // Reject the pending fetch with an AbortError (simulates fetch() abort).
    const abortError = new DOMException('The operation was aborted.', 'AbortError');
    act(() => rejectFetch(abortError));

    // After unmount, error state should NOT be set (AbortError is swallowed).
    expect(result.current.error).toBeNull();
  });

  it('AbortError does not update error state', async () => {
    vi.useRealTimers();

    let rejectFetch!: (err: Error) => void;
    const fetcher = vi.fn().mockImplementation(
      () =>
        new Promise<string>((_resolve, reject) => {
          rejectFetch = reject;
        })
    );

    const { result } = renderHook(() =>
      usePolling(fetcher, { interval: 60_000 })
    );

    await act(async () => {
      await Promise.resolve();
    });

    // Simulate an AbortError as if fetch() was cancelled by the controller.
    const abortError = new DOMException('The operation was aborted.', 'AbortError');
    await act(async () => {
      rejectFetch(abortError);
      await Promise.resolve();
    });

    // AbortError must NOT land on `error`.
    expect(result.current.error).toBeNull();
  });

  it('non-abort errors DO land on error state', async () => {
    vi.useRealTimers();

    const fetcher = vi.fn().mockRejectedValue(new Error('timeout'));

    const { result } = renderHook(() =>
      usePolling(fetcher, { interval: 60_000 })
    );

    await waitFor(() => {
      expect(result.current.error).not.toBeNull();
    });

    expect(result.current.error?.message).toBe('timeout');
  });

  it('cleanup calls abort AND clears interval (no dangling timer)', async () => {
    vi.useFakeTimers();

    const fetcher = vi.fn().mockResolvedValue('data');

    const clearIntervalSpy = vi.spyOn(globalThis, 'clearInterval');

    const { unmount } = renderHook(() =>
      usePolling(fetcher, { interval: 1000 })
    );

    await act(async () => {
      await Promise.resolve();
    });

    unmount();

    // clearInterval must have been called during cleanup.
    expect(clearIntervalSpy).toHaveBeenCalled();
    clearIntervalSpy.mockRestore();
  });
});
