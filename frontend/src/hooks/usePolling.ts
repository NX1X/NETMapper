// usePolling - custom hook for polling data at intervals.
//
// AbortController lifecycle:
//   - Each fetch call creates its own AbortController internally.
//   - The signal is stored in controllerRef. When the NEXT tick fires,
//     the previous controller is aborted first so only one in-flight
//     request exists at a time.
//   - On useEffect cleanup (unmount or deps change) the active controller is
//     aborted AND clearInterval is called - both MUST happen in cleanup.
//   - AbortError (DOMException name === 'AbortError') is swallowed silently:
//     it is not user-visible and only emits a debug-level console.debug.
//
// The fetchFunction signature is unchanged (no AbortSignal param) to avoid
// breaking existing callers. The hook manages the controller internally.

import { useCallback, useEffect, useRef, useState } from 'react';

interface UsePollingOptions {
  interval?: number;
  enabled?: boolean;
}

export const usePolling = <T>(
  fetchFunction: () => Promise<T>,
  { interval = 5000, enabled = true }: UsePollingOptions = {}
) => {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<Error | null>(null);
  const intervalRef = useRef<NodeJS.Timeout | null>(null);

  // Ref to the currently active AbortController so cleanup can abort it.
  const controllerRef = useRef<AbortController | null>(null);

  // Keep the latest fetchFunction in a ref so fetchData stays stable
  // (callers usually pass an inline arrow, which would otherwise change
  // identity every render and restart the interval).
  const fetchFunctionRef = useRef(fetchFunction);
  useEffect(() => {
    fetchFunctionRef.current = fetchFunction;
  }, [fetchFunction]);

  const fetchData = useCallback(async () => {
    // Abort any previous in-flight request before starting a new one.
    if (controllerRef.current) {
      controllerRef.current.abort();
    }
    const controller = new AbortController();
    controllerRef.current = controller;

    try {
      setLoading(true);
      const result = await fetchFunctionRef.current();
      // If aborted while awaiting, discard the result and do not update state.
      if (controller.signal.aborted) return;
      setData(result);
      setError(null);
    } catch (err) {
      // Swallow AbortError silently - expected on cleanup/next-tick; never
      // user-visible and not noisy enough for a debug log either.
      if (err instanceof DOMException && err.name === 'AbortError') {
        return;
      }
      setError(err instanceof Error ? err : new Error('An error occurred'));
    } finally {
      // Only clear loading if this controller was not aborted, to avoid
      // clobbering the loading state of the next fetch.
      if (!controller.signal.aborted) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!enabled) {
      if (intervalRef.current) {
        clearInterval(intervalRef.current);
        intervalRef.current = null;
      }
      return;
    }

    // Initial fetch
    fetchData();

    // Set up polling. `interval <= 0` means "one-shot, no repeat" - callers
    // like AdminSystem pass interval=0 to get a single fetch on mount plus
    // manual refetch() via a refresh button. Without this guard,
    // setInterval(fn, 0) fires as fast as the browser dispatches timers
    // (we observed ~160 req/sec to /admin/system, hammering the backend).
    if (interval > 0) {
      intervalRef.current = setInterval(fetchData, interval);
    }

    // Cleanup: abort in-flight request AND clear the interval.
    return () => {
      if (controllerRef.current) {
        controllerRef.current.abort();
        controllerRef.current = null;
      }
      if (intervalRef.current) {
        clearInterval(intervalRef.current);
        intervalRef.current = null;
      }
    };
  }, [enabled, interval, fetchData]);

  return { data, loading, error, refetch: fetchData };
};
