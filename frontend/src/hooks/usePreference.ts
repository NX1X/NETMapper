// usePreference<T> - generic hook for per-user server-side preferences.
//
// On mount:
//   1. GET /me/preferences/{kind}.
//   2a. 200 -> hydrate from server value.
//   2b. 404 -> fall back to defaultValue; check legacy localStorage key; if
//       a legacy value exists, PUT it to the server and remove the localStorage
//       entry so the migration is seamless and one-shot.
//
// setValue(next):
//   Optimistic update of local state, then a debounced (500 ms) PUT so rapid
//   sequential updates (e.g. drag-drop) collapse into a single network round-
//   trip.  On PUT failure the local state is rolled back and a toast is shown.
//
// loading is true until the initial GET resolves (200 or 404).
// error holds the last failure message, reset to null on the next successful
// operation.
//
// Legacy localStorage key map (seamless one-time migration):
//   topology_bookmarks -> netmapper.topology.bookmarks
//   device_tags        -> netmapper.device_tags
//   dashboard_layout   -> netmapper.dashboard_order

import { useCallback, useContext, useEffect, useRef, useState } from 'react';
import { preferencesApi, PREFERENCE_KINDS } from '../services/preferencesApi';
import { ToastContext } from '../contexts/toastContextValue';

interface UsePreferenceReturn<T> {
  value: T;
  setValue: (next: T) => Promise<void>;
  loading: boolean;
  error: string | null;
}

function readLegacyLocalStorage(kind: string): unknown {
  const legacyKey: string | undefined =
    (PREFERENCE_KINDS as Record<string, string | undefined>)[kind];
  if (!legacyKey) return undefined;
  try {
    const raw = localStorage.getItem(legacyKey);
    if (raw === null) return undefined;
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

function removeLegacyLocalStorage(kind: string): void {
  const legacyKey: string | undefined =
    (PREFERENCE_KINDS as Record<string, string | undefined>)[kind];
  if (!legacyKey) return;
  try {
    localStorage.removeItem(legacyKey);
  } catch {
    // ignore - removal is best-effort
  }
}

export function usePreference<T>(
  kind: string,
  defaultValue: T,
): UsePreferenceReturn<T> {
  const [value, setValueState] = useState<T>(defaultValue);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Use the toast context directly (not the throwing useToast wrapper) so
  // the hook works even when rendered outside ToastProvider (e.g. tests
  // that do not wrap with ToastProvider). Store in a ref so the setValue
  // useCallback dep list stays stable regardless of context reference churn.
  const toastCtx = useContext(ToastContext);
  const pushToastRef = useRef(toastCtx?.pushToast);
  pushToastRef.current = toastCtx?.pushToast;
  const mountedRef = useRef(true);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingValueRef = useRef<T | undefined>(undefined);

  useEffect(() => {
    mountedRef.current = true;
    let cancelled = false;

    (async () => {
      try {
        const row = await preferencesApi.get(kind);
        if (cancelled) return;

        if (row !== null) {
          setValueState(row.value as T);
        } else {
          // 404 - no server row yet. Check for a legacy localStorage value to
          // migrate. Only recognised kind strings map to legacy keys.
          const legacy = readLegacyLocalStorage(kind);
          if (legacy !== undefined) {
            // Optimistically display the legacy value immediately.
            setValueState(legacy as T);
            // Persist it server-side (fire-and-forget on error - if the PUT
            // fails the user still sees their data and can retry implicitly on
            // the next setValue call).
            try {
              await preferencesApi.put(kind, legacy);
              if (!cancelled) {
                removeLegacyLocalStorage(kind);
              }
            } catch {
              // Non-fatal - legacy value remains in localStorage; the next
              // mount will retry the migration.
            }
          } else {
            setValueState(defaultValue);
          }
        }
      } catch (err) {
        if (cancelled) return;
        const msg = err instanceof Error ? err.message : 'Failed to load preference';
        setError(msg);
        // Keep defaultValue on failure so the component remains usable.
      } finally {
        if (!cancelled && mountedRef.current) {
          setLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
      mountedRef.current = false;
    };
    // defaultValue is excluded from deps intentionally - we read it once at
    // mount. Callers should pass a stable reference (useMemo / module-level
    // constant) if they need reactivity.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind]);

  const setValue = useCallback(
    async (next: T): Promise<void> => {
      // Optimistic update.
      setValueState(next);
      setError(null);
      pendingValueRef.current = next;

      // Debounce: cancel any pending flush and start a new timer.
      if (debounceRef.current !== null) {
        clearTimeout(debounceRef.current);
      }

      debounceRef.current = setTimeout(async () => {
        debounceRef.current = null;
        const toFlush = pendingValueRef.current;
        if (toFlush === undefined) return;
        pendingValueRef.current = undefined;

        try {
          await preferencesApi.put(kind, toFlush);
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Failed to save preference';
          if (mountedRef.current) {
            setError(msg);
            // Roll back to the server-committed value on failure.
            try {
              const row = await preferencesApi.get(kind);
              if (mountedRef.current) {
                setValueState(row !== null ? (row.value as T) : defaultValue);
              }
            } catch {
              // If the rollback fetch also fails, leave the optimistic value
              // in place - the user still sees their intent and the next
              // setValue will re-attempt persistence.
            }
          }
          pushToastRef.current?.(msg, 'error');
        }
      }, 500);
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [kind],
  );

  return { value, setValue, loading, error };
}
