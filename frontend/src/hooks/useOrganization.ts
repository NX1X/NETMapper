// useOrganization - fetches and caches the org profile for the current session.
//
// Module-level cache: the profile is fetched ONCE per page load. Subsequent
// calls to useOrganization() share the same promise and result. Calling
// refresh() invalidates the cache and re-fetches.
//
// 401 handling: if the user is not authenticated when the hook first runs
// (e.g. the Login screen mounts before auth completes), the fetch is skipped
// and profile is null. The hook will still render safely so the Login screen
// can display before auth.

import { useCallback, useEffect, useState } from 'react';
import { organizationApi } from '../services/api';
import type { OrganizationProfile } from '../types';

type CacheState =
  | { status: 'idle' }
  | { status: 'loading'; promise: Promise<OrganizationProfile | null> }
  | { status: 'done'; profile: OrganizationProfile | null };

// Shared across all hook instances in the same page session.
let _cache: CacheState = { status: 'idle' };
// Subscribers to be notified when the cache updates.
const _subscribers = new Set<() => void>();

function notifySubscribers() {
  _subscribers.forEach((fn) => fn());
}

function fetchAndCache(): Promise<OrganizationProfile | null> {
  const promise = organizationApi.get().then(
    (profile) => {
      _cache = { status: 'done', profile };
      notifySubscribers();
      return profile;
    },
    () => {
      // On 401 (unauthenticated) or any error: cache null gracefully.
      // The Login screen renders with null profile (default NETMapper branding).
      // Callers can call refresh() after login to re-fetch.
      _cache = { status: 'done', profile: null };
      notifySubscribers();
      return null;
    }
  );
  _cache = { status: 'loading', promise };
  return promise;
}

export interface UseOrganizationResult {
  profile: OrganizationProfile | null;
  loading: boolean;
  error: Error | null;
  refresh: () => void;
}

export function useOrganization(): UseOrganizationResult {
  const [, forceRender] = useState(0);
  const [error, setError] = useState<Error | null>(null);

  // Subscribe to cache updates so all instances re-render together.
  useEffect(() => {
    const notify = () => forceRender((n) => n + 1);
    _subscribers.add(notify);
    return () => { _subscribers.delete(notify); };
  }, []);

  // Kick off the fetch on mount if the cache is idle.
  useEffect(() => {
    if (_cache.status === 'idle') {
      fetchAndCache().catch((err) => {
        setError(err instanceof Error ? err : new Error(String(err)));
      });
    }
  }, []);

  const refresh = useCallback(() => {
    _cache = { status: 'idle' };
    setError(null);
    fetchAndCache().catch((err) => {
      setError(err instanceof Error ? err : new Error(String(err)));
    });
  }, []);

  if (_cache.status === 'done') {
    return { profile: _cache.profile, loading: false, error, refresh };
  }
  // Both 'idle' and 'loading' mean a fetch is in progress (or about to start
  // via the useEffect on the next tick). Return loading:true so callers wait.
  return { profile: null, loading: true, error, refresh };
}

// Exported for tests to reset the module-level cache between test cases.
export function _resetOrganizationCache() {
  _cache = { status: 'idle' };
  _subscribers.clear();
}

// Exported so App.tsx can trigger a re-fetch after successful login.
// On pre-auth the fetch 401s and caches null; after login this forces
// a fresh load so the org profile loads for authenticated sessions.
export function refreshOrganizationProfile() {
  _cache = { status: 'idle' };
  fetchAndCache().catch(() => {
    // Non-fatal - stays as done:null.
  });
}
