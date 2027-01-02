// useHashRoute - persist the active page in window.location.hash so a
// browser refresh restores the user to the page they were on.
//
// Format: #/<page-name>  e.g. #/devices
// Default (empty hash): 'dashboard'
//
// The hook does not check page names. The switch in App.tsx decides: a Core
// page, a page of an enabled extension, or "not found". Extension pages are
// known only after sign-in, so a reload must keep their hash.
//
// No external deps - hand-rolled to avoid the dep-security gate.

import { useCallback, useEffect, useState } from 'react';

const DEFAULT_PAGE = 'dashboard';

/** Parse the page name out of a hash string like '#/devices' or '#/auth/forgot-password'. */
function parseHash(hash: string): string {
  // hash is e.g. '#/devices', '#/auth/forgot-password?token=x', or '' or '#/'
  // Strip leading '#/' then take everything up to '?' or '#'.
  const withoutHash = hash.replace(/^#\//, '');
  const page = withoutHash.split('?')[0].split('#')[0];
  return page || DEFAULT_PAGE;
}

/** Serialise a page name back to a hash fragment. */
function toHash(page: string): string {
  return `#/${page}`;
}

/**
 * useHashRoute
 *
 * Returns [currentPage, setCurrentPage].
 * - Reading: derived from window.location.hash on mount and on hashchange.
 * - Writing: updates window.location.hash, which triggers hashchange and
 *   re-derives state - single source of truth is the URL.
 * - Cleanup: hashchange listener is removed on unmount (no leak).
 */
export function useHashRoute(): [string, (page: string) => void] {
  const [currentPage, setCurrentPageState] = useState<string>(() =>
    parseHash(window.location.hash)
  );

  // Keep state in sync when the hash changes (back/forward buttons, or any
  // code that writes location.hash directly).
  useEffect(() => {
    function onHashChange() {
      setCurrentPageState(parseHash(window.location.hash));
    }

    window.addEventListener('hashchange', onHashChange);
    return () => {
      window.removeEventListener('hashchange', onHashChange);
    };
  }, []);

  // Writing through setCurrentPage updates the hash and immediately mirrors
  // state. We do not rely solely on the hashchange event to update state
  // because jsdom (used in tests) does not always fire hashchange on
  // window.location.hash assignment. The listener still handles external
  // hash changes (back/forward navigation in real browsers).
  const setCurrentPage = useCallback((page: string) => {
    window.location.hash = toHash(page);
    setCurrentPageState(page);
  }, []);

  return [currentPage, setCurrentPage];
}
