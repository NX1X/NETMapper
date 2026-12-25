// useHashRoute - persist the active page in window.location.hash so a
// browser refresh restores the user to the page they were on.
//
// Format: #/<page-name>  e.g. #/devices
// Default (empty or unrecognised hash): 'dashboard'
//
// No external deps - hand-rolled to avoid the dep-security gate.

import { extensionPageIds } from '../extensions';
import { useCallback, useEffect, useState } from 'react';

// Mirror the cases in App.tsx switch (currentPage) exactly.
//
// CRITICAL: every page value used by `onNavigate` MUST be in this set, or
// the setter silently rewrites it to DEFAULT_PAGE ('dashboard'). Forgetting
// to register a new page here makes the sidebar entry look like it "does
// nothing" - it bounces straight to Dashboard. Symptoms in the logs:
// Referer shows the intended path (e.g. /statistics) but the API calls
// are the Dashboard's calls (/devices, /switches) because the hash router
// rewrote the destination before the page-level switch ran.
const VALID_PAGES = new Set<string>([
  'dashboard',
  'statistics',
  'devices',
  'switches',
  'schedules',
  'neighbors',
  'topology',
  'alerts',
  'alerting-settings',
  // One-page inventory report for print and PDF (Dashboard header button)
  'inventory-report',
  // Tools, logging and DHCP pages
  'tools',
  'log-settings',
  'dhcp-sources',
  // DHCP leases and AI settings pages
  'dhcp',
  'ai-settings',
  // AI Chat
  'ai-chat',
  // Future pages registered here so the hook doesn't clobber them once
  // the corresponding switch cases are added.
  'settings',
  'notifications',
  'users',
  'audit-log',
  'vendor-credentials',
  'help',
  'admin',
  // 2FA setup page
  'two-factor',
  // Retired Assets, Anomaly Results, Telemetry Settings
  'retired-assets',
  'anomaly-results',
  'telemetry-settings',
  // Settings > Advanced (SETTINGS_HASH_MAP in pages/settingsHash.ts)
  'advanced-settings',
  // Legal documents
  'legal',
  // In-app guides (bundled docs/, pages/Docs.tsx)
  'docs',
  // Per-switch detail (switch id carried in App.tsx switchDetailId state)
  'switch-detail',
  // Account menu "My profile", Settings > Organization, Compare Scans
  'profile',
  'organization',
  'scan-diff',
  // Settings > Updates (admin-only, release details and upgrade steps)
  'updates',
  // Self-service password recovery (pre-auth, no license gate)
  'auth/forgot-password',
  'auth/reset-password',
  // Pages contributed by an edition module (empty in NETMapper Core).
  ...extensionPageIds,
]);

const DEFAULT_PAGE = 'dashboard';

/** Parse the page name out of a hash string like '#/devices' or '#/auth/forgot-password'. */
function parseHash(hash: string): string {
  // hash is e.g. '#/devices', '#/auth/forgot-password?token=x', or '' or '#/'
  // Strip leading '#/' then take everything up to '?' or '#'.
  const withoutHash = hash.replace(/^#\//, '');
  const page = withoutHash.split('?')[0].split('#')[0];
  return VALID_PAGES.has(page) ? page : DEFAULT_PAGE;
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
    const resolved = VALID_PAGES.has(page) ? page : DEFAULT_PAGE;
    window.location.hash = toHash(resolved);
    setCurrentPageState(resolved);
  }, []);

  return [currentPage, setCurrentPage];
}
