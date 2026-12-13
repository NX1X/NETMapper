// useTopologyFilters - read/write search query + VLAN filter from the URL hash.
//
// The topology page hash format extends the base #/topology hash to carry
// optional query bits:
//   #/topology?q=server&vlan=10,20
//
// These bits piggyback on the hash fragment (not the real URL query string)
// so we parse them manually. `useHashRoute` still controls the page name
// portion; we only own the ?q and ?vlan suffix.
//
// Reading: derived from window.location.hash on mount and on hashchange.
// Writing: replaces the hash while preserving the page prefix (#/topology).
//
// No memory-leak patterns: the hashchange listener is removed on unmount.

import { useCallback, useEffect, useState } from 'react';

export interface TopologyFilters {
  query: string;
  vlans: string[]; // e.g. ['10', '20']
}

// Parse ?q=...&vlan=10,20 from the hash string.
// The hash may be '#/topology', '#/topology?q=foo', '#/topology?vlan=10,20', etc.
function parseFilters(hash: string): TopologyFilters {
  const qIndex = hash.indexOf('?');
  if (qIndex === -1) return { query: '', vlans: [] };

  const qs = hash.slice(qIndex + 1);
  const params = new URLSearchParams(qs);

  const q = params.get('q') ?? '';
  const vlanRaw = params.get('vlan') ?? '';
  const vlans = vlanRaw ? vlanRaw.split(',').filter(Boolean) : [];

  return { query: q, vlans };
}

// Rebuild the hash string with the updated filter bits, preserving the page prefix.
function buildHash(pageName: string, filters: TopologyFilters): string {
  const parts: string[] = [];
  if (filters.query) parts.push(`q=${encodeURIComponent(filters.query)}`);
  if (filters.vlans.length > 0)
    parts.push(`vlan=${filters.vlans.map(encodeURIComponent).join(',')}`);

  const qs = parts.join('&');
  return qs ? `#/${pageName}?${qs}` : `#/${pageName}`;
}

/**
 * useTopologyFilters
 *
 * Returns [filters, setFilters, clearFilters].
 * The hook is scoped to a specific page name (e.g. 'topology') so
 * it only runs when the hash starts with #/<pageName>.
 */
export function useTopologyFilters(
  pageName: string
): [TopologyFilters, (f: TopologyFilters) => void, () => void] {
  const [filters, setFiltersState] = useState<TopologyFilters>(() =>
    parseFilters(window.location.hash)
  );

  // Keep in sync when the hash changes (back/forward, external navigation).
  useEffect(() => {
    function onHashChange() {
      setFiltersState(parseFilters(window.location.hash));
    }
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const setFilters = useCallback(
    (f: TopologyFilters) => {
      const newHash = buildHash(pageName, f);
      window.location.hash = newHash;
      setFiltersState(f);
    },
    [pageName]
  );

  const clearFilters = useCallback(() => {
    setFilters({ query: '', vlans: [] });
  }, [setFilters]);

  return [filters, setFilters, clearFilters];
}
