// Recent items of the command palette, per user, in localStorage.
//
// Holds what the user picked last: a command id, or a search hit (name,
// IP, MAC, ids). No secret is stored. The list is capped at RECENT_MAX
// and the newest item comes first.

import type { SearchHit } from '../services/searchApi';

export const RECENT_KEY_PREFIX = 'netmapper.palette.recent.';
export const RECENT_MAX = 6;

export type RecentItem =
  | { kind: 'command'; id: string }
  | { kind: 'hit'; hit: SearchHit };

export function recentKeyFor(username: string): string {
  return `${RECENT_KEY_PREFIX}${encodeURIComponent(username)}`;
}

export function recentItemKey(item: RecentItem): string {
  return item.kind === 'command'
    ? `command:${item.id}`
    : `${item.hit.type}:${item.hit.id ?? item.hit.vlan ?? item.hit.label}`;
}

function isRecentItem(value: unknown): value is RecentItem {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  if (v.kind === 'command') return typeof v.id === 'string';
  if (v.kind === 'hit') {
    const hit = v.hit as Record<string, unknown> | undefined;
    return !!hit && typeof hit.type === 'string' && typeof hit.label === 'string';
  }
  return false;
}

export function loadRecent(username: string | undefined): RecentItem[] {
  if (!username) return [];
  try {
    const raw = localStorage.getItem(recentKeyFor(username));
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter(isRecentItem).slice(0, RECENT_MAX) : [];
  } catch {
    return [];
  }
}

/** Put `item` first, drop its older copy, keep at most RECENT_MAX. */
export function pushRecent(username: string | undefined, item: RecentItem): void {
  if (!username) return;
  const key = recentItemKey(item);
  const next = [item, ...loadRecent(username).filter((r) => recentItemKey(r) !== key)].slice(
    0,
    RECENT_MAX,
  );
  try {
    localStorage.setItem(recentKeyFor(username), JSON.stringify(next));
  } catch {
    // Storage full or blocked: recent items are a convenience only.
  }
}
