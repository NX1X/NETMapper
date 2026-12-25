// Table density preference, saved per user in localStorage.
//
// Like the theme mode, density is a display setting: it is stored in the
// browser, not on the server, and it holds no secret. The key carries the
// username, so two people who share a browser keep their own choice.
// Before sign-in (no user) the default applies and nothing is written.
//
// A small external store, read with useSyncExternalStore (hooks/useDensity),
// so the ThemeProvider and the account menu always agree.

import { DEFAULT_DENSITY, isDensity, type Density } from '../theme/density';

export const DENSITY_KEY_PREFIX = 'netmapper.density.';

type Listener = () => void;

const listeners = new Set<Listener>();
let currentUser: string | null = null;
let snapshot: Density = DEFAULT_DENSITY;

export function densityKeyFor(username: string): string {
  return `${DENSITY_KEY_PREFIX}${encodeURIComponent(username)}`;
}

function readStored(username: string | null): Density {
  if (!username) return DEFAULT_DENSITY;
  try {
    const raw = localStorage.getItem(densityKeyFor(username));
    return isDensity(raw) ? raw : DEFAULT_DENSITY;
  } catch {
    return DEFAULT_DENSITY;
  }
}

function emit(): void {
  listeners.forEach((listener) => listener());
}

/** Set the signed-in user (null after sign-out) and load their density. */
export function setDensityUser(username: string | null): void {
  const next = username || null;
  const density = readStored(next);
  if (next === currentUser && density === snapshot) return;
  currentUser = next;
  snapshot = density;
  emit();
}

export function getDensity(): Density {
  return snapshot;
}

/** Change the density of the signed-in user and save it. */
export function setDensity(density: Density): void {
  if (!isDensity(density)) return;
  if (currentUser) {
    try {
      localStorage.setItem(densityKeyFor(currentUser), density);
    } catch {
      // Storage full or blocked: the choice still applies to this tab.
    }
  }
  if (density === snapshot) return;
  snapshot = density;
  emit();
}

export function subscribeDensity(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
