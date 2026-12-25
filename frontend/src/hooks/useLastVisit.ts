// "New since your last visit".
//
// The server keeps the visit time per user (POST /me/visit). This module
// holds the answer in one small store that every page reads:
//
//   useLastVisitTracker(enabled)  - App only: records the visit when the app
//                                   opens, when the tab becomes visible and
//                                   every 5 minutes while it is visible.
//   useLastVisit()                - pages: the previous visit, the summary
//                                   counts, isNew(timestamp), markAllSeen().
//
// The client compares created/changed timestamps with `previous_visit_at`.

import { useCallback, useEffect, useSyncExternalStore } from 'react';
import { visitApi } from '../services/api';
import type { NewSinceSummary, VisitState } from '../types';

const HEARTBEAT_MS = 5 * 60 * 1000;

let current: VisitState | null = null;
const listeners = new Set<() => void>();

const emit = () => {
  for (const l of listeners) l();
};

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
};

const getSnapshot = () => current;

/** Replace the stored state (used by the API calls and by tests). */
export const setVisitState = (state: VisitState | null): void => {
  current = state;
  emit();
};

/** Parse an API timestamp; a value without an offset is UTC. */
export const parseApiTime = (value: string | null | undefined): number | null => {
  if (!value) return null;
  const hasZone = /([zZ]|[+-]\d{2}:?\d{2})$/.test(value);
  const ms = Date.parse(hasZone ? value : `${value}Z`);
  return Number.isNaN(ms) ? null : ms;
};

/** POST /me/visit and store the answer. Never throws. */
export const recordVisit = async (): Promise<void> => {
  try {
    setVisitState(await visitApi.record());
  } catch {
    // Offline, signed out or an older backend: show no "new" marks.
  }
};

/** POST /me/visit/mark-seen and store the answer. Throws on failure. */
export const markAllSeen = async (): Promise<void> => {
  setVisitState(await visitApi.markSeen());
};

export interface LastVisit {
  /** The previous visit (ms since epoch), or null on the first visit. */
  previousVisitAt: number | null;
  summary: NewSinceSummary | null;
  /** True when `timestamp` is after the previous visit. */
  isNew: (timestamp: string | null | undefined) => boolean;
  markAllSeen: () => Promise<void>;
}

export const useLastVisit = (): LastVisit => {
  const state = useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
  const previousVisitAt = parseApiTime(state?.previous_visit_at);
  const isNew = useCallback(
    (timestamp: string | null | undefined) => {
      if (previousVisitAt === null) return false;
      const t = parseApiTime(timestamp);
      return t !== null && t > previousVisitAt;
    },
    [previousVisitAt]
  );
  return {
    previousVisitAt,
    summary: state?.summary ?? null,
    isNew,
    markAllSeen,
  };
};

/** Record visits while the app is open. Call once, in App. */
export const useLastVisitTracker = (enabled: boolean): void => {
  useEffect(() => {
    if (!enabled) return undefined;
    void recordVisit();
    const onVisible = () => {
      if (document.visibilityState === 'visible') void recordVisit();
    };
    document.addEventListener('visibilitychange', onVisible);
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void recordVisit();
    }, HEARTBEAT_MS);
    return () => {
      document.removeEventListener('visibilitychange', onVisible);
      window.clearInterval(timer);
    };
  }, [enabled]);

  // Signed out: forget the state so the next user starts clean.
  useEffect(() => {
    if (!enabled) setVisitState(null);
  }, [enabled]);
};
