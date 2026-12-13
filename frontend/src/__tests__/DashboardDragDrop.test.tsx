// Dashboard drag/drop widget order tests.
//
// Tests the pure reorder logic extracted from Dashboard.tsx.
// Avoids mounting the full Dashboard component (recharts + API deps).

import { describe, it, expect, beforeEach, afterEach } from 'vitest';

// ---- reorder logic (extracted from Dashboard.tsx for isolated testing) ----

const DEFAULT_ORDER = ['stat-cards', 'last-scan', 'top-vendors', 'os-families', 'devices-per-vlan', 'activity'];
const DASHBOARD_ORDER_KEY = 'netmapper.dashboard_order';

function reorderWidgets(order: string[], sourceId: string, targetId: string): string[] {
  if (sourceId === targetId) return order;
  const next = [...order];
  const from = next.indexOf(sourceId);
  const to = next.indexOf(targetId);
  if (from === -1 || to === -1) return order;
  next.splice(from, 1);
  next.splice(to, 0, sourceId);
  return next;
}

function loadSavedOrder(): string[] {
  try {
    const raw = localStorage.getItem(DASHBOARD_ORDER_KEY);
    if (!raw) return DEFAULT_ORDER;
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return DEFAULT_ORDER;
    const saved = (parsed as unknown[]).filter((x): x is string => typeof x === 'string');
    const knownSet = new Set(DEFAULT_ORDER);
    const filtered = saved.filter((id) => knownSet.has(id));
    const inSaved = new Set(filtered);
    const appended = DEFAULT_ORDER.filter((id) => !inSaved.has(id));
    return [...filtered, ...appended];
  } catch {
    return DEFAULT_ORDER;
  }
}

// ---- tests ----

describe('Dashboard drag/drop reorderWidgets', () => {
  it('moves stat-cards so it is no longer the first widget', () => {
    const result = reorderWidgets(DEFAULT_ORDER, 'stat-cards', 'top-vendors');
    // 'stat-cards' should no longer be at index 0
    expect(result[0]).not.toBe('stat-cards');
    // 'stat-cards' should still appear before 'os-families' (sanity check)
    expect(result.indexOf('stat-cards')).toBeLessThan(result.indexOf('os-families'));
  });

  it('result has the same length as input', () => {
    const result = reorderWidgets(DEFAULT_ORDER, 'stat-cards', 'activity');
    expect(result).toHaveLength(DEFAULT_ORDER.length);
  });

  it('result contains all the same ids', () => {
    const result = reorderWidgets(DEFAULT_ORDER, 'os-families', 'last-scan');
    expect(result.sort()).toEqual([...DEFAULT_ORDER].sort());
  });

  it('dragging a widget to itself returns the same order', () => {
    const result = reorderWidgets(DEFAULT_ORDER, 'stat-cards', 'stat-cards');
    expect(result).toEqual(DEFAULT_ORDER);
  });

  it('dragging last item to first position', () => {
    const result = reorderWidgets(DEFAULT_ORDER, 'activity', 'stat-cards');
    expect(result[0]).toBe('activity');
    expect(result).toHaveLength(DEFAULT_ORDER.length);
  });

  it('dragging first item to last position', () => {
    const result = reorderWidgets(DEFAULT_ORDER, 'stat-cards', 'activity');
    expect(result[result.length - 1]).toBe('stat-cards');
  });

  it('unknown source id leaves order unchanged', () => {
    const result = reorderWidgets(DEFAULT_ORDER, 'nonexistent-widget', 'stat-cards');
    expect(result).toEqual(DEFAULT_ORDER);
  });
});

describe('Dashboard loadSavedOrder', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  afterEach(() => {
    localStorage.clear();
  });

  it('returns default order when localStorage is empty', () => {
    expect(loadSavedOrder()).toEqual(DEFAULT_ORDER);
  });

  it('restores a custom order from localStorage', () => {
    const custom = ['activity', 'stat-cards', 'top-vendors', 'os-families', 'devices-per-vlan', 'last-scan'];
    localStorage.setItem(DASHBOARD_ORDER_KEY, JSON.stringify(custom));
    const loaded = loadSavedOrder();
    expect(loaded[0]).toBe('activity');
    expect(loaded[1]).toBe('stat-cards');
  });

  it('appends new (unsaved) widget ids at the end', () => {
    // Simulate a saved order that is missing 'last-scan' (new widget added after user saved)
    const partial = ['stat-cards', 'top-vendors', 'os-families', 'devices-per-vlan', 'activity'];
    localStorage.setItem(DASHBOARD_ORDER_KEY, JSON.stringify(partial));
    const loaded = loadSavedOrder();
    expect(loaded).toContain('last-scan');
    expect(loaded.length).toBe(DEFAULT_ORDER.length);
  });

  it('ignores unknown ids from saved order', () => {
    const withUnknown = [...DEFAULT_ORDER, 'old-removed-widget'];
    localStorage.setItem(DASHBOARD_ORDER_KEY, JSON.stringify(withUnknown));
    const loaded = loadSavedOrder();
    expect(loaded).not.toContain('old-removed-widget');
    expect(loaded.length).toBe(DEFAULT_ORDER.length);
  });

  it('returns default order when localStorage contains non-array JSON', () => {
    localStorage.setItem(DASHBOARD_ORDER_KEY, JSON.stringify({ not: 'an array' }));
    expect(loadSavedOrder()).toEqual(DEFAULT_ORDER);
  });

  it('persists reordered state via localStorage', () => {
    const reordered = reorderWidgets(DEFAULT_ORDER, 'activity', 'stat-cards');
    localStorage.setItem(DASHBOARD_ORDER_KEY, JSON.stringify(reordered));
    const loaded = loadSavedOrder();
    expect(loaded[0]).toBe('activity');
  });
});
