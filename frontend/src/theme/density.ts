// Table and list density: Comfortable (the default) or Compact.
//
// The density is a theme setting, so every DataGrid, Table and List picks
// it up through default props; pages need no change. A page that sets
// `density`, `size` or `dense` itself keeps its own value.
//
// Compact:
// - DataGrid: density "compact" (36px rows, 40px header).
// - Table: size "small" (less cell padding).
// - List: dense items.
// On a touch screen (pointer: coarse) Compact keeps 44px targets: DataGrid
// rows and headers stay 44px tall, and small table cells and dense list
// items get a 44px minimum height. Colours do not change, so contrast stays
// the same as in Comfortable.

import type { Components, Theme } from '@mui/material';

export type Density = 'comfortable' | 'compact';

export const DEFAULT_DENSITY: Density = 'comfortable';

/** The minimum touch target (WCAG 2.5.5, the kit's 44px rule). */
export const TOUCH_TARGET_PX = 44;

/** The media query for touch screens. */
export const COARSE_POINTER_QUERY = '(pointer: coarse)';

export function isDensity(value: unknown): value is Density {
  return value === 'comfortable' || value === 'compact';
}

type Overrides = Components<Theme>;

// Merge one component entry: default props and style overrides are combined,
// the density values win.
function mergeEntry<K extends keyof Overrides>(
  base: Overrides,
  key: K,
  extra: NonNullable<Overrides[K]>,
): NonNullable<Overrides[K]> {
  const current = (base[key] ?? {}) as Record<string, unknown>;
  const add = extra as Record<string, unknown>;
  return {
    ...current,
    ...add,
    defaultProps: {
      ...((current.defaultProps as object | undefined) ?? {}),
      ...((add.defaultProps as object | undefined) ?? {}),
    },
    styleOverrides: {
      ...((current.styleOverrides as object | undefined) ?? {}),
      ...((add.styleOverrides as object | undefined) ?? {}),
    },
  } as unknown as NonNullable<Overrides[K]>;
}

/**
 * Add the density settings to a set of component overrides.
 * Comfortable returns the overrides unchanged (MUI defaults).
 */
export function withDensity(
  base: Overrides,
  density: Density,
  coarsePointer: boolean,
): Overrides {
  if (density !== 'compact') return base;

  const touchMin = { minHeight: TOUCH_TARGET_PX };
  const out: Overrides = { ...base };

  out.MuiDataGrid = mergeEntry(
    base,
    'MuiDataGrid',
    coarsePointer
      ? // Standard density with 44px rows: shorter than Comfortable (52px),
        // never below the touch target.
        {
          defaultProps: {
            density: 'standard',
            rowHeight: TOUCH_TARGET_PX,
            columnHeaderHeight: TOUCH_TARGET_PX,
          },
        }
      : { defaultProps: { density: 'compact' } },
  );
  out.MuiTable = mergeEntry(base, 'MuiTable', { defaultProps: { size: 'small' } });
  out.MuiList = mergeEntry(base, 'MuiList', { defaultProps: { dense: true } });

  if (coarsePointer) {
    out.MuiTableCell = mergeEntry(base, 'MuiTableCell', {
      styleOverrides: {
        ...((base.MuiTableCell?.styleOverrides as object | undefined) ?? {}),
        // A table cell's height works as a minimum height.
        sizeSmall: { height: TOUCH_TARGET_PX },
      },
    });
    out.MuiListItemButton = mergeEntry(base, 'MuiListItemButton', {
      styleOverrides: {
        ...((base.MuiListItemButton?.styleOverrides as object | undefined) ?? {}),
        dense: touchMin,
      },
    });
    out.MuiListItem = mergeEntry(base, 'MuiListItem', {
      styleOverrides: {
        ...((base.MuiListItem?.styleOverrides as object | undefined) ?? {}),
        dense: touchMin,
      },
    });
  }
  return out;
}
