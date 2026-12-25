// Table density: theme settings, per-user persistence, and the real
// DataGrid picking the density up from the theme.

import { act, render } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DataGrid } from '@mui/x-data-grid';
import { getTheme } from './index';
import { TOUCH_TARGET_PX, withDensity } from './density';
import {
  densityKeyFor,
  getDensity,
  setDensity,
  setDensityUser,
} from '../services/densityStore';
import { ThemeProvider } from '../contexts/ThemeContext';

vi.mock('../hooks/useOrganization', () => ({
  useOrganization: () => ({ profile: null, loading: false, refresh: vi.fn() }),
}));

afterEach(() => {
  setDensityUser(null);
});

describe('density theme settings', () => {
  it('leaves Comfortable at the MUI defaults', () => {
    const base = { MuiButton: { defaultProps: { disableRipple: true } } };
    expect(withDensity(base, 'comfortable', false)).toBe(base);
    expect(withDensity(base, 'comfortable', true)).toBe(base);
  });

  it.each(['light', 'dark'] as const)(
    'Compact sets DataGrid, Table and List defaults and keeps the %s styles',
    (mode) => {
      const comfortable = getTheme(mode);
      const theme = getTheme(mode, undefined, { density: 'compact' });
      expect(theme.components?.MuiDataGrid?.defaultProps?.density).toBe('compact');
      expect(theme.components?.MuiTable?.defaultProps?.size).toBe('small');
      expect(theme.components?.MuiList?.defaultProps?.dense).toBe(true);
      // The look (colours, borders) is unchanged, so contrast is the same.
      expect(theme.components?.MuiDataGrid?.styleOverrides).toEqual(
        comfortable.components?.MuiDataGrid?.styleOverrides,
      );
      expect(theme.palette.text).toEqual(comfortable.palette.text);
      expect(comfortable.components?.MuiDataGrid?.defaultProps?.density).toBeUndefined();
    },
  );

  it('keeps 44px targets on touch screens in Compact', () => {
    const theme = getTheme('light', undefined, { density: 'compact', coarsePointer: true });
    const grid = theme.components?.MuiDataGrid?.defaultProps;
    expect(grid?.density).toBe('standard');
    expect(grid?.rowHeight).toBe(TOUCH_TARGET_PX);
    expect(grid?.columnHeaderHeight).toBe(TOUCH_TARGET_PX);
    const cell = theme.components?.MuiTableCell?.styleOverrides as Record<string, unknown>;
    expect(cell.sizeSmall).toEqual({ height: TOUCH_TARGET_PX });
    // The table cell's own styles stay.
    expect(cell.root).toBeDefined();
    const item = theme.components?.MuiListItemButton?.styleOverrides as Record<string, unknown>;
    expect(item.dense).toEqual({ minHeight: TOUCH_TARGET_PX });
  });
});

describe('density store', () => {
  it('saves the choice per user and falls back to Comfortable', () => {
    setDensityUser('alice');
    expect(getDensity()).toBe('comfortable');
    setDensity('compact');
    expect(localStorage.getItem(densityKeyFor('alice'))).toBe('compact');

    setDensityUser('bob');
    expect(getDensity()).toBe('comfortable');

    setDensityUser('alice');
    expect(getDensity()).toBe('compact');

    setDensityUser(null);
    expect(getDensity()).toBe('comfortable');
  });

  it('writes nothing before sign-in and ignores bad stored values', () => {
    setDensity('compact');
    expect(localStorage.length).toBe(0);
    setDensity('comfortable');

    localStorage.setItem(densityKeyFor('eve'), '<script>');
    setDensityUser('eve');
    expect(getDensity()).toBe('comfortable');
  });
});

describe('DataGrid density from the theme', () => {
  const rows = [{ id: 1, name: 'core-sw-01' }];
  const columns = [{ field: 'name', headerName: 'Name' }];

  it('renders compact rows after the user picks Compact', () => {
    setDensityUser('alice');
    const { container } = render(
      <ThemeProvider>
        <div style={{ height: 300, width: 400 }}>
          <DataGrid rows={rows} columns={columns} />
        </div>
      </ThemeProvider>,
    );
    const root = () => container.querySelector('.MuiDataGrid-root') as HTMLElement;
    expect(root().className).toContain('MuiDataGrid-root--densityStandard');

    act(() => setDensity('compact'));
    expect(root().className).toContain('MuiDataGrid-root--densityCompact');

    // A page that sets its own density keeps it.
    const own = render(
      <ThemeProvider>
        <DataGrid rows={rows} columns={columns} density="comfortable" />
      </ThemeProvider>,
    );
    expect(
      (own.container.querySelector('.MuiDataGrid-root') as HTMLElement).className,
    ).toContain('MuiDataGrid-root--densityComfortable');
  });
});
