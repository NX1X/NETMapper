// truncatedColumn - merge helper that produces a DataGrid column with the
// TruncatedCell renderer applied. Lives in its own file (not in
// TruncatedCell.tsx) so the component file only exports components,
// satisfying the react-refresh/only-export-components lint rule and keeping
// HMR fast-refresh boundaries clean.

import type { GridColDef } from '@mui/x-data-grid';
import { TruncatedCell } from './TruncatedCell';

/**
 * Returns a GridColDef with sensible truncation defaults: flex sizing, a
 * 120-px minimum width, and a TruncatedCell renderer that ellipsifies +
 * tooltips long text. Pass any GridColDef overrides plus an optional
 * `mono` flag for monospace cells (MAC addresses, hashes, etc.).
 *
 * Example:
 *   truncatedColumn({ field: 'hostname', headerName: 'Hostname', minWidth: 160 })
 */
export function truncatedColumn<T extends object>(
  extra: GridColDef<T> & { mono?: boolean },
): GridColDef<T> {
  const { mono, ...rest } = extra;
  return {
    flex: 1,
    minWidth: 120,
    ...rest,
    renderCell: (params) => (
      <TruncatedCell value={String(params.value ?? '')} mono={mono} />
    ),
  };
}
