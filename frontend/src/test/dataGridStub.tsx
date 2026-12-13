// A light stand-in for the MUI X DataGrid, for page tests that do not test
// the grid itself.
//
// A full DataGrid render is the slowest part of a page test in jsdom. A page
// such as AlertingSettings re-renders its grids on every state change (open
// a dialog, change a field), so a test that clicks through a dialog pays for
// many grid renders. On a 2-vCPU CI runner under load that pushed such tests
// past the 5 s timeout. Measured on one CPU: the AlertingSettings dialog
// tests took about 3 times as long with the real grid as with this stub.
//
// The stub renders a plain table and calls each column's valueGetter and
// renderCell with the parameters the page code reads ({ row, value, field,
// id }), so cell content (chips, action buttons) is still in the DOM and can
// be queried. It does not sort, page, filter or virtualize.
//
// Use it in a test file with:
//   vi.mock('@mui/x-data-grid', () => import('../test/dataGridStub'));

import type { ReactNode } from 'react';

type Row = Record<string, unknown>;

interface StubColumn {
  field: string;
  headerName?: string;
  valueGetter?: (value: unknown, row: Row) => unknown;
  valueFormatter?: (value: unknown, row: Row) => unknown;
  renderCell?: (params: {
    row: Row;
    value: unknown;
    formattedValue: unknown;
    field: string;
    id: unknown;
  }) => ReactNode;
}

interface StubProps {
  rows?: readonly Row[];
  columns: readonly StubColumn[];
  getRowId?: (row: Row) => unknown;
  loading?: boolean;
  slots?: { noRowsOverlay?: () => ReactNode };
}

export function DataGrid({ rows = [], columns, getRowId, loading, slots }: StubProps) {
  if (!loading && rows.length === 0 && slots?.noRowsOverlay) {
    return <div role="grid">{slots.noRowsOverlay()}</div>;
  }
  return (
    <table role="grid">
      <thead>
        <tr>
          {columns.map((col) => (
            <th key={col.field}>{col.headerName ?? col.field}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, index) => {
          const id = getRowId ? getRowId(row) : (row.id ?? index);
          return (
            <tr key={String(id)}>
              {columns.map((col) => {
                const raw = row[col.field];
                const value = col.valueGetter ? col.valueGetter(raw, row) : raw;
                const formattedValue = col.valueFormatter
                  ? col.valueFormatter(value, row)
                  : value;
                const content = col.renderCell
                  ? col.renderCell({ row, value, formattedValue, field: col.field, id })
                  : formattedValue == null
                    ? ''
                    : String(formattedValue);
                return <td key={col.field}>{content}</td>;
              })}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
