// PrintTable - a plain semantic table of every row of the current filter,
// for paper and PDF. A DataGrid prints poorly: it shows one page of rows,
// cuts columns and repeats no header. This table replaces it on paper.
//
// It mounts only while the browser prints (usePrintMode), so it is not in
// the DOM on screen. styles/print.css repeats the header on each page and
// keeps each row on one page.

import React from 'react';
import { usePrintMode } from '../../hooks/usePrintMode';
import { MONO_CLASS } from '../../theme/tokens';
import {
  PRINT_ONLY_CLASS,
  PRINT_ROW_LIMIT,
  printCell,
  type PrintColumn,
} from './printUtils';

export interface PrintTableProps<T> {
  /** Table caption, for example "Devices (filter: status online)". */
  caption: string;
  columns: PrintColumn<T>[];
  /** Every row of the current filter, already sorted. */
  rows: readonly T[];
  rowKey: (row: T) => string | number;
  /** Row cap; defaults to PRINT_ROW_LIMIT. */
  limit?: number;
  /** Text when there are no rows. */
  emptyText?: string;
  /** Last sentence of the note when rows are left out. */
  moreText?: string;
  /** No "N rows." note under a complete table (for a key-value summary). */
  hideCount?: boolean;
  /**
   * Render the table even when the page is not printing. The inventory
   * report shows the same tables on screen.
   */
  alwaysVisible?: boolean;
  'data-testid'?: string;
}

export function PrintTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  limit = PRINT_ROW_LIMIT,
  emptyText = 'No rows.',
  moreText = 'Narrow the filter to print them.',
  hideCount = false,
  alwaysVisible = false,
  'data-testid': testId,
}: PrintTableProps<T>): React.ReactElement | null {
  const printing = usePrintMode();
  if (!printing && !alwaysVisible) return null;

  const shown = rows.length > limit ? rows.slice(0, limit) : rows;
  const leftOut = rows.length - shown.length;

  return (
    <div
      className={alwaysVisible ? 'nm-print-table-wrap' : `${PRINT_ONLY_CLASS} nm-print-table-wrap`}
      data-testid={testId}
    >
      <table className="nm-print-table">
        <caption>{caption}</caption>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.header} scope="col">
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {shown.length === 0 ? (
            <tr>
              <td colSpan={columns.length}>{emptyText}</td>
            </tr>
          ) : (
            shown.map((row) => (
              <tr key={rowKey(row)}>
                {columns.map((c) => (
                  <td key={c.header} className={c.mono ? MONO_CLASS : undefined}>
                    {printCell(c.value(row))}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
      <p className="nm-print-note">
        {leftOut > 0
          ? `Showing the first ${shown.length} of ${rows.length} rows. ${leftOut} ${leftOut === 1 ? 'row is' : 'rows are'} left out. ${moreText}`
          : hideCount
            ? null
            : `${rows.length} ${rows.length === 1 ? 'row' : 'rows'}.`}
      </p>
    </div>
  );
}
