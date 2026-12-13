// TruncatedCell - reusable DataGrid cell renderer that truncates long text
// with an ellipsis and shows the full value in a tooltip on hover.
//
// The `truncatedColumn(...)` merge helper lives in truncatedColumn.tsx so
// this file only exports React components (react-refresh/only-export-components).
//
// Usage:
//   import { TruncatedCell } from '../components/TruncatedCell';
//   import { truncatedColumn } from '../components/truncatedColumn';

import React from 'react';
import { Tooltip } from '@mui/material';

interface TruncatedCellProps {
  value: string | null | undefined;
  /** Tooltip placement; defaults to "top" */
  placement?: React.ComponentProps<typeof Tooltip>['placement'];
  /** Optional override for the monospace style (e.g. MAC addresses). */
  mono?: boolean;
}

/**
 * Renders text truncated at the cell boundary with an ellipsis. A Tooltip
 * shows the full value on hover so users can read long strings without
 * needing to resize columns.
 */
export const TruncatedCell: React.FC<TruncatedCellProps> = ({
  value,
  placement = 'top',
  mono = false,
}) => {
  const display = value ?? '';
  return (
    <Tooltip title={display} placement={placement} enterDelay={400} disableInteractive>
      <span
        style={{
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          whiteSpace: 'nowrap',
          display: 'block',
          width: '100%',
          fontFamily: mono ? 'monospace' : undefined,
          fontSize: mono ? '0.8rem' : undefined,
        }}
      >
        {display}
      </span>
    </Tooltip>
  );
};

