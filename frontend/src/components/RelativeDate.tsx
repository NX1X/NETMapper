// RelativeDate - renders a human-readable relative time string in a Tooltip
// that shows the absolute timestamp on hover.

import React from 'react';
import { Tooltip } from '@mui/material';
import { relativeDate, absoluteDate } from '../utils/relativeDate';

interface RelativeDateProps {
  value: string | Date | null | undefined;
  /** When true, fall back to the absolute date string as both display and tooltip. */
  absoluteFallback?: boolean;
}

export const RelativeDate: React.FC<RelativeDateProps> = ({ value, absoluteFallback }) => {
  if (value == null || value === '') {
    return <span>-</span>;
  }

  const relative = relativeDate(value);
  if (!relative) {
    return <span>-</span>;
  }

  const absolute = absoluteDate(value);
  const display = absoluteFallback ? absolute : relative;

  return (
    <Tooltip title={absolute} arrow>
      <span>{display}</span>
    </Tooltip>
  );
};
