// ChartSummary - a short text list that stands in for a Dashboard chart at
// phone width, where a bar or pie chart does not fit. It lists the largest
// entries with their counts, then how many more there are.

import React from 'react';
import { Box, Typography } from '@mui/material';

export interface ChartSummaryItem {
  label: string;
  count: number;
}

export interface ChartSummaryProps {
  /** Accessible name of the list, for example "Top vendors". */
  label: string;
  items: ChartSummaryItem[];
  /** Entries to list before "and N more". Defaults to 5. */
  max?: number;
}

export const ChartSummary: React.FC<ChartSummaryProps> = ({ label, items, max = 5 }) => {
  const sorted = [...items].sort((a, b) => b.count - a.count);
  const shown = sorted.slice(0, max);
  const more = sorted.length - shown.length;
  return (
    <Box data-testid="chart-summary">
      <Box component="ul" aria-label={label} sx={{ listStyle: 'none', m: 0, p: 0 }}>
        {shown.map((item) => (
          <Box
            component="li"
            key={item.label}
            sx={{
              display: 'flex',
              justifyContent: 'space-between',
              gap: 2,
              py: 0.75,
              borderBottom: 1,
              borderColor: 'divider',
            }}
          >
            <Typography variant="body2" sx={{ minWidth: 0, overflowWrap: 'anywhere' }}>
              {item.label}
            </Typography>
            <Typography variant="body2" sx={{ fontWeight: 600, flexShrink: 0 }}>
              {item.count}
            </Typography>
          </Box>
        ))}
      </Box>
      {more > 0 && (
        <Typography variant="caption" component="p" sx={{ color: 'text.secondary', mt: 1 }}>
          And {more} more.
        </Typography>
      )}
    </Box>
  );
};
