// PieLegend - a plain HTML legend for a pie chart: one row per slice with
// its colour swatch, name, count and share.
//
// Recharts draws its own legend and slice labels inside the SVG. Slice
// labels overlap on small slices and appear only after the pie animation
// ends, so a card could show a bare pie. This list renders at once, wraps
// on narrow cards and uses the theme text colours, so it reads in light
// and dark mode. Swatch colours come from the caller (theme/dataviz.ts
// series), in the same order as the slices.

import React from 'react';
import { Box, Typography } from '@mui/material';

export interface PieLegendItem {
  label: string;
  count: number;
}

export interface PieLegendProps {
  /** Accessible name of the list, for example "OS families". */
  label: string;
  items: PieLegendItem[];
  /** Slice colours, in slice order. Index i uses colors[i % colors.length]. */
  colors: readonly string[];
  /** Unit after the count, for example "devices". */
  unit?: string;
}

const percent = (count: number, total: number): string => {
  if (total <= 0) return '0%';
  const value = (count * 100) / total;
  return value > 0 && value < 1 ? '<1%' : `${Math.round(value)}%`;
};

export const PieLegend: React.FC<PieLegendProps> = ({
  label,
  items,
  colors,
  unit,
}) => {
  const total = items.reduce((sum, item) => sum + item.count, 0);
  return (
    <Box
      component="ul"
      aria-label={label}
      data-testid="pie-legend"
      sx={{ listStyle: 'none', m: 0, p: 0, display: 'flex', flexDirection: 'column', gap: 0.75 }}
    >
      {items.map((item, index) => (
        <Box
          component="li"
          key={item.label}
          data-testid="pie-legend-item"
          sx={{ display: 'flex', alignItems: 'center', gap: 1, minWidth: 0 }}
        >
          <Box
            aria-hidden="true"
            data-testid="pie-legend-swatch"
            sx={{
              width: 12,
              height: 12,
              flexShrink: 0,
              borderRadius: '2px',
              bgcolor: colors[index % colors.length],
            }}
          />
          <Typography
            variant="body2"
            sx={{ color: 'text.primary', minWidth: 0, flex: 1, overflowWrap: 'anywhere' }}
          >
            {item.label}
          </Typography>
          <Typography
            variant="body2"
            sx={{ color: 'text.secondary', flexShrink: 0, fontVariantNumeric: 'tabular-nums' }}
          >
            {item.count}
            {unit ? ` ${unit}` : ''} ({percent(item.count, total)})
          </Typography>
        </Box>
      ))}
    </Box>
  );
};
