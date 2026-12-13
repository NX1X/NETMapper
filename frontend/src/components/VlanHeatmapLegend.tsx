// VlanHeatmapLegend - VLAN heatmap density legend.
//
// A compact horizontal strip showing the colour ramp that maps node shading
// to device-density (0% to 100%). Five labelled swatches at 0/25/50/75/100%.
//
// Colour helpers live in utils/vlanHeatmapUtils.ts so this file only exports
// the React component (required by react-refresh/only-export-components).

import React from 'react';
import { Box, Typography } from '@mui/material';
import { densityColor } from '../utils/vlanHeatmapUtils';

// The five percentage buckets shown in the legend.
const BUCKETS = [0, 25, 50, 75, 100] as const;

interface VlanHeatmapLegendProps {
  /** Optional label shown to the left of the swatch strip. Default: "VLAN density". */
  label?: string;
}

export const VlanHeatmapLegend: React.FC<VlanHeatmapLegendProps> = ({
  label = 'VLAN density',
}) => {
  return (
    <Box
      data-testid="vlan-heatmap-legend"
      sx={{
        display: 'flex',
        alignItems: 'center',
        gap: 1.5,
        flexWrap: 'wrap',
        py: 0.5,
      }}
    >
      <Typography
        variant="caption"
        sx={{
          color: "text.secondary",
          mr: 0.5
        }}>
        {label}:
      </Typography>
      {BUCKETS.map((pct) => {
        const color = densityColor(pct / 100);
        return (
          <Box
            key={pct}
            data-testid={`legend-bucket-${pct}`}
            sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}
          >
            <Box
              sx={{
                width: 16,
                height: 16,
                borderRadius: 0.5,
                background: color,
                border: '1px solid rgba(0,0,0,0.12)',
                flexShrink: 0,
              }}
              aria-label={`${pct}% density colour`}
            />
            <Typography variant="caption" sx={{
              color: "text.secondary"
            }}>
              {pct}%
            </Typography>
          </Box>
        );
      })}
    </Box>
  );
};
