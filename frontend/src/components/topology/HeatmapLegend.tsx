// HeatmapLegend - shows the colour scale for the active heatmap overlay.
//
// Positioned in the bottom-right corner of the canvas area (absolute).
// Each heatmap mode has a different legend:
//   - None: hidden
//   - Utilisation: gradient bar green -> red with 0%-100% labels
//   - Errors: two swatches (green=no alerts, red=active alert)
//   - Last-seen: gradient bar green -> red with "Today" -> ">30d" labels
//   - VLAN: colour swatch per VLAN present in the current edge set

import React from 'react';
import { Box, Chip, Typography } from '@mui/material';

export type HeatmapMode = 'none' | 'utilisation' | 'errors' | 'last-seen' | 'vlan';

export interface HeatmapLegendProps {
  mode: HeatmapMode;
  // For VLAN mode: mapping of VLAN id -> colour.
  vlanColors?: Map<string, string>;
}

// Gradient bar legend component (used by Utilisation and Last-seen).
const GradientBar: React.FC<{
  labelLeft: string;
  labelRight: string;
  gradientFrom: string;
  gradientTo: string;
}> = ({ labelLeft, labelRight, gradientFrom, gradientTo }) => (
  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.25 }}>
    <Box
      sx={{
        width: 160,
        height: 12,
        borderRadius: 1,
        background: `linear-gradient(to right, ${gradientFrom}, ${gradientTo})`,
        border: '1px solid rgba(0,0,0,0.12)',
      }}
    />
    <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
      <Typography variant="caption" sx={{ fontSize: '0.68rem' }}>{labelLeft}</Typography>
      <Typography variant="caption" sx={{ fontSize: '0.68rem' }}>{labelRight}</Typography>
    </Box>
  </Box>
);

// Two-swatch legend component (used by Errors).
const SwatchLegend: React.FC<{ items: Array<{ color: string; label: string }> }> = ({ items }) => (
  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
    {items.map(({ color, label }) => (
      <Box key={label} sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
        <Box
          sx={{
            width: 18,
            height: 10,
            borderRadius: 0.5,
            background: color,
            border: '1px solid rgba(0,0,0,0.15)',
            flexShrink: 0,
          }}
        />
        <Typography variant="caption" sx={{ fontSize: '0.72rem' }}>{label}</Typography>
      </Box>
    ))}
  </Box>
);

export const HeatmapLegend: React.FC<HeatmapLegendProps> = ({ mode, vlanColors }) => {
  if (mode === 'none') return null;

  let title = '';
  let body: React.ReactNode = null;

  switch (mode) {
    case 'utilisation':
      title = 'Utilisation';
      body = (
        // STUB: utilisation values are Math.random() until real metrics ship.
        // See Topology.tsx heatmap edge colouring.
        (<GradientBar
          labelLeft="0%"
          labelRight="100%"
          gradientFrom="#66bb6a"
          gradientTo="#ef5350"
        />)
      );
      break;

    case 'errors':
      title = 'Errors';
      body = (
        <SwatchLegend
          items={[
            { color: '#66bb6a', label: 'No active alerts' },
            { color: '#ef5350', label: 'Active alert on link' },
          ]}
        />
      );
      break;

    case 'last-seen':
      title = 'Last seen';
      body = (
        <GradientBar
          labelLeft="Today"
          labelRight=">30 days"
          gradientFrom="#66bb6a"
          gradientTo="#ef5350"
        />
      );
      break;

    case 'vlan': {
      title = 'VLAN';
      const entries = vlanColors ? Array.from(vlanColors.entries()) : [];
      body =
        entries.length === 0 ? (
          <Typography variant="caption" sx={{
            color: "text.secondary"
          }}>
            No VLAN data
          </Typography>
        ) : (
          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5, maxWidth: 200 }}>
            {entries.map(([vlan, color]) => (
              <Chip
                key={vlan}
                label={`VLAN ${vlan}`}
                size="small"
                sx={{
                  fontSize: '0.68rem',
                  background: color,
                  color: '#fff',
                  height: 18,
                }}
              />
            ))}
          </Box>
        );
      break;
    }
  }

  return (
    <Box
      data-testid="heatmap-legend"
      sx={{
        position: 'absolute',
        bottom: 48,
        right: 12,
        zIndex: 10,
        background: 'rgba(255,255,255,0.92)',
        border: '1px solid rgba(0,0,0,0.12)',
        borderRadius: 1,
        p: 1,
        pointerEvents: 'none',
      }}
    >
      <Typography
        variant="caption"
        gutterBottom
        sx={{
          fontWeight: 700,
          display: "block",
          fontSize: '0.72rem'
        }}>
        {title}
      </Typography>
      {body}
    </Box>
  );
};
