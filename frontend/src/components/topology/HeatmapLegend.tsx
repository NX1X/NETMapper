// HeatmapLegend - shows the scale for the active heatmap overlay.
//
// Positioned in the bottom-right corner of the canvas area (absolute), on
// the theme paper so it reads in light and dark mode.
// Each heatmap mode has a different legend:
//   - None: hidden
//   - Utilisation: navy ramp from a thin light line (0%) to a thick dark one (100%)
//   - Errors: two line samples (solid ok line, dashed down line) with words
//   - Last-seen: navy ramp from thick dark (today) to thin light (>30 days)
//   - VLAN: a line sample per link, in the VLAN palette
// Every sample is a line drawn the way the edge is drawn, so width and dash
// carry the meaning as well as the colour.

import React from 'react';
import { Box, Typography, useTheme } from '@mui/material';
import { edgeRamp, rampStrokeWidth } from '../../theme/dataviz';

export type HeatmapMode = 'none' | 'utilisation' | 'errors' | 'last-seen' | 'vlan';

export interface HeatmapLegendProps {
  mode: HeatmapMode;
  // For VLAN mode: link label -> line colour and dash pattern.
  vlanColors?: Map<string, { color: string; dash: string }>;
}

const LineSample: React.FC<{ color: string; width: number; dash?: string }> = ({ color, width, dash }) => (
  <svg width={28} height={12} aria-hidden style={{ flexShrink: 0 }}>
    <line x1={2} y1={6} x2={26} y2={6} stroke={color} strokeWidth={width} strokeDasharray={dash || undefined} />
  </svg>
);

// Ramp legend (Utilisation and Last-seen): five line samples, colour and width together.
const RampLegend: React.FC<{ labelLow: string; labelHigh: string; reverse?: boolean }> = ({
  labelLow,
  labelHigh,
  reverse,
}) => {
  const mode = useTheme().palette.mode;
  const steps = [0, 0.25, 0.5, 0.75, 1].map((v) => (reverse ? 1 - v : v));
  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.25 }}>
      <Box sx={{ display: 'flex', alignItems: 'center' }}>
        {steps.map((v, i) => (
          <LineSample key={i} color={edgeRamp(mode, v)} width={rampStrokeWidth(v)} />
        ))}
      </Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
        <Typography variant="caption">{labelLow}</Typography>
        <Typography variant="caption">{labelHigh}</Typography>
      </Box>
    </Box>
  );
};

// Line-sample legend (Errors, VLAN).
const LineLegend: React.FC<{ items: Array<{ color: string; label: string; width: number; dash?: string }> }> = ({
  items,
}) => (
  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
    {items.map(({ color, label, width, dash }) => (
      <Box key={label} sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
        <LineSample color={color} width={width} dash={dash} />
        <Typography variant="caption">{label}</Typography>
      </Box>
    ))}
  </Box>
);

export const HeatmapLegend: React.FC<HeatmapLegendProps> = ({ mode, vlanColors }) => {
  const theme = useTheme();
  const nm = theme.nm;
  if (mode === 'none') return null;

  let title = '';
  let body: React.ReactNode = null;

  switch (mode) {
    case 'utilisation':
      title = 'Utilisation';
      // STUB: utilisation values are pseudo-random until real metrics ship.
      // See Topology.tsx heatmap edge colouring.
      body = <RampLegend labelLow="0%" labelHigh="100%" />;
      break;

    case 'errors':
      title = 'Errors';
      body = (
        <LineLegend
          items={[
            { color: nm.ok, label: 'No active alerts', width: 1.5 },
            { color: nm.down, label: 'Active alert on link', width: 3, dash: '6 4' },
          ]}
        />
      );
      break;

    case 'last-seen':
      title = 'Last seen';
      body = <RampLegend labelLow="Today" labelHigh=">30 days" reverse />;
      break;

    case 'vlan': {
      title = 'VLAN';
      const entries = vlanColors ? Array.from(vlanColors.entries()) : [];
      body =
        entries.length === 0 ? (
          <Typography variant="caption" sx={{ color: 'text.secondary' }}>
            No VLAN data
          </Typography>
        ) : (
          <Box sx={{ maxWidth: 240, maxHeight: 160, overflow: 'hidden' }}>
            <LineLegend
              items={entries.map(([label, { color, dash }]) => ({ color, label, width: 2.5, dash }))}
            />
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
        background: nm.surfaceRaised,
        color: nm.text,
        border: `1px solid ${nm.border}`,
        borderRadius: `${nm.radius.input}px`,
        p: 1,
        pointerEvents: 'none',
      }}
    >
      <Typography variant="caption" gutterBottom sx={{ fontWeight: 600, display: 'block' }}>
        {title}
      </Typography>
      {body}
    </Box>
  );
};
