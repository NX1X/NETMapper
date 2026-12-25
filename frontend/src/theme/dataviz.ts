// Data visualisation colours and chart styles, from the Field Notebook tokens.
//
// Every chart and the topology take their colours from here, so light and
// dark mode stay in step and no page keeps its own hex list.
//
// - seriesPalette: categorical series. Navy first, the subtle ink second,
//   then the eight VLAN colours. No status hue: status colours mean status.
// - VLAN_PALETTE: eight earthy colours, one pair (light, dark) per slot.
//   Each clears 3:1 on the page ground and on the raised surface in its
//   mode. dataviz.test.ts measures that and the colour-blind distances.
// - navyFillRamp: five steps from a navy tint to navy, for heatmap fills.
// - edgeRamp: navy stroke ramp for edge heatmaps (both ends clear 3:1).
// - chartStyle / useDataviz: Recharts props for grid, axes, tooltip, legend.

import { useMemo } from 'react';
import { useTheme, type PaletteMode, type Theme } from '@mui/material';
import { contrast, mix } from './contrast';
import { tokensFor } from './tokens';

/**
 * The VLAN palette. Muted earth and ink tones (LCh chroma 32 or less);
 * no hue from 20 to 165 degrees above chroma 12, so nothing reads as the
 * status green, ochre or rust, or as the amber accent. Chosen by a search
 * that maximised the smallest CIEDE2000 distance between the eight colours,
 * navy and the subtle ink, with normal vision and with simulated
 * deuteranopia, protanopia and tritanopia.
 */
export const VLAN_PALETTE: Record<PaletteMode, readonly string[]> = {
  light: ['#5d89bd', '#a65d61', '#0f535a', '#5a5448', '#485185', '#a87a87', '#6e7d94', '#4f3e40'],
  dark: ['#5d89bd', '#bd7175', '#74afb7', '#d8d1c3', '#9ca2dc', '#a87a87', '#79879e', '#cbb6b9'],
};

/** Names for the eight slots, in order. */
export const VLAN_PALETTE_NAMES = [
  'denim',
  'rosewood',
  'spruce',
  'stone',
  'indigo',
  'dusty rose',
  'slate',
  'mauve',
] as const;

export function vlanPalette(mode: PaletteMode): readonly string[] {
  return VLAN_PALETTE[mode];
}

/** Stable palette slot for a VLAN id: numeric ids by value, others by a hash. */
export function vlanSlot(vlanId: string): number {
  const n = Number(vlanId);
  if (Number.isInteger(n) && n >= 0) return n % 8;
  let h = 2166136261;
  for (let i = 0; i < vlanId.length; i++) {
    h ^= vlanId.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h % 8;
}

export function vlanColorFor(vlanId: string, mode: PaletteMode): string {
  return VLAN_PALETTE[mode][vlanSlot(vlanId)];
}

/** Categorical series colours: navy, subtle ink, then the VLAN palette. */
export function seriesPalette(mode: PaletteMode): string[] {
  const t = tokensFor(mode);
  return [t.brand, t.textSubtle, ...VLAN_PALETTE[mode]];
}

/**
 * Heatmap fill ramp, five steps (0, 25, 50, 75, 100 %). Light mode runs
 * from the navy tint to navy; dark mode from the dark navy tint to the pale
 * navy, so "more" always stands out more from the ground. Each step carries
 * text at 4.5:1 or more with inkOn().
 */
export const NAVY_FILL_RAMP: Record<PaletteMode, readonly string[]> = {
  light: ['#e1e8f2', '#bccadd', '#93a8c4', '#3f5c84', '#1f3a5f'],
  dark: ['#1f2d42', '#2c4060', '#4d6890', '#86a0c4', '#a9c1e0'],
};

/** Fill for a share from 0 to 1, rounded to the nearest of the five steps. */
export function navyFillRamp(mode: PaletteMode, share: number): string {
  const steps = NAVY_FILL_RAMP[mode];
  const t = Math.max(0, Math.min(1, Number.isFinite(share) ? share : 0));
  return steps[Math.round(t * (steps.length - 1))];
}

/** Ends of the edge stroke ramp: low still clears 3:1 on the ground. */
export const EDGE_RAMP: Record<PaletteMode, { low: string; high: string }> = {
  light: { low: '#6a82a3', high: '#1f3a5f' },
  dark: { low: '#62799a', high: '#c7d7ec' },
};

/** Stroke colour for a value from 0 to 1 on the navy edge ramp. */
export function edgeRamp(mode: PaletteMode, value: number): string {
  const t = Math.max(0, Math.min(1, Number.isFinite(value) ? value : 0));
  return mix(EDGE_RAMP[mode].low, EDGE_RAMP[mode].high, t);
}

/** Stroke width for a value from 0 to 1: 1.5 px up to 4.5 px. */
export function rampStrokeWidth(value: number): number {
  const t = Math.max(0, Math.min(1, Number.isFinite(value) ? value : 0));
  return Math.round((1.5 + 3 * t) * 10) / 10;
}

/** Text colour for a fill: white or the ink ground, whichever reads better. */
export function inkOn(fill: string): string {
  return contrast('#ffffff', fill) >= contrast('#14181e', fill) ? '#ffffff' : '#14181e';
}

/** Dash patterns that tell line series apart without colour. */
export const SERIES_DASH = ['', '6 3', '2 3', '8 3 2 3', '10 4'] as const;

export interface ChartStyle {
  mode: PaletteMode;
  series: string[];
  /** First series (navy), second series (subtle ink), the one highlight (accent). */
  primary: string;
  secondary: string;
  highlight: string;
  /** Empty or absent values (a zero bar). Decorative, so no contrast floor. */
  muted: string;
  status:{ ok: string; warn: string; down: string; new: string };
  /** Spread on <CartesianGrid />. */
  grid: { stroke: string; strokeDasharray: string; vertical: boolean };
  /** Spread on <XAxis /> and <YAxis />. */
  axis: {
    stroke: string;
    tick: { fill: string; fontSize: number };
    tickLine: { stroke: string };
  };
  /** Spread on <Tooltip />: the theme paper and text (from PR #31). */
  tooltip: {
    contentStyle: Record<string, string | number>;
    itemStyle: { color: string };
    labelStyle: { color: string };
    cursor: { fill: string };
  };
  /** Spread on <Legend />. */
  legend: { wrapperStyle: { color: string; fontSize: string } };
  /** Slice edge on pie charts, so neighbours separate without colour. */
  pieStroke: string;
}

export function chartStyle(theme: Theme): ChartStyle {
  const mode = theme.palette.mode;
  const t = tokensFor(mode);
  const text = { color: theme.palette.text.primary };
  return {
    mode,
    series: seriesPalette(mode),
    primary: t.brand,
    secondary: t.textSubtle,
    highlight: theme.palette.accent?.main ?? t.accent,
    muted: t.diagramLink,
    status: { ok: t.ok, warn: t.warn, down: t.down, new: t.new },
    grid: { stroke: t.borderRow, strokeDasharray: '', vertical: false },
    axis: {
      stroke: t.border,
      tick: { fill: t.textSubtle, fontSize: 12 },
      tickLine: { stroke: t.border },
    },
    tooltip: {
      contentStyle: {
        ...text,
        backgroundColor: theme.palette.background.paper,
        borderColor: theme.palette.divider,
        borderRadius: 8,
      },
      itemStyle: text,
      labelStyle: text,
      cursor: { fill: t.surfaceBand },
    },
    legend: { wrapperStyle: { color: t.textMuted, fontSize: '0.8125rem' } },
    pieStroke: t.surfaceRaised,
  };
}

/** Chart style for the active theme. */
export function useDataviz(): ChartStyle {
  const theme = useTheme();
  return useMemo(() => chartStyle(theme), [theme]);
}
