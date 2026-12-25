// Shared VLAN heatmap utility functions.
//
// Extracted into a separate module so both Topology.tsx and
// VlanHeatmapLegend.tsx can import without triggering the
// react-refresh/only-export-components lint rule.
//
// The fill is the navy ramp from theme/dataviz.ts (five steps), so the
// heatmap follows light and dark mode. The node also shows the dominant
// VLAN id and its share in text, so the fill is never the only cue.

import type { PaletteMode } from '@mui/material';
import { navyFillRamp } from '../theme/dataviz';

/**
 * Maps a density fraction (0..1) to a step on the navy fill ramp.
 * Values outside [0,1] are clamped.
 */
export function densityColor(density: number, mode: PaletteMode = 'light'): string {
  return navyFillRamp(mode, density);
}

/**
 * Deterministic hue (0-359) for a VLAN id string.
 * Uses FNV-1a style hash so the same VLAN always maps to the same
 * hue across nodes and renders.
 */
export function vlanHue(vlanId: string): number {
  let h = 2166136261;
  for (let i = 0; i < vlanId.length; i++) {
    h ^= vlanId.charCodeAt(i);
    h = (h * 16777619) >>> 0;
  }
  return h % 360;
}

/**
 * The VLAN with the most devices on a switch and its share of the switch's
 * devices (0..1). Null when there is no VLAN data.
 */
export function dominantVlan(
  vlanCounts: Record<string, number> | undefined
): { vlan: string; density: number } | null {
  if (!vlanCounts || Object.keys(vlanCounts).length === 0) return null;
  let vlan = '';
  let top = 0;
  let total = 0;
  for (const [id, count] of Object.entries(vlanCounts)) {
    total += count;
    if (count > top) {
      top = count;
      vlan = id;
    }
  }
  if (!vlan) return null;
  return { vlan, density: total > 0 ? top / total : 0 };
}

/**
 * Heatmap fill for a switch: the navy ramp step for the share of its
 * dominant VLAN. Falls back to densityColor(0) when there is no VLAN data.
 */
export function switchHeatmapColor(
  vlanCounts: Record<string, number> | undefined,
  mode: PaletteMode = 'light'
): string {
  const dom = dominantVlan(vlanCounts);
  return densityColor(dom ? dom.density : 0, mode);
}
