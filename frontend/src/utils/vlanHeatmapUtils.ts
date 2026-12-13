// Shared VLAN heatmap utility functions.
//
// Extracted into a separate module so both Topology.tsx and
// VlanHeatmapLegend.tsx can import without triggering the
// react-refresh/only-export-components lint rule.

// Colour ramp: 0% density -> light grey (#e0e0e0), 100% -> primary blue (#1565c0).
const LOW_COLOR = '#e0e0e0';
const HIGH_COLOR = '#1565c0';

function lerpColor(a: string, b: string, t: number): string {
  const parse = (hex: string) => [
    parseInt(hex.slice(1, 3), 16),
    parseInt(hex.slice(3, 5), 16),
    parseInt(hex.slice(5, 7), 16),
  ];
  const [ar, ag, ab] = parse(a);
  const [br, bg, bb] = parse(b);
  const r = Math.round(ar + (br - ar) * t);
  const g = Math.round(ag + (bg - ag) * t);
  const bl = Math.round(ab + (bb - ab) * t);
  return `#${r.toString(16).padStart(2, '0')}${g.toString(16).padStart(2, '0')}${bl.toString(16).padStart(2, '0')}`;
}

/**
 * Maps a density fraction (0..1) to a colour on the grey -> primary-blue ramp.
 * Values outside [0,1] are clamped.
 */
export function densityColor(density: number): string {
  const t = Math.max(0, Math.min(1, density));
  return lerpColor(LOW_COLOR, HIGH_COLOR, t);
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
 * Given a switch's vlan_device_counts, compute the dominant VLAN (highest
 * count) and return the heatmap shading colour (HSL, keyed by VLAN hue).
 * Falls back to densityColor(0) (#e0e0e0) when no VLAN data is available.
 */
export function switchHeatmapColor(
  vlanCounts: Record<string, number> | undefined
): string {
  if (!vlanCounts || Object.keys(vlanCounts).length === 0) {
    return densityColor(0);
  }
  let dominantVlan = '';
  let dominantCount = 0;
  let total = 0;
  for (const [vlan, count] of Object.entries(vlanCounts)) {
    total += count;
    if (count > dominantCount) {
      dominantCount = count;
      dominantVlan = vlan;
    }
  }
  const density = total > 0 ? dominantCount / total : 0;
  const hue = vlanHue(dominantVlan);
  return `hsl(${hue}, ${Math.round(density * 80)}%, ${Math.round(75 - density * 35)}%)`;
}
