// Topology VLAN heatmap helper tests.
//
// ReactFlow requires canvas APIs that jsdom cannot provide, so we cannot
// render the full Topology component. Instead we test the two pure helper
// functions exported from Topology.tsx:
//   - vlanHue(vlanId): deterministic hue 0-359 from a VLAN id string.
//   - switchHeatmapColor(vlanCounts): expected colour shape for a switch.
//
// A separate integration-style render test verifies the VLAN heatmap
// toggle state is reachable via the exported helpers.

import { describe, expect, it } from 'vitest';
import { vlanHue, switchHeatmapColor } from '../utils/vlanHeatmapUtils';

describe('vlanHue()', () => {
  it('returns a number between 0 and 359', () => {
    const h = vlanHue('100');
    expect(h).toBeGreaterThanOrEqual(0);
    expect(h).toBeLessThan(360);
  });

  it('is deterministic - same input always produces same output', () => {
    const h1 = vlanHue('42');
    const h2 = vlanHue('42');
    expect(h1).toBe(h2);
  });

  it('produces different hues for different VLAN ids', () => {
    const h1 = vlanHue('10');
    const h2 = vlanHue('20');
    // Different VLANs should (with overwhelmingly high probability) hash differently.
    // This is a non-deterministic assertion but FNV hash has very low collision rate.
    expect(h1).not.toBe(h2);
  });

  it('handles empty string without throwing', () => {
    expect(() => vlanHue('')).not.toThrow();
  });
});

describe('switchHeatmapColor()', () => {
  it('returns the 0-density colour when vlan_device_counts is undefined', () => {
    const color = switchHeatmapColor(undefined);
    // densityColor(0) = '#e0e0e0' - but our function returns hsl() for non-empty.
    // For undefined/empty it falls back to densityColor(0).
    expect(color).toBe('#e0e0e0');
  });

  it('returns the 0-density colour when vlan_device_counts is empty', () => {
    const color = switchHeatmapColor({});
    expect(color).toBe('#e0e0e0');
  });

  it('returns an hsl() string when vlan_device_counts is non-empty', () => {
    const color = switchHeatmapColor({ '100': 10, '200': 5 });
    expect(color).toMatch(/^hsl\(\d+,\s*\d+%,\s*\d+%\)$/);
  });

  it('dominant VLAN is used - single VLAN produces a non-grey colour', () => {
    const color = switchHeatmapColor({ '100': 20 });
    // 20 devices, dominant is VLAN 100 (density 1.0).
    // At density 1.0, saturation is 80% (not 0%), so it should not be grey.
    expect(color).not.toBe('#e0e0e0');
  });

  it('does not throw for a large number of VLANs', () => {
    const counts: Record<string, number> = {};
    for (let i = 1; i <= 50; i++) counts[String(i)] = i;
    expect(() => switchHeatmapColor(counts)).not.toThrow();
  });
});
