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
import { densityColor, dominantVlan, vlanHue, switchHeatmapColor } from '../utils/vlanHeatmapUtils';
import { NAVY_FILL_RAMP } from '../theme/dataviz';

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
    // For undefined/empty it falls back to densityColor(0), the navy tint.
    expect(switchHeatmapColor(undefined)).toBe(densityColor(0));
    expect(switchHeatmapColor(undefined)).toBe(NAVY_FILL_RAMP.light[0]);
  });

  it('returns the 0-density colour when vlan_device_counts is empty', () => {
    expect(switchHeatmapColor({})).toBe(NAVY_FILL_RAMP.light[0]);
  });

  it('returns a navy ramp step when vlan_device_counts is non-empty', () => {
    // VLAN 100 holds 10 of 15 devices (67 %): the 75 % step.
    const color = switchHeatmapColor({ '100': 10, '200': 5 });
    expect(NAVY_FILL_RAMP.light).toContain(color);
    expect(color).toBe(NAVY_FILL_RAMP.light[3]);
  });

  it('dominant VLAN is used - single VLAN gives the full navy step', () => {
    // 20 devices, dominant is VLAN 100 (density 1.0).
    expect(switchHeatmapColor({ '100': 20 })).toBe(NAVY_FILL_RAMP.light[4]);
  });

  it('follows dark mode', () => {
    expect(switchHeatmapColor({ '100': 20 }, 'dark')).toBe(NAVY_FILL_RAMP.dark[4]);
    expect(switchHeatmapColor(undefined, 'dark')).toBe(NAVY_FILL_RAMP.dark[0]);
  });

  it('does not throw for a large number of VLANs', () => {
    const counts: Record<string, number> = {};
    for (let i = 1; i <= 50; i++) counts[String(i)] = i;
    expect(() => switchHeatmapColor(counts)).not.toThrow();
  });
});

describe('dominantVlan()', () => {
  it('returns the VLAN with the most devices and its share', () => {
    expect(dominantVlan({ '10': 3, '20': 1 })).toEqual({ vlan: '10', density: 0.75 });
  });

  it('returns null without VLAN data', () => {
    expect(dominantVlan(undefined)).toBeNull();
    expect(dominantVlan({})).toBeNull();
  });
});
