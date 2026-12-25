// Palette checks for theme/dataviz.ts.
//
// - The eight VLAN colours clear 3:1 (WCAG 1.4.11, non-text) against the
//   page ground and the raised surface, in light and in dark mode.
// - No VLAN colour is a status hue or the accent.
// - Colour-blind check: with simulated deuteranopia, protanopia and
//   tritanopia (Machado 2009, full severity) every pair of chart colours
//   (navy, subtle ink, the eight VLAN colours) stays apart by CIEDE2000.
// - Heatmap fill steps carry text at 4.5:1; edge ramp ends clear 3:1.

import { describe, expect, it } from 'vitest';
import { contrast } from './contrast';
import { DARK, LIGHT } from './tokens';
import { deltaE2000, hueChroma, minPairDistance, simulate, VISION_KINDS } from './colorVision';
import {
  EDGE_RAMP,
  NAVY_FILL_RAMP,
  VLAN_PALETTE,
  VLAN_PALETTE_NAMES,
  chartStyle,
  edgeRamp,
  inkOn,
  navyFillRamp,
  seriesPalette,
  vlanColorFor,
  vlanSlot,
} from './dataviz';
import { getTheme } from './index';

const MODES = [
  ['light', LIGHT],
  ['dark', DARK],
] as const;

// Smallest CIEDE2000 distance allowed between two chart colours, for each
// kind of colour vision. 7 is a clear difference side by side; the eight
// colours plus navy and the subtle ink cannot all sit further apart within
// the 3:1 band once tritanopia is simulated.
const MIN_DISTANCE = 7;

describe('VLAN palette', () => {
  it('has eight colours per mode, with a name for each slot', () => {
    expect(VLAN_PALETTE.light).toHaveLength(8);
    expect(VLAN_PALETTE.dark).toHaveLength(8);
    expect(VLAN_PALETTE_NAMES).toHaveLength(8);
    expect(new Set(VLAN_PALETTE.light).size).toBe(8);
    expect(new Set(VLAN_PALETTE.dark).size).toBe(8);
  });

  for (const [mode, t] of MODES) {
    it(`${mode}: every colour clears 3:1 on the ground and on the raised surface`, () => {
      for (const c of VLAN_PALETTE[mode]) {
        expect(contrast(c, t.surface), `${c} on ${t.surface}`).toBeGreaterThanOrEqual(3);
        expect(contrast(c, t.surfaceRaised), `${c} on ${t.surfaceRaised}`).toBeGreaterThanOrEqual(3);
      }
    });

    it(`${mode}: no colour is a status hue or the accent`, () => {
      for (const c of VLAN_PALETTE[mode]) {
        const { hue, chroma } = hueChroma(c);
        // Green, ochre, rust and amber sit between 20 and 165 degrees.
        if (chroma > 12) expect(hue < 20 || hue > 165, `${c} hue ${hue.toFixed(0)}`).toBe(true);
        for (const s of [t.ok, t.warn, t.down, t.accent]) {
          expect(deltaE2000(c, s), `${c} vs ${s}`).toBeGreaterThanOrEqual(12);
        }
      }
    });

    for (const kind of VISION_KINDS) {
      it(`${mode}: chart colours stay apart with ${kind}`, () => {
        const { distance, pair } = minPairDistance(seriesPalette(mode), kind);
        expect(distance, `${pair.join(' vs ')} (${kind})`).toBeGreaterThanOrEqual(MIN_DISTANCE);
      });
    }
  }

  it('simulation changes a red-green pair as expected (sanity check)', () => {
    // A pure red and a green that differ hugely in normal vision come much
    // closer for a deuteranope.
    const normal = deltaE2000('#d62728', '#2ca02c');
    const deut = deltaE2000(simulate('#d62728', 'deuteranopia'), simulate('#2ca02c', 'deuteranopia'));
    expect(deut).toBeLessThan(normal / 2);
  });

  it('gives a VLAN id the same slot every time', () => {
    expect(vlanSlot('10')).toBe(2);
    expect(vlanSlot('18')).toBe(2);
    expect(vlanSlot('mgmt')).toBe(vlanSlot('mgmt'));
    expect(vlanColorFor('10', 'light')).toBe(VLAN_PALETTE.light[2]);
    expect(vlanColorFor('10', 'dark')).toBe(VLAN_PALETTE.dark[2]);
  });
});

describe('series palette', () => {
  it('starts with navy, then the subtle ink, then the VLAN colours', () => {
    expect(seriesPalette('light').slice(0, 2)).toEqual([LIGHT.brand, LIGHT.textSubtle]);
    expect(seriesPalette('dark').slice(0, 2)).toEqual([DARK.brand, DARK.textSubtle]);
    expect(seriesPalette('light').slice(2)).toEqual([...VLAN_PALETTE.light]);
  });
});

describe('heatmap ramps', () => {
  for (const [mode, t] of MODES) {
    it(`${mode}: every navy fill step carries text at 4.5:1`, () => {
      for (const step of NAVY_FILL_RAMP[mode]) {
        expect(contrast(inkOn(step), step), step).toBeGreaterThanOrEqual(4.5);
      }
    });

    it(`${mode}: the fill ramp rounds a share to the nearest of five steps`, () => {
      expect(navyFillRamp(mode, 0)).toBe(NAVY_FILL_RAMP[mode][0]);
      expect(navyFillRamp(mode, 0.6)).toBe(NAVY_FILL_RAMP[mode][2]);
      expect(navyFillRamp(mode, 1)).toBe(NAVY_FILL_RAMP[mode][4]);
    });

    it(`${mode}: the edge ramp clears 3:1 on the ground from end to end`, () => {
      for (const v of [0, 0.25, 0.5, 0.75, 1]) {
        const c = edgeRamp(mode, v);
        expect(contrast(c, t.surface), `${c} at ${v}`).toBeGreaterThanOrEqual(3);
        expect(contrast(c, t.surfaceRaised), `${c} at ${v}`).toBeGreaterThanOrEqual(3);
      }
      expect(edgeRamp(mode, 0)).toBe(EDGE_RAMP[mode].low);
      expect(edgeRamp(mode, 1)).toBe(EDGE_RAMP[mode].high);
    });
  }
});

describe('chartStyle', () => {
  for (const mode of ['light', 'dark'] as const) {
    it(`${mode}: takes grid, axis and tooltip colours from the tokens`, () => {
      const t = mode === 'dark' ? DARK : LIGHT;
      const s = chartStyle(getTheme(mode));
      expect(s.primary).toBe(t.brand);
      expect(s.secondary).toBe(t.textSubtle);
      expect(s.grid.stroke).toBe(t.borderRow);
      expect(s.axis.tick.fill).toBe(t.textSubtle);
      expect(s.tooltip.contentStyle.backgroundColor).toBe(t.surfaceRaised);
      expect(s.tooltip.itemStyle.color).toBe(t.text);
      // Axis tick text clears 4.5:1 on the card it sits on.
      expect(contrast(s.axis.tick.fill, t.surfaceRaised)).toBeGreaterThanOrEqual(4.5);
      expect(s.status).toEqual({ ok: t.ok, warn: t.warn, down: t.down, new: t.new });
    });
  }
});
