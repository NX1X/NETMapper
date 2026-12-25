// Unit tests for VlanHeatmapLegend.
//
// Covers:
//   1. Renders 5 buckets (0%, 25%, 50%, 75%, 100%).
//   2. Each bucket has its correct percentage label.
//   3. The legend container is present.
//   4. Custom label prop is respected.
//   5. densityColor(0) returns the low end of the navy ramp (navy tint).
//   6. densityColor(1) returns the high end (navy).

import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { VlanHeatmapLegend } from './VlanHeatmapLegend';
import { densityColor } from '../utils/vlanHeatmapUtils';
import { NAVY_FILL_RAMP } from '../theme/dataviz';

const LOW = NAVY_FILL_RAMP.light[0];
const HIGH = NAVY_FILL_RAMP.light[4];

describe('<VlanHeatmapLegend />', () => {
  it('renders the legend container', () => {
    const { getByTestId } = render(<VlanHeatmapLegend />);
    expect(getByTestId('vlan-heatmap-legend')).toBeTruthy();
  });

  it('renders 5 bucket elements', () => {
    render(<VlanHeatmapLegend />);
    const buckets = [0, 25, 50, 75, 100];
    buckets.forEach((pct) => {
      expect(screen.getByTestId(`legend-bucket-${pct}`)).toBeTruthy();
    });
  });

  it('renders percentage labels for all 5 buckets', () => {
    render(<VlanHeatmapLegend />);
    expect(screen.getByText('0%')).toBeTruthy();
    expect(screen.getByText('25%')).toBeTruthy();
    expect(screen.getByText('50%')).toBeTruthy();
    expect(screen.getByText('75%')).toBeTruthy();
    expect(screen.getByText('100%')).toBeTruthy();
  });

  it('renders default label text "VLAN density"', () => {
    render(<VlanHeatmapLegend />);
    expect(screen.getByText(/VLAN density/i)).toBeTruthy();
  });

  it('respects a custom label prop', () => {
    render(<VlanHeatmapLegend label="Node fill" />);
    expect(screen.getByText(/Node fill/i)).toBeTruthy();
  });
});

describe('densityColor()', () => {
  it('returns the navy tint at density 0', () => {
    expect(densityColor(0)).toBe(LOW);
  });

  it('returns navy at density 1', () => {
    expect(densityColor(1)).toBe(HIGH);
  });

  it('clamps values below 0 to the low colour', () => {
    expect(densityColor(-0.5)).toBe(LOW);
  });

  it('clamps values above 1 to the high colour', () => {
    expect(densityColor(2)).toBe(HIGH);
  });

  it('returns an intermediate colour at density 0.5', () => {
    const mid = densityColor(0.5);
    // Should not be equal to either extreme
    expect(mid).not.toBe(LOW);
    expect(mid).not.toBe(HIGH);
    expect(mid).toMatch(/^#[0-9a-f]{6}$/);
  });

  it('uses the dark ramp in dark mode', () => {
    expect(densityColor(0, 'dark')).toBe(NAVY_FILL_RAMP.dark[0]);
    expect(densityColor(1, 'dark')).toBe(NAVY_FILL_RAMP.dark[4]);
  });
});
