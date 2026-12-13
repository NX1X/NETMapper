import { describe, expect, it } from 'vitest';
import { DEFAULT_DARK_SECONDARY, DEFAULT_LIGHT_SECONDARY, getTheme } from './index';

// WCAG 2.x relative luminance and contrast ratio.
function luminance(hex: string): number {
  const h = hex.replace('#', '');
  const channels = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255);
  const [r, g, b] = channels.map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

describe('theme secondary colour (brand blue)', () => {
  it('uses the deeper brand blue in light mode', () => {
    const theme = getTheme('light');
    expect(theme.palette.secondary.main).toBe('#0d4f9e');
    expect(theme.palette.secondary.main).toBe(DEFAULT_LIGHT_SECONDARY);
    expect(theme.palette.secondary.contrastText).toBe('#ffffff');
  });

  it('uses the pale brand blue in dark mode', () => {
    const theme = getTheme('dark');
    expect(theme.palette.secondary.main).toBe('#bbdefb');
    expect(theme.palette.secondary.main).toBe(DEFAULT_DARK_SECONDARY);
  });

  it('no longer uses the MUI default crimson or pink', () => {
    for (const mode of ['light', 'dark'] as const) {
      const main = getTheme(mode).palette.secondary.main.toLowerCase();
      expect(main).not.toBe('#dc004e');
      expect(main).not.toBe('#f48fb1');
    }
  });

  it('clears WCAG AAA for the text pairs it is used with', () => {
    expect(contrast('#ffffff', DEFAULT_LIGHT_SECONDARY)).toBeGreaterThanOrEqual(7);
    expect(contrast(DEFAULT_LIGHT_SECONDARY, '#f5f5f5')).toBeGreaterThanOrEqual(7);
    expect(contrast(DEFAULT_DARK_SECONDARY, '#121212')).toBeGreaterThanOrEqual(7);
    expect(contrast(DEFAULT_DARK_SECONDARY, '#1e1e1e')).toBeGreaterThanOrEqual(7);
  });
});
