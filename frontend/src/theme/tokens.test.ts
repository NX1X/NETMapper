// Every contrast pair from the brand style language (sections 3 and 4),
// measured on the token values the app uses. Each pair must clear its
// threshold (4.5:1 text, 3:1 large text and meaningful marks) and match the
// ratio the style language records, to two decimals.

import { describe, expect, it } from 'vitest';
import { contrast } from './contrast';
import { cssVarName, cssVariables, DARK, LIGHT, type NmTokens } from './tokens';
import {
  ACCENT_MIN_CONTRAST,
  DEFAULT_ACCENT,
  DEFAULT_ACCENT_DARK,
  isUnsetAccent,
  resolveAccent,
} from './accent';

const TEXT = 4.5;
const MARK = 3;

type Pair = [fg: keyof NmTokens | string, bg: keyof NmTokens | string, ratio: number, min: number];

function value(tokens: NmTokens, keyOrHex: string): string {
  return keyOrHex.startsWith('#') ? keyOrHex : tokens[keyOrHex as keyof NmTokens];
}

const SURFACES = ['surface', 'surfaceHeader', 'surfaceRaised', 'surfaceBand'] as const;

function textOnSurfaces(fg: keyof NmTokens, ratios: number[]): Pair[] {
  return SURFACES.map((bg, i) => [fg, bg, ratios[i], TEXT]);
}

const LIGHT_PAIRS: Pair[] = [
  // Text on the four surfaces
  ...textOnSurfaces('text', [13.92, 14.53, 15.04, 13.31]),
  ...textOnSurfaces('textMuted', [6.88, 7.18, 7.43, 6.58]),
  ...textOnSurfaces('textSubtle', [5.28, 5.51, 5.71, 5.05]),
  ...textOnSurfaces('brand', [10.46, 10.92, 11.3, 10.01]),
  ...textOnSurfaces('brandHover', [14.2, 14.83, 15.35, 13.59]),
  ...textOnSurfaces('accentText', [5.52, 5.76, 5.96, 5.28]),
  // Fills and chips
  ['onBrand', 'brand', 11.48, TEXT],
  ['onBrand', 'brandHover', 15.59, TEXT],
  ['onDown', 'down', 7.79, TEXT],
  ['ok', 'okBg', 6.31, TEXT],
  ['warn', 'warnBg', 6.2, TEXT],
  ['down', 'downBg', 6.29, TEXT],
  ['new', 'newBg', 9.31, TEXT],
  ['ok', 'surface', 6.81, TEXT],
  ['ok', 'surfaceRaised', 7.36, TEXT],
  ['warn', 'surface', 6.67, TEXT],
  ['warn', 'surfaceRaised', 7.2, TEXT],
  ['down', 'surface', 7.1, TEXT],
  ['down', 'surfaceRaised', 7.67, TEXT],
  // Non-text marks
  ['accent', 'surface', 3.15, MARK],
  ['accent', 'surfaceHeader', 3.29, MARK],
  ['accent', 'surfaceRaised', 3.41, MARK],
  ['accent', 'surfaceBand', 3.02, MARK],
  ['focus', 'surface', 10.46, MARK],
  ['focus', 'surfaceRaised', 11.3, MARK],
  ['borderStrong', 'surface', 3.51, MARK],
  ['borderStrong', 'surfaceRaised', 3.79, MARK],
  ['diagramNode', 'surface', 3.51, MARK],
  ['diagramNode', 'surfaceRaised', 3.79, MARK],
];

const DARK_PAIRS: Pair[] = [
  ...textOnSurfaces('text', [14.6, 13.88, 13.11, 11.85]),
  ...textOnSurfaces('textMuted', [9.43, 8.96, 8.46, 7.65]),
  ...textOnSurfaces('textSubtle', [7.01, 6.66, 6.29, 5.69]),
  ...textOnSurfaces('brand', [9.66, 9.19, 8.68, 7.84]),
  ...textOnSurfaces('brandHover', [12.18, 11.58, 10.94, 9.89]),
  ...textOnSurfaces('accentText', [7.55, 7.17, 6.78, 6.13]),
  ['onBrand', 'brand', 9.66, TEXT],
  ['onBrand', 'brandHover', 12.18, TEXT],
  ['onDown', 'down', 8.62, TEXT],
  ['ok', 'okBg', 7.51, TEXT],
  ['warn', 'warnBg', 8.29, TEXT],
  ['down', 'downBg', 7.11, TEXT],
  ['new', 'newBg', 7.53, TEXT],
  ['ok', 'surface', 9.92, TEXT],
  ['ok', 'surfaceRaised', 8.91, TEXT],
  ['warn', 'surface', 10.3, TEXT],
  ['warn', 'surfaceRaised', 9.25, TEXT],
  ['down', 'surface', 8.62, TEXT],
  ['down', 'surfaceRaised', 7.74, TEXT],
  ['accent', 'surface', 7.55, MARK],
  ['accent', 'surfaceHeader', 7.17, MARK],
  ['accent', 'surfaceRaised', 6.78, MARK],
  ['accent', 'surfaceBand', 6.13, MARK],
  ['focus', 'surface', 9.66, MARK],
  ['focus', 'surfaceRaised', 8.68, MARK],
  ['borderStrong', 'surface', 4.9, MARK],
  ['borderStrong', 'surfaceRaised', 4.4, MARK],
  ['diagramNode', 'surface', 5.06, MARK],
  ['diagramNode', 'surfaceRaised', 4.54, MARK],
];

describe.each([
  ['light', LIGHT, LIGHT_PAIRS],
  ['dark', DARK, DARK_PAIRS],
] as const)('%s tokens: contrast pairs from the style language', (_mode, tokens, pairs) => {
  it.each(pairs)('%s on %s is %s:1 (needs %s)', (fg, bg, ratio, min) => {
    const measured = contrast(value(tokens, fg), value(tokens, bg));
    expect(measured).toBeGreaterThanOrEqual(min);
    expect(Math.abs(measured - ratio)).toBeLessThan(0.006);
  });
});

describe('token sets', () => {
  it('light and dark define the same keys', () => {
    expect(Object.keys(DARK).sort()).toEqual(Object.keys(LIGHT).sort());
  });

  it('names CSS variables after the kit', () => {
    expect(cssVarName('surfaceRaised')).toBe('--nm-surface-raised');
    expect(cssVarName('diagramLinkStrong')).toBe('--nm-diagram-link-strong');
    expect(cssVariables(LIGHT)['--nm-brand']).toBe('#1f3a5f');
    expect(cssVariables(DARK)['--nm-accent']).toBe('#e29a2f');
  });

  it('keeps the focus ring off the accent', () => {
    expect(LIGHT.focus).not.toBe(LIGHT.accent);
    expect(DARK.focus).not.toBe(DARK.accent);
  });
});

describe('resolveAccent', () => {
  it('gives the brand amber when no accent is set', () => {
    expect(resolveAccent('light')).toEqual({ color: DEFAULT_ACCENT, adjusted: false });
    expect(resolveAccent('dark', null)).toEqual({ color: DEFAULT_ACCENT_DARK, adjusted: false });
    expect(resolveAccent('light', '')).toEqual({ color: '#c77700', adjusted: false });
  });

  it('treats the old saved default blues as not set', () => {
    for (const legacy of ['#1565c0', '#1976d2', '#1565C0']) {
      expect(isUnsetAccent(legacy)).toBe(true);
      expect(resolveAccent('light', legacy).color).toBe('#c77700');
      expect(resolveAccent('dark', legacy).color).toBe('#e29a2f');
    }
  });

  it('treats an invalid value as not set', () => {
    expect(resolveAccent('light', 'red').color).toBe('#c77700');
    expect(resolveAccent('dark', '#12345').color).toBe('#e29a2f');
  });

  it('keeps an admin colour that clears 3:1 as it is', () => {
    // The other canvas accents: teal and violet pass on both grounds.
    expect(resolveAccent('light', '#2f7d6d')).toEqual({ color: '#2f7d6d', adjusted: false });
    expect(resolveAccent('dark', '#2f7d6d')).toEqual({ color: '#2f7d6d', adjusted: false });
    expect(resolveAccent('light', '#6B5CA5')).toEqual({ color: '#6b5ca5', adjusted: false });
    expect(resolveAccent('light', '#f00').color).toBe('#ff0000');
  });

  it('darkens a pale colour in light mode until it reaches 3:1', () => {
    const { color, adjusted } = resolveAccent('light', '#ffd54f');
    expect(adjusted).toBe(true);
    expect(contrast(color, LIGHT.surface)).toBeGreaterThanOrEqual(ACCENT_MIN_CONTRAST);
    // Only as far as needed: one step less would still fail.
    expect(contrast(color, LIGHT.surface)).toBeLessThan(3.2);
  });

  it('lightens a dark colour in dark mode until it reaches 3:1', () => {
    const { color, adjusted } = resolveAccent('dark', '#1f3a5f');
    expect(adjusted).toBe(true);
    expect(contrast(color, DARK.surface)).toBeGreaterThanOrEqual(ACCENT_MIN_CONTRAST);
    expect(contrast(color, DARK.surface)).toBeLessThan(3.3);
  });

  it('handles the extremes', () => {
    expect(contrast(resolveAccent('light', '#ffffff').color, LIGHT.surface)).toBeGreaterThanOrEqual(3);
    expect(contrast(resolveAccent('dark', '#000000').color, DARK.surface)).toBeGreaterThanOrEqual(3);
  });
});
