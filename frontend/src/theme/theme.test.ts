import { describe, expect, it } from 'vitest';
import {
  DEFAULT_DARK_SECONDARY,
  DEFAULT_LIGHT_PRIMARY,
  DEFAULT_LIGHT_SECONDARY,
  getTheme,
} from './index';
import { contrast } from './contrast';
import { DARK, LIGHT } from './tokens';

describe('theme secondary colour (deeper navy)', () => {
  it('uses the deeper navy in light mode', () => {
    const theme = getTheme('light');
    expect(theme.palette.secondary.main).toBe('#0f2440');
    expect(theme.palette.secondary.main).toBe(DEFAULT_LIGHT_SECONDARY);
    expect(theme.palette.secondary.contrastText).toBe('#ffffff');
  });

  it('uses the pale navy in dark mode', () => {
    const theme = getTheme('dark');
    expect(theme.palette.secondary.main).toBe('#c7d7ec');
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
    expect(contrast(DEFAULT_LIGHT_SECONDARY, '#f7f4ee')).toBeGreaterThanOrEqual(7);
    expect(contrast(DEFAULT_DARK_SECONDARY, '#14181e')).toBeGreaterThanOrEqual(7);
    expect(contrast(DEFAULT_DARK_SECONDARY, '#1c222b')).toBeGreaterThanOrEqual(7);
  });
});

describe('theme palette (Field Notebook)', () => {
  it('maps the light tokens onto the MUI palette', () => {
    const p = getTheme('light').palette;
    expect(p.primary.main).toBe('#1f3a5f');
    expect(p.primary.main).toBe(DEFAULT_LIGHT_PRIMARY);
    expect(p.primary.dark).toBe('#0f2440');
    expect(p.primary.contrastText).toBe('#ffffff');
    expect(p.background.default).toBe('#f7f4ee');
    expect(p.background.paper).toBe('#fffdf9');
    expect(p.text.primary).toBe('#1c2633');
    expect(p.text.secondary).toBe('#4a5566');
    expect(p.divider).toBe('#e2dccf');
  });

  it('maps the dark tokens onto the MUI palette', () => {
    const p = getTheme('dark').palette;
    expect(p.primary.main).toBe('#a9c1e0');
    expect(p.primary.contrastText).toBe('#14181e');
    expect(p.background.default).toBe('#14181e');
    expect(p.background.paper).toBe('#1c222b');
    expect(p.text.primary).toBe('#eee8dc');
    expect(p.divider).toBe('#323a46');
  });

  it('sets status main to the chip text and light to the chip fill', () => {
    for (const [mode, t] of [['light', LIGHT], ['dark', DARK]] as const) {
      const p = getTheme(mode).palette;
      expect([p.success.main, p.success.light]).toEqual([t.ok, t.okBg]);
      expect([p.warning.main, p.warning.light]).toEqual([t.warn, t.warnBg]);
      expect([p.error.main, p.error.light]).toEqual([t.down, t.downBg]);
      expect([p.info.main, p.info.light]).toEqual([t.new, t.newBg]);
      expect(p.error.contrastText).toBe(t.onDown);
    }
  });

  it('exposes the raw tokens of the active mode as theme.nm', () => {
    expect(getTheme('light').nm.surfaceBand).toBe('#f3efe6');
    expect(getTheme('dark').nm.surfaceBand).toBe('#232a34');
    expect(getTheme('dark').nm.mode).toBe('dark');
  });
});

describe('admin accent', () => {
  it('does not replace the navy primary colour', () => {
    expect(getTheme('light', '#ff0000').palette.primary.main).toBe('#1f3a5f');
    expect(getTheme('dark', '#ff0000').palette.primary.main).toBe('#a9c1e0');
  });

  it('sets palette.accent and theme.nm.accent to the admin colour', () => {
    const theme = getTheme('light', '#2f7d6d');
    expect(theme.palette.accent.main).toBe('#2f7d6d');
    expect(theme.nm.accent).toBe('#2f7d6d');
  });

  it('defaults to the brand amber in each mode', () => {
    expect(getTheme('light').palette.accent.main).toBe('#c77700');
    expect(getTheme('dark').palette.accent.main).toBe('#e29a2f');
  });

  it('treats a stored #1565c0 as not set', () => {
    expect(getTheme('light', '#1565c0').palette.accent.main).toBe('#c77700');
    expect(getTheme('dark', '#1565c0').palette.accent.main).toBe('#e29a2f');
  });

  it('adjusts an admin colour below 3:1 until it reaches 3:1', () => {
    const light = getTheme('light', '#ffe082').palette.accent.main;
    expect(light).not.toBe('#ffe082');
    expect(contrast(light, LIGHT.surface)).toBeGreaterThanOrEqual(3);
    const dark = getTheme('dark', '#202020').palette.accent.main;
    expect(contrast(dark, DARK.surface)).toBeGreaterThanOrEqual(3);
  });

  it('writes --nm-accent with the resolved accent', () => {
    const baseline = getTheme('light', '#2f7d6d').components?.MuiCssBaseline?.styleOverrides as
      | Record<string, Record<string, string>>
      | undefined;
    expect(baseline?.[':root']?.['--nm-accent']).toBe('#2f7d6d');
    expect(baseline?.[':root']?.['--nm-focus']).toBe('#1f3a5f');
    // Only colour tokens become variables, as plain strings.
    expect(baseline?.[':root']?.['--nm-mode']).toBeUndefined();
    expect(baseline?.[':root']?.['--nm-radius']).toBeUndefined();
    for (const [name, value] of Object.entries(baseline?.[':root'] ?? {})) {
      if (name.startsWith('--nm-')) expect(value, name).toMatch(/^#[0-9a-f]{6}$/);
    }
  });
});

describe('typography and shape', () => {
  it('uses Source Sans 3 for the body and Source Serif 4 for page titles', () => {
    const t = getTheme('light').typography;
    expect(t.fontFamily).toMatch(/^"Source Sans 3"/);
    expect(t.h4.fontFamily).toMatch(/^"Source Serif 4"/);
    expect(t.h4.fontSize).toBe('1.875rem');
    expect(t.h4.fontWeight).toBe(600);
    expect(t.h4.color).toBe('#1f3a5f');
    expect(getTheme('dark').typography.h4.color).toBe('#a9c1e0');
    expect(t.h5.fontFamily).toMatch(/^"Source Sans 3"/);
  });

  it('has the kpi and mono variants', () => {
    const t = getTheme('light').typography;
    expect(t.kpi.fontFamily).toMatch(/^"Source Serif 4"/);
    expect(t.kpi.fontSize).toBe('2rem');
    expect(t.kpi.fontVariantNumeric).toBe('tabular-nums');
    expect(t.mono.fontFamily).toMatch(/^"IBM Plex Mono"/);
    expect(t.mono.fontVariantLigatures).toBe('none');
  });

  it('never upper-cases buttons or overlines', () => {
    const t = getTheme('light').typography;
    expect(t.button.textTransform).toBe('none');
    expect(t.overline.textTransform).toBe('none');
  });

  it('uses a 12px radius and no shadow except on floating layers', () => {
    const theme = getTheme('light');
    expect(theme.shape.borderRadius).toBe(12);
    expect(theme.shadows[0]).toBe('none');
    expect(theme.shadows[1]).toBe('none');
    expect(theme.shadows[4]).toBe('none');
    expect(theme.shadows[8]).toBe('0 4px 16px rgba(28, 38, 51, 0.08)');
    expect(theme.shadows[24]).toBe('0 4px 16px rgba(28, 38, 51, 0.08)');
  });
});
