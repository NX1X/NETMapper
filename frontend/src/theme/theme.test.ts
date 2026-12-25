import { describe, expect, it } from 'vitest';
import type { CssVarsPalette } from '@mui/material/styles';
import {
  DEFAULT_DARK_SECONDARY,
  DEFAULT_LIGHT_PRIMARY,
  DEFAULT_LIGHT_SECONDARY,
  getTheme,
  MONO_CLASS,
} from './index';
import { contrast } from './contrast';
import { DARK, FONT, LIGHT } from './tokens';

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

// ---------------------------------------------------------------------------
// Component overrides (theme/components.ts). The style functions are called
// directly with an ownerState, the way MUI calls them.
// ---------------------------------------------------------------------------

type StyleFn = (props: { ownerState: Record<string, unknown>; theme: unknown }) => Record<string, unknown>;

function overrides(mode: 'light' | 'dark' = 'light', accent?: string) {
  const theme = getTheme(mode, accent);
  const c = theme.components ?? {};
  const call = (fn: unknown, ownerState: Record<string, unknown>) =>
    (fn as StyleFn)({ ownerState, theme });
  return { theme, c, call };
}

describe('component overrides', () => {
  it('makes buttons pills without elevation, 40px tall', () => {
    const { c, call } = overrides();
    expect(c.MuiButton?.defaultProps?.disableElevation).toBe(true);
    const root = call(c.MuiButton?.styleOverrides?.root, { variant: 'contained', color: 'primary' });
    expect(root.borderRadius).toBe(999);
    expect(root.minHeight).toBe(40);
    expect(root.textTransform).toBe('none');
    expect(root['@media (pointer: coarse)']).toEqual({ minHeight: 44 });
  });

  it('gives the outlined button the raised fill and the strong edge', () => {
    const { c, call } = overrides();
    const root = call(c.MuiButton?.styleOverrides?.root, { variant: 'outlined', color: 'primary' });
    expect(root.backgroundColor).toBe(LIGHT.surfaceRaised);
    expect(root.borderColor).toBe(LIGHT.borderStrong);
    expect(root.color).toBe(LIGHT.brand);
  });

  it('fills the danger button with the rust and its own text colour', () => {
    for (const [mode, t] of [['light', LIGHT], ['dark', DARK]] as const) {
      const { c, call } = overrides(mode);
      const root = call(c.MuiButton?.styleOverrides?.root, { variant: 'contained', color: 'error' });
      expect(root.backgroundColor).toBe(t.down);
      expect(root.color).toBe(t.onDown);
    }
  });

  it('draws cards flat: outlined, hairline border, no shadow', () => {
    const { c } = overrides();
    expect(c.MuiCard?.defaultProps?.variant).toBe('outlined');
    const root = c.MuiCard?.styleOverrides?.root as Record<string, unknown>;
    expect(root.boxShadow).toBe('none');
    expect(root.borderColor).toBe(LIGHT.border);
    expect(root.borderRadius).toBe(12);
  });

  it('gives raised Paper a border instead of a shadow, but not elevation 0', () => {
    const { c, call } = overrides();
    const raised = call(c.MuiPaper?.styleOverrides?.root, { variant: 'elevation', elevation: 1 });
    expect(raised.border).toBe(`1px solid ${LIGHT.border}`);
    expect(raised.backgroundImage).toBe('none');
    const flat = call(c.MuiPaper?.styleOverrides?.root, { variant: 'elevation', elevation: 0 });
    expect(flat.border).toBeUndefined();
  });

  it('puts the app bar on the header surface with a bottom line', () => {
    const { c } = overrides('dark');
    expect(c.MuiAppBar?.defaultProps?.elevation).toBe(0);
    const root = c.MuiAppBar?.styleOverrides?.root as Record<string, unknown>;
    expect(root.backgroundColor).toBe(DARK.surfaceHeader);
    expect(root.borderBottom).toBe(`1px solid ${DARK.border}`);
    expect(root.boxShadow).toBe('none');
  });

  it('gives floating layers the soft shadow and the border', () => {
    const { c } = overrides();
    for (const paper of [c.MuiMenu?.styleOverrides?.paper, c.MuiDialog?.styleOverrides?.paper]) {
      const p = paper as Record<string, unknown>;
      expect(p.boxShadow).toBe('0 4px 16px rgba(28, 38, 51, 0.08)');
      expect(p.border).toBe(`1px solid ${LIGHT.border}`);
    }
  });

  it('marks the active nav item with navy 600 and a 2px accent bar', () => {
    const { c } = overrides('light', '#2f7d6d');
    const root = c.MuiListItemButton?.styleOverrides?.root as Record<string, Record<string, unknown>>;
    expect(root.minHeight).toBe(44);
    const selected = root['&.Mui-selected'];
    expect(selected.color).toBe(LIGHT.brand);
    expect(selected.boxShadow).toBe('inset 2px 0 0 #2f7d6d');
    expect(selected['& .MuiListItemText-primary']).toEqual({ fontWeight: 600 });
  });

  it('uses the accent for the tab indicator, without uppercase', () => {
    const { c } = overrides('dark');
    const indicator = c.MuiTabs?.styleOverrides?.indicator as Record<string, unknown>;
    expect(indicator.backgroundColor).toBe(DARK.accent);
    expect(indicator.height).toBe(2);
    const tab = c.MuiTab?.styleOverrides?.root as Record<string, unknown>;
    expect(tab.textTransform).toBe('none');
    expect(tab.minHeight).toBe(44);
  });

  it('fills status chips with .light and writes the text in .main', () => {
    for (const [mode, t] of [['light', LIGHT], ['dark', DARK]] as const) {
      const { c, call } = overrides(mode);
      const ok = call(c.MuiChip?.styleOverrides?.root, { color: 'success', variant: 'filled' });
      expect(ok.borderRadius).toBe(999);
      expect([ok.backgroundColor, ok.color]).toEqual([t.okBg, t.ok]);
      const down = call(c.MuiChip?.styleOverrides?.root, { color: 'error', variant: 'filled' });
      expect([down.backgroundColor, down.color]).toEqual([t.downBg, t.down]);
      // The pair is the checked chip pair from the style language.
      expect(contrast(ok.color as string, ok.backgroundColor as string)).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('gives standard alerts the status fill and a 4px left edge', () => {
    const { c, call } = overrides();
    const warn = call(c.MuiAlert?.styleOverrides?.root, { severity: 'warning', variant: 'standard' });
    expect(warn.backgroundColor).toBe(LIGHT.warnBg);
    expect(warn.borderLeft).toBe(`4px solid ${LIGHT.warn}`);
    expect(warn.color).toBe(LIGHT.text);
  });

  it('outlines inputs in the strong edge and focuses them in 2px navy', () => {
    const { c } = overrides();
    const root = c.MuiOutlinedInput?.styleOverrides?.root as Record<string, Record<string, unknown>>;
    expect(root.borderRadius).toBe(8);
    expect(root['& .MuiOutlinedInput-notchedOutline']).toEqual({ borderColor: LIGHT.borderStrong });
    expect(root['&.Mui-focused .MuiOutlinedInput-notchedOutline']).toEqual({
      borderColor: LIGHT.brand,
      borderWidth: 2,
    });
  });

  it('bands table and grid headers and uses row lines', () => {
    const { theme, c } = overrides();
    const head = c.MuiTableHead?.styleOverrides?.root as Record<string, Record<string, unknown>>;
    expect(head['& .MuiTableCell-head'].backgroundColor).toBe(LIGHT.surfaceBand);
    const grid = c.MuiDataGrid?.styleOverrides?.root as Record<string, unknown>;
    expect(grid['--DataGrid-rowBorderColor']).toBe(LIGHT.borderRow);
    // The DataGrid augmentation types palette.DataGrid on CssVarsPalette only.
    expect((theme.palette as Partial<Pick<CssVarsPalette, 'DataGrid'>>).DataGrid?.headerBg).toBe(LIGHT.surfaceBand);
    const selected = grid['& .MuiDataGrid-row.Mui-selected, & .MuiDataGrid-row.Mui-selected:hover'] as Record<string, unknown>;
    expect(selected.backgroundColor).toBe(LIGHT.newBg);
    expect(selected.boxShadow).toBe(`inset 2px 0 0 ${LIGHT.brand}`);
  });

  it('has one 2px focus ring that never uses the accent', () => {
    for (const [mode, t] of [['light', LIGHT], ['dark', DARK]] as const) {
      const { theme, c } = overrides(mode, '#2f7d6d');
      const base = c.MuiCssBaseline?.styleOverrides as Record<string, Record<string, unknown>>;
      expect(base['*:focus-visible']).toEqual({ outline: `2px solid ${t.focus}`, outlineOffset: '2px' });
      expect(base['*:focus-visible'].outline).not.toContain('#2f7d6d');
      expect((theme.focusVisible || {}).outlineColor).toBe(t.focus);
    }
  });

  it('sets monospace for code and a tabular class in the baseline', () => {
    const { c } = overrides();
    const base = c.MuiCssBaseline?.styleOverrides as Record<string, Record<string, unknown>>;
    expect(base['code, kbd, pre, samp'].fontFamily).toMatch(/^"IBM Plex Mono"/);
    expect(base['.tabular']).toEqual({ fontVariantNumeric: 'tabular-nums' });
  });

  it('has a mono class for data cells, in IBM Plex Mono without ligatures', () => {
    const { c } = overrides();
    const base = c.MuiCssBaseline?.styleOverrides as Record<string, Record<string, unknown>>;
    expect(MONO_CLASS).toBe('nm-mono');
    expect(base[`.${MONO_CLASS}`]).toEqual({
      fontFamily: FONT.mono,
      fontVariantLigatures: 'none',
      fontVariantNumeric: 'tabular-nums',
    });
  });
});
