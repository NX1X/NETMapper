// Material-UI theme: the Field Notebook look.
//
// Token values come from theme/tokens.ts (the brand kit's style language,
// the same values the website uses). This file maps them onto the MUI
// palette, typography, shape and shadows.

export { Z_INDEX } from './zIndex';
export {
  DEFAULT_ACCENT,
  DEFAULT_ACCENT_DARK,
  isUnsetAccent,
  resolveAccent,
  type ResolvedAccent,
} from './accent';
export {
  DARK,
  FONT,
  LIGHT,
  MONO_CLASS,
  RADIUS,
  SOFT_SHADOW,
  tokensFor,
  type NmTokens,
} from './tokens';

import { createTheme, type PaletteMode, type Shadows } from '@mui/material';
import { resolveAccent } from './accent';
import { contrast, mix } from './contrast';
import { componentOverrides } from './components';
import { DEFAULT_DENSITY, withDensity, type Density } from './density';
import { FONT, RADIUS, SOFT_SHADOW, tokensFor } from './tokens';

// Navy. The admin accent no longer replaces it.
export const DEFAULT_LIGHT_PRIMARY = '#1f3a5f';
export const DEFAULT_DARK_PRIMARY = '#a9c1e0';

// Secondary is the deeper navy (kit token --nm-brand-hover), not the MUI
// default crimson or pink. White on #0f2440 is 15.59:1; #0f2440 on the
// ground #f7f4ee is 14.20:1. Dark: #c7d7ec on #14181e is 12.18:1.
export const DEFAULT_LIGHT_SECONDARY = '#0f2440';
export const DEFAULT_DARK_SECONDARY = '#c7d7ec';

// Shadows: none, except the levels MUI uses for floating layers (Snackbar 6,
// Menu, Popover and Select 8, Dialog 24), which get the one soft shadow.
const FLOATING_ELEVATIONS = new Set([6, 8, 24]);

function shadowsFor(mode: PaletteMode): Shadows {
  return Array.from({ length: 25 }, (_, i) =>
    FLOATING_ELEVATIONS.has(i) ? SOFT_SHADOW[mode] : 'none',
  ) as Shadows;
}

// Text colour for a fill: whichever of the two inks reads better on it.
function inkOn(fill: string): string {
  return contrast('#ffffff', fill) >= contrast('#14181e', fill) ? '#ffffff' : '#14181e';
}

// accentColor is the admin's stored accent (Settings > Organization). It now
// sets palette.accent only; navy stays the primary colour. A legacy blue or
// an empty value gives the brand amber; a colour below 3:1 on the ground is
// adjusted (see accent.ts).
// options.density is the user's table density (theme/density.ts);
// options.coarsePointer is true on touch screens.
export const getTheme = (
  mode: PaletteMode,
  accentColor?: string,
  options: { density?: Density; coarsePointer?: boolean } = {},
) => {
  const t = tokensFor(mode);
  const accent = resolveAccent(mode, accentColor).color;
  const nm = {
    ...t,
    accent,
    mode,
    radius: RADIUS,
    font: FONT,
    softShadow: SOFT_SHADOW[mode],
  };

  return createTheme({
    nm,
    palette: {
      mode,
      primary: {
        main: t.brand,
        dark: t.brandHover,
        contrastText: t.onBrand,
      },
      secondary: {
        main: mode === 'dark' ? DEFAULT_DARK_SECONDARY : DEFAULT_LIGHT_SECONDARY,
        contrastText: t.onBrand,
      },
      accent: {
        main: accent,
        light: mix(accent, '#ffffff', 0.3),
        dark: mix(accent, '#000000', 0.3),
        contrastText: inkOn(accent),
      },
      background: {
        default: t.surface,
        paper: t.surfaceRaised,
      },
      text: {
        primary: t.text,
        secondary: t.textMuted,
      },
      divider: t.border,
      // `light` is the chip fill and `main` the chip text, so a status
      // chip can use light as background and main as foreground.
      success: { main: t.ok, light: t.okBg, contrastText: t.onDown },
      warning: { main: t.warn, light: t.warnBg, contrastText: t.onDown },
      error: { main: t.down, light: t.downBg, contrastText: t.onDown },
      info: { main: t.new, light: t.newBg, contrastText: t.onBrand },
      // DataGrid surfaces: raised body, header band.
      DataGrid: {
        bg: t.surfaceRaised,
        headerBg: t.surfaceBand,
        pinnedBg: t.surfaceRaised,
      },
    },
    typography: {
      fontFamily: FONT.sans,
      fontSize: 14,
      h1: { fontFamily: FONT.sans, fontSize: '2.25rem', fontWeight: 600, lineHeight: 1.2 },
      h2: { fontFamily: FONT.sans, fontSize: '1.875rem', fontWeight: 600, lineHeight: 1.25 },
      h3: { fontFamily: FONT.sans, fontSize: '1.5rem', fontWeight: 600, lineHeight: 1.3 },
      // Page titles: Source Serif 4 600, 30px, in navy.
      h4: {
        fontFamily: FONT.serif,
        fontSize: '1.875rem',
        fontWeight: 600,
        lineHeight: 1.2,
        letterSpacing: 0,
        color: t.brand,
      },
      // Section and card headings: Source Sans 3 600.
      h5: { fontFamily: FONT.sans, fontSize: '1.125rem', fontWeight: 600, lineHeight: 1.35 },
      h6: { fontFamily: FONT.sans, fontSize: '1rem', fontWeight: 600, lineHeight: 1.35 },
      subtitle1: { fontSize: '0.9375rem', fontWeight: 600, lineHeight: 1.4 },
      subtitle2: { fontSize: '0.8125rem', fontWeight: 600, lineHeight: 1.3 },
      body1: { fontSize: '0.9375rem', lineHeight: 1.5 },
      body2: { fontSize: '0.875rem', lineHeight: 1.4 },
      caption: { fontSize: '0.8125rem', lineHeight: 1.4 },
      // Labels and table headers: 13px 600, no uppercase.
      overline: {
        fontSize: '0.8125rem',
        fontWeight: 600,
        lineHeight: 1.3,
        letterSpacing: 0,
        textTransform: 'none',
      },
      button: { fontSize: '0.875rem', fontWeight: 600, textTransform: 'none' },
      kpi: {
        fontFamily: FONT.serif,
        fontSize: '2rem',
        fontWeight: 600,
        lineHeight: 1.1,
        fontVariantNumeric: 'tabular-nums',
      },
      mono: {
        fontFamily: FONT.mono,
        fontSize: '0.8125rem',
        fontWeight: 400,
        lineHeight: 1.4,
        fontVariantLigatures: 'none',
        fontVariantNumeric: 'tabular-nums',
      },
    },
    shape: {
      borderRadius: RADIUS.card,
    },
    shadows: shadowsFor(mode),
    // MUI's keyboard focus ring on the Mui-focusVisible state (controls
    // whose real input is hidden, such as Checkbox and Switch). Same ring
    // as the global :focus-visible rule: 2px, offset 2px, never the accent.
    focusVisible: {
      outlineColor: t.focus,
      outlineWidth: 2,
      outlineOffset: 2,
    },
    components: withDensity(
      componentOverrides(nm, mode),
      options.density ?? DEFAULT_DENSITY,
      options.coarsePointer ?? false,
    ),
  });
};
