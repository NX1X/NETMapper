// Colours and card style of the sign-in screens (Login, Forgot password,
// Reset password).
//
// The card is outlined (hairline border, no shadow). Its hero is navy with
// white text in light mode and the table band with body text in dark mode,
// because navy is too dark to read on the ink-night ground.
//
// The values come from theme/tokens.ts through the active palette mode, not
// from theme.nm, so the screens also render under a plain MUI theme (tests).
//
// Contrast (kit/style-language.md and theme/tokens.test.ts):
// - light: #ffffff on #1f3a5f 11.48:1, #e1e8f2 on #1f3a5f 9.31:1,
//   sweep #c77700 on #1f3a5f 3.32:1 (non-text).
// - dark: #eee8dc on #232a34 11.85:1, #c2bcb0 on #232a34 7.65:1,
//   mark #a9c1e0 on #232a34 7.84:1, sweep #e29a2f on #232a34 6.13:1.

import type { Theme } from '@mui/material';
import { LIGHT, RADIUS, tokensFor } from '../theme/tokens';

export interface SignInHeroColors {
  /** Hero background. */
  bg: string;
  /** Hero title and body text. */
  text: string;
  /** Secondary text and icons in the hero. */
  muted: string;
  /** Rings and blips of the NETMapper mark in the hero. */
  mark: string;
}

export function signInHeroColors(theme: Theme): SignInHeroColors {
  if (theme.palette.mode === 'dark') {
    const t = tokensFor('dark');
    return { bg: t.surfaceBand, text: t.text, muted: t.textMuted, mark: t.brand };
  }
  return { bg: LIGHT.brand, text: LIGHT.onBrand, muted: LIGHT.newBg, mark: LIGHT.newBg };
}

/** sx for the hero panel: background and text colour for the mode. */
export const signInHeroSx = (theme: Theme) => {
  const c = signInHeroColors(theme);
  return { bgcolor: c.bg, color: c.text };
};

/** sx for the outlined sign-in card (use with Paper variant="outlined"). */
export const signInCardSx = (theme: Theme) => ({
  borderRadius: `${RADIUS.card}px`,
  borderColor: tokensFor(theme.palette.mode).border,
  bgcolor: tokensFor(theme.palette.mode).surfaceRaised,
  overflow: 'hidden',
});
