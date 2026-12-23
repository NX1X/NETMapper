// The admin accent colour.
//
// An admin can pick an accent in Settings > Organization. The accent only
// marks things: the active nav item, the tab indicator and items that need
// attention. It is never text and never a button fill, so any colour is safe
// for text contrast. As a mark it must still clear 3:1 against the page
// ground (WCAG 1.4.11). resolveAccent darkens a colour in light mode, or
// lightens it in dark mode, until it does, and reports that it did so.

import type { PaletteMode } from '@mui/material';
import { contrast, mix, normalizeHex } from './contrast';
import { tokensFor } from './tokens';

/** The brand amber, light mode. */
export const DEFAULT_ACCENT = '#c77700';
/** The brand amber, dark mode. */
export const DEFAULT_ACCENT_DARK = '#e29a2f';

/** Minimum contrast of the accent against the page ground. */
export const ACCENT_MIN_CONTRAST = 3;

/**
 * The old MUI blues. Before the Field Notebook theme the colour picker
 * saved its default (#1565c0, earlier #1976d2), so an org that never chose a
 * colour can have one of these stored. They count as "not set".
 */
const LEGACY_ACCENTS = new Set(['#1565c0', '#1976d2']);

export interface ResolvedAccent {
  /** The colour to use, `#rrggbb`. */
  color: string;
  /** True when the stored colour was changed to reach 3:1. */
  adjusted: boolean;
}

export function defaultAccent(mode: PaletteMode): string {
  return mode === 'dark' ? DEFAULT_ACCENT_DARK : DEFAULT_ACCENT;
}

/** True when `stored` means "no accent chosen": empty, invalid or a legacy blue. */
export function isUnsetAccent(stored: string | null | undefined): boolean {
  if (!stored) return true;
  const hex = normalizeHex(stored);
  return hex === null || LEGACY_ACCENTS.has(hex);
}

export function resolveAccent(
  mode: PaletteMode,
  stored?: string | null,
): ResolvedAccent {
  if (isUnsetAccent(stored)) {
    return { color: defaultAccent(mode), adjusted: false };
  }
  const color = normalizeHex(stored as string) as string;
  const ground = tokensFor(mode).surface;
  if (contrast(color, ground) >= ACCENT_MIN_CONTRAST) {
    return { color, adjusted: false };
  }
  // Light ground: move toward black. Dark ground: move toward white. Both
  // ends clear 3:1 on these grounds, so the loop always finds a colour.
  const target = mode === 'dark' ? '#ffffff' : '#000000';
  for (let step = 1; step <= 100; step += 1) {
    const candidate = mix(color, target, step / 100);
    if (contrast(candidate, ground) >= ACCENT_MIN_CONTRAST) {
      return { color: candidate, adjusted: true };
    }
  }
  return { color: target, adjusted: true };
}
