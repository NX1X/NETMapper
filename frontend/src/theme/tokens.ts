// Field Notebook design tokens.
//
// The source of truth is the brand kit's style language
// (kit/style-language.md, sections 2 and 4). The website uses the same
// values in src/styles/global.css. The names follow the kit's CSS variables
// without the `--nm-` prefix: `surfaceRaised` is `--nm-surface-raised`.
// theme/index.ts maps them onto the MUI palette and writes them back out as
// `--nm-*` CSS variables for the active mode.
//
// Every text pair here clears 4.5:1 and every meaningful non-text mark
// clears 3:1; theme/tokens.test.ts measures each pair.

import type { PaletteMode } from '@mui/material';

export interface NmTokens {
  /** Page ground. */
  surface: string;
  /** Top bar. */
  surfaceHeader: string;
  /** Cards, table body, dialogs, inputs. */
  surfaceRaised: string;
  /** Table header band, quiet button hover. */
  surfaceBand: string;
  /** Card edges and dividers (decorative). */
  border: string;
  /** Lines between table rows (decorative). */
  borderRow: string;
  /** Input outlines and unfilled control edges (3:1 or more). */
  borderStrong: string;
  /** Navy: headings, primary fill, active nav text, links. */
  brand: string;
  /** Primary hover and pressed. */
  brandHover: string;
  /** Text on a brand fill. */
  onBrand: string;
  /** Body text. */
  text: string;
  /** Secondary text. */
  textMuted: string;
  /** Labels, timestamps, table header text. */
  textSubtle: string;
  /** MAC, IP, port (same ink as body, monospace face). */
  textCode: string;
  /** The one accent. Marks only, never text, never a button fill. */
  accent: string;
  /** Amber as text, for the rare case it must be words. */
  accentText: string;
  ok: string;
  okBg: string;
  warn: string;
  warnBg: string;
  down: string;
  downBg: string;
  /** Text on a filled danger button. */
  onDown: string;
  new: string;
  newBg: string;
  /** Focus ring. Never the accent. */
  focus: string;
  /** Topology nodes that carry meaning. */
  diagramNode: string;
  /** Background grid and decorative links. */
  diagramLink: string;
  /** Topology links that carry meaning. */
  diagramLinkStrong: string;
}

export const LIGHT: NmTokens = {
  surface: '#f7f4ee',
  surfaceHeader: '#fbf9f5',
  surfaceRaised: '#fffdf9',
  surfaceBand: '#f3efe6',
  border: '#e2dccf',
  borderRow: '#ece6da',
  borderStrong: '#8a8170',
  brand: '#1f3a5f',
  brandHover: '#0f2440',
  onBrand: '#ffffff',
  text: '#1c2633',
  textMuted: '#4a5566',
  textSubtle: '#5d6675',
  textCode: '#1c2633',
  accent: '#c77700',
  accentText: '#8f5500',
  ok: '#24603a',
  okBg: '#e3efe4',
  warn: '#6e5200',
  warnBg: '#f4ecd4',
  down: '#8a3a14',
  downBg: '#f8e3d6',
  onDown: '#ffffff',
  new: '#1f3a5f',
  newBg: '#e1e8f2',
  focus: '#1f3a5f',
  diagramNode: '#8a8170',
  diagramLink: '#cfc6b3',
  diagramLinkStrong: '#8a8170',
};

/** "Ink night", the dark palette. */
export const DARK: NmTokens = {
  surface: '#14181e',
  surfaceHeader: '#181d24',
  surfaceRaised: '#1c222b',
  surfaceBand: '#232a34',
  border: '#323a46',
  borderRow: '#2a313b',
  borderStrong: '#7d8796',
  brand: '#a9c1e0',
  brandHover: '#c7d7ec',
  onBrand: '#14181e',
  text: '#eee8dc',
  textMuted: '#c2bcb0',
  textSubtle: '#a8a294',
  textCode: '#eee8dc',
  accent: '#e29a2f',
  accentText: '#e29a2f',
  ok: '#8fd0a0',
  okBg: '#1e3326',
  warn: '#e3c25e',
  warnBg: '#33290f',
  down: '#f0a27c',
  downBg: '#3b2219',
  onDown: '#14181e',
  new: '#a9c1e0',
  newBg: '#1f2d42',
  focus: '#a9c1e0',
  diagramNode: '#8f8878',
  diagramLink: '#4a4f57',
  diagramLinkStrong: '#8f8878',
};

export function tokensFor(mode: PaletteMode): NmTokens {
  return mode === 'dark' ? DARK : LIGHT;
}

/** Corner radii in px: cards and dialogs, inputs, pills. */
export const RADIUS = { card: 12, input: 8, pill: 999 } as const;

export const FONT = {
  sans: '"Source Sans 3", system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif',
  serif: '"Source Serif 4", Georgia, "Times New Roman", serif',
  mono: '"IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
} as const;

/**
 * Class name for data in the mono face (MAC, IP, port, serial, fingerprint).
 * The baseline styles it; use it where `variant="mono"` or
 * `sx={{ typography: 'mono' }}` does not fit, such as a DataGrid
 * `cellClassName`.
 */
export const MONO_CLASS = 'nm-mono';

/** The only spacing steps, in px. */
export const SPACE = [4, 8, 12, 16, 24, 32] as const;

/**
 * The one soft shadow, for floating layers only (menus, popovers, dialogs),
 * always together with a 1px border. The light value is the kit's. The kit
 * gives no dark value; the darker dark one is an assumption, so the layer
 * still separates from the ink ground.
 */
export const SOFT_SHADOW = {
  light: '0 4px 16px rgba(28, 38, 51, 0.08)',
  dark: '0 4px 16px rgba(0, 0, 0, 0.32)',
} as const;

/** Kebab-case CSS variable name for a token key: surfaceRaised -> --nm-surface-raised. */
export function cssVarName(key: keyof NmTokens): string {
  return `--nm-${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`;
}

/**
 * Every token as a `--nm-*` CSS variable, for a `:root` rule. Only the
 * colour token keys are written, so an object that carries more (theme.nm
 * adds mode, radius and fonts) gives no stray variables.
 */
export function cssVariables(tokens: NmTokens): Record<string, string> {
  const vars: Record<string, string> = {};
  for (const key of Object.keys(LIGHT) as (keyof NmTokens)[]) {
    vars[cssVarName(key)] = tokens[key];
  }
  return vars;
}
