// MUI theme augmentation for the Field Notebook theme.
//
// - palette.accent: the admin accent (or the brand amber). Marks only.
// - theme.nm: the raw tokens for the active mode, for the few places that
//   need a value MUI's palette has no slot for (band, row line, diagram).
// - typography variants `kpi` (serif KPI numbers) and `mono` (MACs, IPs).
// - the DataGrid theme augmentation, so `components.MuiDataGrid` type-checks.

import type {} from '@mui/x-data-grid/themeAugmentation';
import type { CSSProperties } from 'react';
import type { PaletteMode } from '@mui/material';
import type { FONT, NmTokens, RADIUS } from './tokens';

interface NmThemeTokens extends NmTokens {
  mode: PaletteMode;
  radius: typeof RADIUS;
  font: typeof FONT;
  /** The soft shadow for floating layers in the active mode. */
  softShadow: string;
}

declare module '@mui/material/styles' {
  interface Palette {
    accent: Palette['primary'];
  }
  interface PaletteOptions {
    accent?: PaletteOptions['primary'];
  }
  interface Theme {
    nm: NmThemeTokens;
  }
  interface ThemeOptions {
    nm?: NmThemeTokens;
  }
  interface TypographyVariants {
    kpi: CSSProperties;
    mono: CSSProperties;
  }
  interface TypographyVariantsOptions {
    kpi?: CSSProperties;
    mono?: CSSProperties;
  }
}

declare module '@mui/material/Typography' {
  interface TypographyPropsVariantOverrides {
    kpi: true;
    mono: true;
  }
}
