// MUI component overrides for the Field Notebook look.
//
// Rules from the brand style language (components and app mapping):
// - Buttons are pills, no shadow; 40px tall (36px small, 44px large and on
//   touch screens).
// - Cards and panels are flat: 1px border, radius 12, no shadow. Only
//   floating layers (menus, popovers, dialogs, tooltips) get the one soft
//   shadow, always with the 1px border.
// - Status colours: chips and alerts use the fill (`palette.X.light`) with
//   the status colour (`palette.X.main`) for text or the edge.
// - The accent only marks: the active nav item bar and the tab indicator.
//   It is never text, never a fill and never the focus ring.
// - One focus ring: 2px, offset 2px, navy (pale navy in dark mode).
// - Motion: colour and opacity transitions of 150ms or less.

import type { Components, PaletteMode, Theme } from '@mui/material';
import { FONT, MONO_CLASS, RADIUS, SOFT_SHADOW, cssVariables, type NmTokens } from './tokens';

type StatusColor = 'success' | 'warning' | 'error' | 'info';
const STATUS: readonly StatusColor[] = ['success', 'warning', 'error', 'info'];

function isStatus(color: unknown): color is StatusColor {
  return typeof color === 'string' && (STATUS as readonly string[]).includes(color);
}

/** The 150ms colour transition used on interactive surfaces. */
const QUICK = 'background-color 150ms ease, border-color 150ms ease, color 150ms ease';

/** Touch screens get 44px targets (WCAG 2.5.5 / the kit's 44px rule). */
const TOUCH = '@media (pointer: coarse)';

/**
 * Overrides for one mode. `t` holds the tokens of that mode, with `accent`
 * already resolved (admin colour or brand amber).
 */
export function componentOverrides(t: NmTokens, mode: PaletteMode): Components<Theme> {
  const softShadow = SOFT_SHADOW[mode];
  const floating = {
    backgroundColor: t.surfaceRaised,
    backgroundImage: 'none',
    border: `1px solid ${t.border}`,
    boxShadow: softShadow,
  };

  return {
    MuiCssBaseline: {
      styleOverrides: {
        // The tokens of the active mode as --nm-* variables, for plain CSS
        // (src/index.css) and the few sx values that need them.
        ':root': {
          ...cssVariables(t),
          colorScheme: mode,
        },
        body: {
          fontSize: '0.9375rem',
          lineHeight: 1.5,
        },
        'code, kbd, pre, samp': {
          fontFamily: FONT.mono,
          fontVariantLigatures: 'none',
        },
        // One focus ring for every interactive element. It never uses the
        // accent, so a poor accent choice cannot hide focus.
        '*:focus-visible': {
          outline: `2px solid ${t.focus}`,
          outlineOffset: '2px',
        },
        // Columns of numbers line up.
        '.tabular': {
          fontVariantNumeric: 'tabular-nums',
        },
        // Data in mono (MAC, IP, port, serial, fingerprint) where a
        // Typography variant does not fit, such as a DataGrid cellClassName.
        [`.${MONO_CLASS}`]: {
          fontFamily: FONT.mono,
          fontVariantLigatures: 'none',
          fontVariantNumeric: 'tabular-nums',
        },
        '@media (prefers-reduced-motion: reduce)': {
          html: { scrollBehavior: 'auto' },
        },
      },
    },

    MuiTypography: {
      defaultProps: {
        variantMapping: { kpi: 'div', mono: 'span' },
      },
    },

    // ----- Buttons ---------------------------------------------------------
    MuiButtonBase: {
      defaultProps: {
        // The focus ring marks keyboard focus; the ripple adds motion only.
        disableRipple: true,
      },
    },
    MuiButton: {
      defaultProps: {
        disableElevation: true,
      },
      styleOverrides: {
        root: ({ ownerState }) => ({
          borderRadius: RADIUS.pill,
          textTransform: 'none',
          fontWeight: 600,
          fontSize: '0.875rem',
          minHeight: 40,
          paddingLeft: 18,
          paddingRight: 18,
          boxShadow: 'none',
          transition: QUICK,
          '&:hover, &:active': { boxShadow: 'none' },
          [TOUCH]: { minHeight: 44 },
          // Secondary button: raised fill, strong edge, navy text.
          ...(ownerState.variant === 'outlined' &&
            (ownerState.color === 'primary' || ownerState.color === 'inherit' || !ownerState.color) && {
              backgroundColor: t.surfaceRaised,
              borderColor: t.borderStrong,
              color: t.brand,
              '&:hover': { backgroundColor: t.surfaceBand, borderColor: t.borderStrong },
            }),
          // Quiet button: no fill, navy text, band on hover.
          ...(ownerState.variant === 'text' &&
            (ownerState.color === 'primary' || !ownerState.color) && {
              color: t.brand,
              '&:hover': { backgroundColor: t.surfaceBand },
            }),
          // Danger button: rust fill with its own text colour.
          ...(ownerState.variant === 'contained' &&
            ownerState.color === 'error' && {
              backgroundColor: t.down,
              color: t.onDown,
            }),
        }),
        sizeSmall: {
          minHeight: 36,
          paddingLeft: 14,
          paddingRight: 14,
        },
        sizeLarge: {
          minHeight: 44,
          fontSize: '0.9375rem',
          paddingLeft: 22,
          paddingRight: 22,
        },
      },
    },
    MuiIconButton: {
      styleOverrides: {
        root: {
          transition: QUICK,
          '&:hover': { backgroundColor: t.surfaceBand },
        },
      },
    },

    // ----- Surfaces --------------------------------------------------------
    MuiPaper: {
      styleOverrides: {
        root: ({ ownerState }) => ({
          backgroundImage: 'none',
          // Flat panels: a raised Paper draws the hairline border instead
          // of a shadow. Elevation 0 stays borderless, for plain wrappers.
          ...(ownerState.variant !== 'outlined' &&
            (ownerState.elevation ?? 1) > 0 && {
              border: `1px solid ${t.border}`,
            }),
        }),
        outlined: {
          borderColor: t.border,
        },
      },
    },
    MuiCard: {
      defaultProps: {
        variant: 'outlined',
      },
      styleOverrides: {
        root: {
          borderRadius: RADIUS.card,
          borderColor: t.border,
          backgroundColor: t.surfaceRaised,
          boxShadow: 'none',
        },
      },
    },
    MuiAppBar: {
      defaultProps: {
        elevation: 0,
        color: 'inherit',
      },
      styleOverrides: {
        root: {
          backgroundColor: t.surfaceHeader,
          backgroundImage: 'none',
          color: t.text,
          border: 0,
          borderBottom: `1px solid ${t.border}`,
          boxShadow: 'none',
        },
      },
    },
    MuiDrawer: {
      styleOverrides: {
        paper: {
          backgroundColor: t.surfaceHeader,
          backgroundImage: 'none',
          border: 0,
          borderRight: `1px solid ${t.border}`,
          boxShadow: 'none',
        },
      },
    },
    MuiDialog: {
      styleOverrides: {
        paper: {
          ...floating,
          borderRadius: RADIUS.card,
        },
      },
    },
    MuiMenu: {
      styleOverrides: {
        paper: floating,
      },
    },
    MuiPopover: {
      styleOverrides: {
        paper: floating,
      },
    },
    MuiAutocomplete: {
      styleOverrides: {
        paper: floating,
      },
    },
    MuiTooltip: {
      styleOverrides: {
        tooltip: {
          ...floating,
          color: t.text,
          fontSize: '0.8125rem',
          fontWeight: 400,
          lineHeight: 1.4,
          borderRadius: RADIUS.input,
          padding: '6px 10px',
        },
        arrow: {
          color: t.surfaceRaised,
          '&::before': { border: `1px solid ${t.border}` },
        },
      },
    },

    // ----- Navigation ------------------------------------------------------
    MuiListItemButton: {
      styleOverrides: {
        root: {
          minHeight: 44,
          transition: QUICK,
          '&:hover': { backgroundColor: t.surfaceBand },
          // Active page: navy text at 600 and a 2px accent bar on the left
          // edge. Colour, weight and the bar together, never colour alone.
          '&.Mui-selected': {
            backgroundColor: 'transparent',
            color: t.brand,
            boxShadow: `inset 2px 0 0 ${t.accent}`,
            '& .MuiListItemIcon-root': { color: t.brand },
            '& .MuiListItemText-primary': { fontWeight: 600 },
          },
          '&.Mui-selected:hover': { backgroundColor: t.surfaceBand },
        },
      },
    },
    MuiTabs: {
      styleOverrides: {
        root: {
          minHeight: 44,
        },
        indicator: {
          backgroundColor: t.accent,
          height: 2,
        },
      },
    },
    MuiTab: {
      styleOverrides: {
        root: {
          textTransform: 'none',
          fontWeight: 600,
          fontSize: '0.875rem',
          minHeight: 44,
          color: t.textMuted,
          transition: QUICK,
          '&:hover': { color: t.brand },
          '&.Mui-selected': { color: t.brand },
        },
      },
    },
    MuiLink: {
      styleOverrides: {
        root: {
          color: t.brand,
          textUnderlineOffset: '3px',
        },
      },
    },

    // ----- Status ----------------------------------------------------------
    MuiChip: {
      styleOverrides: {
        root: ({ ownerState, theme }) => {
          const color = ownerState.color;
          const status = isStatus(color) ? theme.palette[color] : null;
          return {
            borderRadius: RADIUS.pill,
            fontSize: '0.8125rem',
            fontWeight: 600,
            transition: QUICK,
            // Default chip: the band with body text.
            ...((!color || color === 'default') &&
              ownerState.variant !== 'outlined' && {
                backgroundColor: t.surfaceBand,
                color: t.text,
              }),
            ...((!color || color === 'default') &&
              ownerState.variant === 'outlined' && {
                borderColor: t.borderStrong,
                color: t.text,
              }),
            // Status chip: the fill with the status colour as text.
            ...(status &&
              ownerState.variant !== 'outlined' && {
                backgroundColor: status.light,
                color: status.main,
                '& .MuiChip-icon, & .MuiChip-deleteIcon': { color: status.main },
                '&.MuiChip-clickable:hover': {
                  backgroundColor: status.light,
                  boxShadow: `inset 0 0 0 1px ${status.main}`,
                },
              }),
            ...(status &&
              ownerState.variant === 'outlined' && {
                borderColor: status.main,
                color: status.main,
                '& .MuiChip-icon, & .MuiChip-deleteIcon': { color: status.main },
              }),
          };
        },
        label: {
          paddingLeft: 10,
          paddingRight: 10,
        },
      },
    },
    MuiAlert: {
      styleOverrides: {
        root: ({ ownerState, theme }) => {
          const key = ownerState.color ?? ownerState.severity ?? 'success';
          const status = isStatus(key) ? theme.palette[key] : null;
          if (!status) return { borderRadius: RADIUS.input };
          if (ownerState.variant === 'filled') {
            return { borderRadius: RADIUS.input };
          }
          return {
            borderRadius: RADIUS.input,
            borderLeft: `4px solid ${status.main}`,
            color: t.text,
            ...(ownerState.variant === 'outlined'
              ? { borderColor: status.main, backgroundColor: t.surfaceRaised }
              : { backgroundColor: status.light }),
            '& .MuiAlert-icon': { color: status.main, opacity: 1 },
          };
        },
      },
    },

    // ----- Inputs ----------------------------------------------------------
    MuiOutlinedInput: {
      styleOverrides: {
        root: {
          backgroundColor: t.surfaceRaised,
          borderRadius: RADIUS.input,
          transition: QUICK,
          '& .MuiOutlinedInput-notchedOutline': { borderColor: t.borderStrong },
          '&:hover .MuiOutlinedInput-notchedOutline': { borderColor: t.text },
          '&.Mui-focused .MuiOutlinedInput-notchedOutline': {
            borderColor: t.brand,
            borderWidth: 2,
          },
          '&.Mui-error .MuiOutlinedInput-notchedOutline': { borderColor: t.down },
          '&.Mui-disabled .MuiOutlinedInput-notchedOutline': { borderColor: t.border },
        },
      },
    },
    MuiInputLabel: {
      styleOverrides: {
        root: {
          color: t.textSubtle,
          '&.Mui-focused': { color: t.brand },
          '&.Mui-error': { color: t.down },
        },
      },
    },
    MuiFormHelperText: {
      styleOverrides: {
        root: {
          color: t.textSubtle,
          fontSize: '0.8125rem',
          '&.Mui-error': { color: t.down },
        },
      },
    },
    MuiCheckbox: {
      styleOverrides: {
        root: {
          // The unchecked box edge needs 3:1 (WCAG 1.4.11).
          color: t.borderStrong,
        },
      },
    },
    MuiRadio: {
      styleOverrides: {
        root: {
          color: t.borderStrong,
        },
      },
    },
    MuiSwitch: {
      styleOverrides: {
        track: {
          backgroundColor: t.borderStrong,
          opacity: 1,
        },
      },
    },

    // ----- Tables ----------------------------------------------------------
    MuiTableHead: {
      styleOverrides: {
        root: {
          '& .MuiTableCell-head': {
            backgroundColor: t.surfaceBand,
            color: t.textSubtle,
            fontSize: '0.8125rem',
            fontWeight: 600,
          },
        },
      },
    },
    MuiTableCell: {
      styleOverrides: {
        root: {
          borderBottom: `1px solid ${t.borderRow}`,
        },
        stickyHeader: {
          backgroundColor: t.surfaceBand,
        },
      },
    },
    MuiTableRow: {
      styleOverrides: {
        root: {
          '&.MuiTableRow-hover:hover': { backgroundColor: t.surfaceBand },
          '&.Mui-selected, &.Mui-selected:hover': {
            backgroundColor: t.newBg,
            '& > td:first-of-type, & > th:first-of-type': {
              boxShadow: `inset 2px 0 0 ${t.brand}`,
            },
          },
        },
      },
    },
    MuiDataGrid: {
      styleOverrides: {
        root: {
          '--DataGrid-rowBorderColor': t.borderRow,
          borderColor: t.border,
          borderRadius: RADIUS.card,
          backgroundColor: t.surfaceRaised,
          '& .MuiDataGrid-columnHeaderTitle': {
            color: t.textSubtle,
            fontSize: '0.8125rem',
            fontWeight: 600,
          },
          '& .MuiDataGrid-row:hover': { backgroundColor: t.surfaceBand },
          '& .MuiDataGrid-row.Mui-selected, & .MuiDataGrid-row.Mui-selected:hover': {
            backgroundColor: t.newBg,
            boxShadow: `inset 2px 0 0 ${t.brand}`,
          },
        },
      },
    },
  };
}
