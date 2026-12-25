// Theme Context for Dark Mode Toggle
//
// This module exports only the ThemeProvider component. The context object
// and its type live in ./themeContextValue, and the useThemeContext hook
// lives in ../hooks/useThemeContext, so this file stays component-only
// (react-refresh/only-export-components).
//
// Accent colour. The ThemeProvider calls useOrganization() to pick up
// profile.accent_color and passes it to getTheme(), which puts it in
// palette.accent (and --nm-accent). It marks the active page and items that
// need attention; it no longer replaces the navy primary colour. An unset or
// legacy blue value gives the brand amber, and a colour below 3:1 on the page
// ground is adjusted (theme/accent.ts).
// useOrganization() handles 401 gracefully (returns null) so the Login screen
// renders before auth with the default theme. The theme rebuilds without a
// page reload when the profile updates.

import React, { useState, useMemo, useEffect } from 'react';
import {
  ThemeProvider as MuiThemeProvider,
  CssBaseline,
  useMediaQuery,
  type PaletteMode,
} from '@mui/material';
import { getTheme } from '../theme';
import { COARSE_POINTER_QUERY } from '../theme/density';
import { ThemeContext } from './themeContextValue';
import { useOrganization } from '../hooks/useOrganization';
import { useDensity } from '../hooks/useDensity';

interface ThemeProviderProps {
  children: React.ReactNode;
}

export const ThemeProvider: React.FC<ThemeProviderProps> = ({ children }) => {
  const [mode, setMode] = useState<PaletteMode>(() => {
    // If the user has not explicitly chosen a theme yet, respect
    // the OS-level prefers-color-scheme preference. Once they toggle the
    // switch we persist their choice and stop following the OS.
    const savedMode = localStorage.getItem('theme-mode');
    if (savedMode === 'dark' || savedMode === 'light') {
      return savedMode as PaletteMode;
    }
    // No saved preference: honour prefers-color-scheme.
    if (
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-color-scheme: dark)').matches
    ) {
      return 'dark';
    }
    return 'light';
  });

  useEffect(() => {
    // Save theme to localStorage whenever it changes
    localStorage.setItem('theme-mode', mode);
  }, [mode]);

  const toggleTheme = () => {
    setMode((prevMode) => (prevMode === 'light' ? 'dark' : 'light'));
  };

  // Pick up accent color from org profile (null = use default).
  const { profile: orgProfile } = useOrganization();
  const accentColor = orgProfile?.accent_color ?? null;

  // Table density of the signed-in user (Comfortable / Compact). On a touch
  // screen Compact keeps 44px targets (theme/density.ts).
  const [density] = useDensity();
  const coarsePointer = useMediaQuery(COARSE_POINTER_QUERY);

  const theme = useMemo(
    () => getTheme(mode, accentColor ?? undefined, { density, coarsePointer }),
    [mode, accentColor, density, coarsePointer],
  );

  const value = useMemo(() => ({ mode, toggleTheme }), [mode]);

  return (
    <ThemeContext.Provider value={value}>
      <MuiThemeProvider theme={theme}>
        <CssBaseline />
        {children}
      </MuiThemeProvider>
    </ThemeContext.Provider>
  );
};
