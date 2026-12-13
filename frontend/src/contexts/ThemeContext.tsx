// Theme Context for Dark Mode Toggle
//
// This module exports only the ThemeProvider component. The context object
// and its type live in ./themeContextValue, and the useThemeContext hook
// lives in ../hooks/useThemeContext, so this file stays component-only
// (react-refresh/only-export-components).
//
// Accent color override. The ThemeProvider calls useOrganization()
// to pick up profile.accent_color and injects it as the MUI primary color.
// useOrganization() handles 401 gracefully (returns null) so the Login screen
// renders before auth with the default theme. The theme rebuilds without a
// page reload when the profile updates.

import React, { useState, useMemo, useEffect } from 'react';
import {
  ThemeProvider as MuiThemeProvider,
  CssBaseline,
  type PaletteMode,
} from '@mui/material';
import { getTheme } from '../theme';
import { ThemeContext } from './themeContextValue';
import { useOrganization } from '../hooks/useOrganization';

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

  const theme = useMemo(() => getTheme(mode, accentColor ?? undefined), [mode, accentColor]);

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
