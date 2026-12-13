// Theme context object + type.
//
// Kept in a component-free module so contexts/ThemeContext.tsx exports
// only the ThemeProvider component (react-refresh/only-export-components)
// and hooks/useThemeContext.ts can consume the context without importing
// the provider.

import { createContext } from 'react';
import type { PaletteMode } from '@mui/material';

export interface ThemeContextType {
  mode: PaletteMode;
  toggleTheme: () => void;
}

export const ThemeContext = createContext<ThemeContextType | undefined>(
  undefined
);
