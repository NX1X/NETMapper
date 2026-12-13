// Hook for consuming the theme context.
//
// Lives in its own file so contexts/ThemeContext.tsx only exports
// React components (satisfies react-refresh/only-export-components).

import { useContext } from 'react';
import { ThemeContext } from '../contexts/themeContextValue';

export const useThemeContext = () => {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useThemeContext must be used within ThemeProvider');
  }
  return context;
};
