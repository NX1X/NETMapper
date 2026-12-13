// Material-UI Theme Configuration

export { Z_INDEX } from './zIndex';

import { createTheme, type PaletteMode } from '@mui/material';

// Default light-mode primary. #1565c0 clears WCAG AA (4.5:1) for small
// text on both #ffffff (5.75:1) and #f5f5f5 (5.27:1); the old #1976d2
// only reached 4.22:1 on #f5f5f5, which axe flags on outlined buttons
// and chips rendered on the page background.
export const DEFAULT_LIGHT_PRIMARY = '#1565c0';

// Secondary is the deeper brand blue, not the MUI default crimson/pink.
// Red means "down" in the brand kit, so a crimson scan chip read as an
// alarm. One hue keeps scanning and the avatar on-brand.
export const DEFAULT_LIGHT_SECONDARY = '#0d4f9e';
export const DEFAULT_DARK_SECONDARY = '#bbdefb';

// accentColor overrides the primary.main color when set.
// Light/dark variants are derived from the custom color by MUI's
// color utility when not specified, so we only override `main`.
export const getTheme = (mode: PaletteMode, accentColor?: string) =>
  createTheme({
    palette: {
      mode,
      ...(mode === 'light'
        ? {
            // Light mode colors
            primary: {
              main: accentColor || DEFAULT_LIGHT_PRIMARY,
              light: '#42a5f5',
              dark: '#0d47a1',
            },
            // Brand blue, deeper (kit token --nm-brand-hover). White text
            // on #0d4f9e is 7.99:1; #0d4f9e on #f5f5f5 is 7.33:1.
            secondary: {
              main: DEFAULT_LIGHT_SECONDARY,
              light: '#1565c0',
              dark: '#0a3d7a',
              contrastText: '#ffffff',
            },
            background: {
              default: '#f5f5f5',
              paper: '#ffffff',
            },
            success: {
              main: '#2e7d32',
            },
            error: {
              main: '#d32f2f',
            },
            warning: {
              main: '#ed6c02',
            },
            info: {
              main: '#0288d1',
            },
          }
        : {
            // Dark mode colors
            primary: {
              main: accentColor || '#90caf9',
              light: '#a6d4fa',
              dark: '#648dae',
            },
            // Pale brand blue. #bbdefb on #121212 is 13.34:1 and on
            // #1e1e1e is 11.87:1; dark text on it is 14.95:1.
            secondary: {
              main: DEFAULT_DARK_SECONDARY,
              light: '#e3f2fd',
              dark: '#90caf9',
              contrastText: 'rgba(0, 0, 0, 0.87)',
            },
            background: {
              default: '#121212',
              paper: '#1e1e1e',
            },
            success: {
              main: '#66bb6a',
            },
            error: {
              main: '#f44336',
            },
            warning: {
              main: '#ffa726',
            },
            info: {
              main: '#29b6f6',
            },
          }),
    },
    typography: {
      fontFamily: [
        '-apple-system',
        'BlinkMacSystemFont',
        '"Segoe UI"',
        'Roboto',
        '"Helvetica Neue"',
        'Arial',
        'sans-serif',
      ].join(','),
      h1: {
        fontSize: '2.5rem',
        fontWeight: 600,
      },
      h2: {
        fontSize: '2rem',
        fontWeight: 600,
      },
      h3: {
        fontSize: '1.75rem',
        fontWeight: 600,
      },
      h4: {
        fontSize: '1.5rem',
        fontWeight: 600,
      },
      h5: {
        fontSize: '1.25rem',
        fontWeight: 600,
      },
      h6: {
        fontSize: '1rem',
        fontWeight: 600,
      },
    },
    shape: {
      borderRadius: 8,
    },
    components: {
      MuiButton: {
        styleOverrides: {
          root: {
            textTransform: 'none',
            fontWeight: 600,
          },
        },
      },
      MuiCard: {
        styleOverrides: {
          root: {
            boxShadow: '0 2px 8px rgba(0,0,0,0.1)',
          },
        },
      },
      MuiAppBar: {
        styleOverrides: {
          root: {
            boxShadow: '0 1px 3px rgba(0,0,0,0.12)',
          },
        },
      },
    },
  });
