// Test helpers that keep heavy MUI pages fast on a loaded CI runner.
//
// GitHub runners have 2 vCPUs. Under that load, tests that render a full
// MUI page and click through dialogs and selects timed out at 5 s. Most of
// the time went to work that tests do not need:
//   - transition timers (Dialog, Menu, Popover, Collapse) that keep the old
//     and new state mounted until a real timer fires;
//   - the ripple effect, which mounts an extra element on every click;
//   - the user-event pointer-events check, which calls getComputedStyle on
//     every ancestor of the target for every pointer action.
//
// renderFast() wraps the UI in a theme with zero transition durations and
// no ripple. fastUser() returns a user-event instance without the
// pointer-events check and without the delay between actions.

import type { ReactElement, ReactNode } from 'react';
import { render, type RenderOptions } from '@testing-library/react';
import userEvent, { PointerEventsCheckLevel } from '@testing-library/user-event';
import { ThemeProvider, createTheme } from '@mui/material/styles';

const fastTheme = createTheme({
  transitions: {
    create: () => 'none',
    duration: {
      shortest: 0,
      shorter: 0,
      short: 0,
      standard: 0,
      complex: 0,
      enteringScreen: 0,
      leavingScreen: 0,
    },
  },
  components: {
    MuiButtonBase: { defaultProps: { disableRipple: true } },
  },
});

// Lower-case name on purpose: this is a test-only wrapper, not a component
// for fast refresh (react-refresh/only-export-components).
const fastThemeWrapper = ({ children }: { children: ReactNode }) => (
  <ThemeProvider theme={fastTheme}>{children}</ThemeProvider>
);

export function renderFast(ui: ReactElement, options?: Omit<RenderOptions, 'wrapper'>) {
  return render(ui, { ...options, wrapper: fastThemeWrapper });
}

export function fastUser() {
  return userEvent.setup({
    delay: null,
    pointerEventsCheck: PointerEventsCheckLevel.Never,
  });
}
