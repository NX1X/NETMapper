/**
 * Theme and page-settle helpers shared by the axe and the visual snapshot
 * specs.
 *
 * ThemeContext.tsx reads localStorage['theme-mode'] ('light' or 'dark') once,
 * when the app starts. An init script runs before any page script on every
 * navigation, so setting the key there fixes the mode for the whole test,
 * the login screen included.
 */

import type { Page } from '@playwright/test';

export type ThemeMode = 'light' | 'dark';

export const THEME_MODES: readonly ThemeMode[] = ['light', 'dark'];

/** Force the app into `mode` for every page load in this test. */
export async function forceThemeMode(page: Page, mode: ThemeMode): Promise<void> {
  await page.addInitScript((m) => {
    window.localStorage.setItem('theme-mode', m);
  }, mode);
}

/**
 * Wait until a route has rendered: network idle (with a cap, because some
 * routes poll), then a short pause for React to finish its last render.
 * The pointer moves to the corner first: after the login click it can rest
 * over a chart and open a hover tooltip, so runs would differ by layout.
 */
export async function settle(page: Page): Promise<void> {
  await page.mouse.move(0, 0);
  await page.waitForLoadState('networkidle', { timeout: 15_000 }).catch(() => {
    // networkidle may time out on polling or streaming routes; go on.
  });
  await page.waitForTimeout(500);
}
