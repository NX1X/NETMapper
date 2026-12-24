/**
 * Visual snapshots (95-visual-snapshots.spec.ts)
 *
 * Takes a full-page screenshot of ten screens in the light and the dark theme
 * and writes them to test-results/visual/<mode>-<page>.png. The E2E workflow
 * uploads that folder as the `visual-snapshots` artifact, so a reviewer can
 * look at a theme change page by page.
 *
 * This spec makes NO pixel assertions. A screenshot that differs from the
 * last run never fails the suite. The test fails only when a page does not
 * render (no heading within the timeout).
 *
 * Clocks, timestamps and relative times ("5 minutes ago") are masked, so two
 * runs of the same code give screenshots that are easy to compare by eye.
 */

import path from 'node:path';
import { test, expect, type Page, type Locator } from '@playwright/test';
import { loginAsAdmin, usernameField } from './helpers/auth';
import { apiLogin, deleteSwitch, ensureMockSwitch, type SwitchRow } from './helpers/api';
import { THEME_MODES, forceThemeMode, settle, type ThemeMode } from './helpers/theme';

// Hash routes for the screens that have one. Switch detail has no hash URL
// (App.tsx keeps the switch id in memory), so it is reached by a row click.
const ROUTES: { page: string; hash: string }[] = [
  { page: 'dashboard', hash: '/' },
  { page: 'devices', hash: '/devices' },
  { page: 'switches', hash: '/switches' },
  { page: 'topology', hash: '/topology' },
  { page: 'statistics', hash: '/statistics' },
  { page: 'alerts', hash: '/alerts' },
  { page: 'settings', hash: '/settings' },
  { page: 'admin', hash: '/admin' },
];

// Text that changes from run to run: relative times, clock times and dates.
const VOLATILE_TEXT = [
  /\b\d+\s*(s|sec|secs|seconds?|m|min|mins|minutes?|h|hrs?|hours?|d|days?|w|weeks?|mo|months?|y|years?)\s+ago\b/i,
  /\bjust now\b/i,
  /\b\d{4}-\d{2}-\d{2}[ T]\d{1,2}:\d{2}/,
  /\b\d{1,2}\/\d{1,2}\/\d{2,4},?\s+\d{1,2}:\d{2}/,
  // A clock time, but not a piece of a MAC address (aa:bb:cc:...).
  /(?<![:\w])\d{1,2}:\d{2}(:\d{2})?(\s*(AM|PM))?(?![:\w])/i,
];

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function volatileMasks(page: Page): Locator[] {
  return [
    ...VOLATILE_TEXT.map((re) => page.getByText(re)),
    page.locator('time'),
  ];
}

function snapshotPath(outputDir: string, mode: ThemeMode, name: string): string {
  return path.join(outputDir, 'visual', `${mode}-${name}.png`);
}

async function snap(page: Page, outputDir: string, mode: ThemeMode, name: string) {
  await page.screenshot({
    path: snapshotPath(outputDir, mode, name),
    fullPage: true,
    animations: 'disabled',
    caret: 'hide',
    mask: volatileMasks(page),
  });
}

async function waitForHeading(page: Page) {
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({
    timeout: 15_000,
  });
}

test.describe('visual snapshots', () => {
  test.use({ viewport: { width: 1600, height: 1000 } });

  // One mock switch for the Switch detail screen, removed afterwards if
  // this spec created it.
  let mockSwitch: SwitchRow | undefined;
  let createdSwitch = false;

  test.beforeAll(async () => {
    const api = await apiLogin();
    try {
      const { sw, created } = await ensureMockSwitch(api);
      mockSwitch = sw;
      createdSwitch = created;
    } finally {
      await api.dispose();
    }
  });

  test.afterAll(async () => {
    if (!createdSwitch || !mockSwitch) return;
    const api = await apiLogin();
    try {
      await deleteSwitch(api, mockSwitch.id);
    } finally {
      await api.dispose();
    }
  });

  for (const mode of THEME_MODES) {
    test.describe(mode, () => {
      test.beforeEach(async ({ page }) => {
        await forceThemeMode(page, mode);
      });

      test(`login (${mode})`, async ({ page }, testInfo) => {
        await page.goto('/');
        await expect(usernameField(page)).toBeVisible({ timeout: 30_000 });
        await settle(page);
        await snap(page, testInfo.project.outputDir, mode, 'login');
      });

      for (const route of ROUTES) {
        test(`${route.page} (${mode})`, async ({ page }, testInfo) => {
          await loginAsAdmin(page);
          await page.goto(`/#${route.hash}`);
          await waitForHeading(page);
          await settle(page);
          await snap(page, testInfo.project.outputDir, mode, route.page);
        });
      }

      test(`switch-detail (${mode})`, async ({ page }, testInfo) => {
        expect(mockSwitch, 'beforeAll did not provide a switch').toBeDefined();
        const name = mockSwitch?.name ?? '';
        await loginAsAdmin(page);
        await page.goto('/#/switches');
        const row = page.getByRole('row', { name: new RegExp(escapeRegExp(name)) });
        await expect(row).toBeVisible({ timeout: 10_000 });
        await row.getByRole('gridcell', { name }).first().click();
        await expect(page.getByTestId('switch-metadata-card')).toBeVisible({ timeout: 10_000 });
        await settle(page);
        await snap(page, testInfo.project.outputDir, mode, 'switch-detail');
      });
    });
  }
});
