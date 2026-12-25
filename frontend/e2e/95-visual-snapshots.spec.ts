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
 *
 * The "docs screenshots" group writes test-results/visual/docs-<name>.png:
 * viewport-sized captures (1600x1000, phone 390x844) of a small mock lab
 * after a scan, with no masks, for docs/screenshots/. The lab is built from
 * the mock drivers in the tree that docs/screenshots/README.md describes
 * (10.20.0.1 core, 10.20.X.1 distribution, 10.20.X.n access) and removed
 * afterwards. The alert for the Why panel comes from an alert rule test
 * fire, sent to a webhook on a TEST-NET address that nothing answers.
 */

import path from 'node:path';
import { test, expect, type Page, type Locator } from '@playwright/test';
import { loginAsAdmin, openAccountMenu, usernameField } from './helpers/auth';
import {
  apiLogin,
  createMockSwitch,
  deleteSwitch,
  ensureMockSwitch,
  listSwitches,
  runScanAndWait,
  type SwitchRow,
} from './helpers/api';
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

// ---------------------------------------------------------------------------
// Docs screenshots: a populated mock lab, viewport-sized, no masks.
// ---------------------------------------------------------------------------

// A small lab in the tree the mock LLDP data draws (see MockScanner
// get_lldp_neighbors): one core, two distribution, three access switches.
const DOCS_LAB: { name: string; ip: string; deviceType: string }[] = [
  { name: 'core-01', ip: '10.20.0.1', deviceType: 'cisco_mock' },
  { name: 'dist-01', ip: '10.20.1.1', deviceType: 'aruba_mock' },
  { name: 'dist-02', ip: '10.20.2.1', deviceType: 'juniper_mock' },
  { name: 'access-01', ip: '10.20.1.2', deviceType: 'dell_mock' },
  { name: 'access-02', ip: '10.20.1.3', deviceType: 'mock' },
  { name: 'access-03', ip: '10.20.2.2', deviceType: 'cisco_mock' },
];

// A TEST-NET-1 address (RFC 5737): nothing answers, nothing is delivered.
const DOCS_WEBHOOK_URL = 'http://192.0.2.1:9/docs-hook';

async function docsSnap(page: Page, outputDir: string, name: string) {
  await page.mouse.move(0, 0);
  await page.screenshot({
    path: path.join(outputDir, 'visual', `docs-${name}.png`),
    fullPage: false,
    animations: 'disabled',
    caret: 'hide',
  });
}

async function openDocsPage(page: Page, hash: string) {
  await loginAsAdmin(page);
  await page.goto(`/#${hash}`);
  await waitForHeading(page);
  await settle(page);
}

test.describe('docs screenshots', () => {
  test.use({ viewport: { width: 1600, height: 1000 } });

  const createdSwitchIds: number[] = [];
  let channelId: number | undefined;
  let ruleId: number | undefined;

  test.beforeAll(async () => {
    test.setTimeout(180_000);
    const api = await apiLogin();
    try {
      const taken = new Set((await listSwitches(api)).map((s) => s.ip_address));
      for (const sw of DOCS_LAB) {
        if (taken.has(sw.ip)) continue;
        createdSwitchIds.push((await createMockSwitch(api, sw)).id);
      }
      await runScanAndWait(api, 150_000);

      // One alert with a "why", for the Why panel.
      const channel = await api.ctx.post('/notification-channels', {
        headers: api.csrf,
        data: { name: 'Docs webhook', type: 'webhook', config: { url: DOCS_WEBHOOK_URL } },
      });
      if (channel.ok()) {
        channelId = ((await channel.json()) as { id: number }).id;
        const rule = await api.ctx.post('/alert-rules', {
          headers: api.csrf,
          data: {
            name: 'Switch unreachable',
            alert_type: 'switch_unreachable',
            severity: 'warning',
            notification_channel_ids: [channelId],
          },
        });
        if (rule.ok()) {
          ruleId = ((await rule.json()) as { id: number }).id;
          await api.ctx.post(`/alert-rules/${ruleId}/test`, { headers: api.csrf });
        }
      }
    } finally {
      await api.dispose();
    }
  });

  test.afterAll(async () => {
    const api = await apiLogin();
    try {
      if (ruleId !== undefined) {
        await api.ctx.delete(`/alert-rules/${ruleId}`, { headers: api.csrf });
      }
      if (channelId !== undefined) {
        await api.ctx.delete(`/notification-channels/${channelId}`, { headers: api.csrf });
      }
      for (const id of createdSwitchIds) await deleteSwitch(api, id);
    } finally {
      await api.dispose();
    }
  });

  test.beforeEach(async ({ page }) => {
    await forceThemeMode(page, 'light');
  });

  const PAGES: { name: string; hash: string }[] = [
    { name: 'dashboard', hash: '/' },
    { name: 'devices', hash: '/devices' },
    { name: 'switches', hash: '/switches' },
    { name: 'topology', hash: '/topology' },
    { name: 'alerts', hash: '/alerts' },
  ];

  for (const p of PAGES) {
    test(`docs ${p.name}`, async ({ page }, testInfo) => {
      await openDocsPage(page, p.hash);
      await docsSnap(page, testInfo.project.outputDir, p.name);
    });
  }

  // Dark captures of the main screens: same pages and state, dark theme.
  const DARK_PAGES = PAGES.filter((p) => p.name !== 'alerts');

  for (const p of DARK_PAGES) {
    test(`docs ${p.name} (dark)`, async ({ page }, testInfo) => {
      await forceThemeMode(page, 'dark');
      await openDocsPage(page, p.hash);
      await docsSnap(page, testInfo.project.outputDir, `${p.name}-dark`);
    });
  }

  async function openSettingsAdvanced(page: Page) {
    // Advanced has no hash route of its own: open Settings, then its tab.
    await openDocsPage(page, '/settings');
    await page.getByRole('tab', { name: /^advanced$/i }).filter({ visible: true }).first().click();
    await expect(page.getByText(/manual scan cooldown/i).first()).toBeVisible({ timeout: 10_000 });
    await settle(page);
  }

  test('docs settings advanced', async ({ page }, testInfo) => {
    await openSettingsAdvanced(page);
    await docsSnap(page, testInfo.project.outputDir, 'settings-advanced');
  });

  test('docs settings advanced (dark)', async ({ page }, testInfo) => {
    await forceThemeMode(page, 'dark');
    await openSettingsAdvanced(page);
    await docsSnap(page, testInfo.project.outputDir, 'settings-advanced-dark');
  });

  test('docs first-run guide', async ({ page }, testInfo) => {
    await openDocsPage(page, '/');
    await openAccountMenu(page);
    await page.getByTestId('user-menu-first-run-guide').click();
    await expect(page.getByRole('progressbar', { name: /first-run guide progress/i })).toBeVisible({
      timeout: 10_000,
    });
    await settle(page);
    await docsSnap(page, testInfo.project.outputDir, 'first-run-guide');
  });

  test('docs alert why panel', async ({ page }, testInfo) => {
    await openDocsPage(page, '/alerts');
    await page.getByRole('button', { name: /why did alert \d+ fire/i }).first().click();
    await expect(page.getByText(/why this alert fired/i)).toBeVisible({ timeout: 10_000 });
    await settle(page);
    await docsSnap(page, testInfo.project.outputDir, 'alert-why');
  });

  test('docs command palette', async ({ page }, testInfo) => {
    await openDocsPage(page, '/');
    await page.keyboard.press('Control+k');
    await expect(page.getByRole('combobox', { name: /command palette search/i }).or(
      page.getByRole('textbox', { name: /command palette search/i }),
    )).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(300);
    await docsSnap(page, testInfo.project.outputDir, 'command-palette');
  });

  test('docs feature hint', async ({ page }, testInfo) => {
    await openDocsPage(page, '/devices');
    await page.getByTestId('feature-hint-devices').click();
    await expect(page.getByRole('dialog')).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(300);
    await docsSnap(page, testInfo.project.outputDir, 'feature-hint');
  });

  test('docs inventory report', async ({ page }, testInfo) => {
    await openDocsPage(page, '/inventory-report');
    await expect(page.getByRole('heading', { name: /inventory report/i, level: 1 })).toBeVisible();
    await docsSnap(page, testInfo.project.outputDir, 'inventory-report');
  });

  test.describe('phone', () => {
    test.use({ viewport: { width: 390, height: 844 } });

    test('docs phone dashboard', async ({ page }, testInfo) => {
      await openDocsPage(page, '/');
      await docsSnap(page, testInfo.project.outputDir, 'phone-dashboard');
    });
  });
});
