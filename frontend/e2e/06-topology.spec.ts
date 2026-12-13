// Topology page.
//
// The graph only renders when at least one switch exists (otherwise the page
// shows "No switches configured"), so a mock switch is seeded through the
// API when the inventory is empty and removed afterwards.
//
// Covers:
//   - the React Flow canvas renders
//   - the search box commits ?q= into the hash (useTopologyFilters)
//   - a ?vlan= filter in the hash is reflected in the VLAN select and
//     "Clear" removes it again
//   - Export opens a menu with "Download SVG" and "Copy Mermaid"

import { test, expect } from '@playwright/test';
import { loginAsAdmin } from './helpers/auth';
import { apiLogin, deleteSwitch, ensureMockSwitch } from './helpers/api';

const canvas = (page: import('@playwright/test').Page) => page.locator('.react-flow');

test.describe('Topology page', () => {
  let createdSwitchId: number | null = null;

  test.beforeAll(async () => {
    const api = await apiLogin();
    try {
      const { sw, created } = await ensureMockSwitch(api);
      if (created) createdSwitchId = sw.id;
    } finally {
      await api.dispose();
    }
  });

  test.afterAll(async () => {
    if (createdSwitchId === null) return;
    const api = await apiLogin();
    try {
      await deleteSwitch(api, createdSwitchId);
    } finally {
      await api.dispose();
    }
  });

  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
  });

  test('React Flow canvas renders after navigation', async ({ page }) => {
    await page.goto('/#/topology');
    await expect(page.getByRole('heading', { name: /^topology$/i, level: 1 })).toBeVisible({
      timeout: 10_000,
    });
    // The canvas is aria-hidden on purpose, so check the DOM
    // node rather than an accessible role.
    await expect(canvas(page)).toBeAttached({ timeout: 15_000 });
    await expect(canvas(page).locator('.react-flow__node').first()).toBeAttached({
      timeout: 15_000,
    });
  });

  test('typing in the search box updates the hash with ?q=', async ({ page }) => {
    await page.goto('/#/topology');
    await expect(canvas(page)).toBeAttached({ timeout: 15_000 });

    const search = page.getByRole('textbox', { name: /search topology/i });
    await search.fill('server');
    await search.press('Enter');

    await expect(page).toHaveURL(/#\/topology\?q=server/, { timeout: 5_000 });

    // The clear-search adornment drops the query again.
    await page.getByRole('button', { name: /clear search/i }).click();
    await expect(page).toHaveURL(/#\/topology$/, { timeout: 5_000 });
  });

  test('a ?vlan= filter in the hash is reflected in the VLAN select and cleared', async ({ page }) => {
    await page.goto('/#/topology?vlan=10,20');
    await expect(canvas(page)).toBeAttached({ timeout: 15_000 });

    // The multi-select renders one chip per selected VLAN.
    await expect(page.getByText(/^vlan 10$/i)).toBeVisible();
    await expect(page.getByText(/^vlan 20$/i)).toBeVisible();

    const clear = page.getByRole('button', { name: /clear filters/i });
    await expect(clear).toBeEnabled();
    await clear.click();

    await expect(page).toHaveURL(/#\/topology$/, { timeout: 5_000 });
    await expect(page.getByText(/^vlan 10$/i)).toHaveCount(0);
    await expect(clear).toBeDisabled();
  });

  test('Export button opens a menu with SVG and Mermaid options', async ({ page }) => {
    await page.goto('/#/topology');
    await expect(canvas(page)).toBeAttached({ timeout: 15_000 });

    await page.getByRole('button', { name: /export topology/i }).click();
    const menu = page.getByRole('menu');
    await expect(menu).toBeVisible({ timeout: 5_000 });
    await expect(menu.getByRole('menuitem', { name: /download svg/i })).toBeVisible();
    await expect(menu.getByRole('menuitem', { name: /copy mermaid/i })).toBeVisible();

    // SVG export really produces a download.
    const [download] = await Promise.all([
      page.waitForEvent('download', { timeout: 10_000 }),
      menu.getByRole('menuitem', { name: /download svg/i }).click(),
    ]);
    expect(download.suggestedFilename()).toMatch(/\.svg$/i);
  });
});
