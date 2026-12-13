// Scan flow: Start Scan -> POST /scan returns 202 -> the AppBar progress chip
// and snackbar report progress -> "Scan complete" -> the Devices page has
// rows for the devices the mock driver produced.
//
// A mock switch is seeded through the API when the inventory has none, so
// the spec is self-contained. Mock drivers never open SSH.
//
// Manual equivalent:
//   1. Open the Dashboard and click Start Scan.
//   2. Watch the "Scan started" snackbar and the "Scanning: n/m" chip in the
//      AppBar.
//   3. Wait for the "Scan complete: N devices found." snackbar.
//   4. Open #/devices and confirm the grid has at least one row.

import { test, expect } from '@playwright/test';
import { loginAsAdmin } from './helpers/auth';
import { apiLogin, deleteSwitch, ensureMockSwitch } from './helpers/api';

const SCAN_TIMEOUT_MS = 90_000;

test.describe('Scan', () => {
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

  test('Start Scan returns 202, shows progress, completes, and populates Devices', async ({
    page,
  }) => {
    test.setTimeout(SCAN_TIMEOUT_MS + 60_000);

    const scanResponse = page.waitForResponse(
      (res) => /\/scan$/.test(new URL(res.url()).pathname) && res.request().method() === 'POST',
      { timeout: 15_000 },
    );
    await page.getByRole('button', { name: /^start scan$/i }).click();

    // 202 = queued. 409 = a scan is already running (for instance a
    // schedule fired); the UI joins it, which is also a valid path.
    const status = (await scanResponse).status();
    expect([202, 409]).toContain(status);

    // The button flips to its busy label and the global snackbar reports the
    // scan id (or that it joined the running one).
    await expect(page.getByRole('alert').filter({ hasText: /scan (started|is already in progress)/i }))
      .toBeVisible({ timeout: 10_000 });

    // Completion: success snackbar rendered above the router in App.tsx.
    await expect(page.getByRole('alert').filter({ hasText: /scan complete: \d+ devices found/i }))
      .toBeVisible({ timeout: SCAN_TIMEOUT_MS });

    // Progress chip is gone once the scan settles.
    await expect(page.getByText(/^scanning: \d+\/\d+/i)).toHaveCount(0);
    await expect(page.getByRole('button', { name: /^start scan$/i })).toBeEnabled();

    // Devices page has at least one data row from the mock driver.
    await page.goto('/#/devices');
    await expect(page.getByRole('heading', { name: /^devices$/i, level: 1 })).toBeVisible({
      timeout: 10_000,
    });
    const grid = page.getByRole('grid');
    await expect(grid).toBeVisible({ timeout: 10_000 });
    await expect(grid.getByRole('row').nth(1)).toBeVisible({ timeout: 10_000 });
  });
});
