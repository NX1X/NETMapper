// Devices page bulk delete.
//
// Device rows are seeded by scanning a mock switch through the API when the
// inventory is empty, so the spec does not depend on a previous scan.
//
// Manual equivalent:
//   1. Run a scan so devices are populated, then open #/devices.
//   2. Tick the header checkbox: the "N devices selected" bar with
//      "Delete selected" appears.
//   3. Click Delete selected and confirm: the selected rows disappear.
//   4. Observation history for a deleted device survives (the FK is
//      ON DELETE SET NULL, not CASCADE), and GET /history still serves it.

import { test, expect } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';
import { apiLogin, ensureDevices, listDevices } from './helpers/api';

test.describe('Devices page - bulk delete', () => {
  test.beforeAll(async () => {
    const api = await apiLogin();
    try {
      await ensureDevices(api);
    } finally {
      await api.dispose();
    }
  });

  test.beforeEach(async ({ page }) => {
    await loginAndGoto(page, '/devices', /^devices$/i);
    await expect(page.getByRole('grid')).toBeVisible({ timeout: 10_000 });
    // At least one data row (row 0 is the header).
    await expect(page.getByRole('grid').getByRole('row').nth(1)).toBeVisible({ timeout: 10_000 });
  });

  test('selecting rows reveals the bulk action bar', async ({ page }) => {
    const grid = page.getByRole('grid');
    await grid.getByRole('checkbox', { name: /select all rows/i }).check();

    await expect(page.getByText(/^\d+ devices? selected$/i)).toBeVisible({ timeout: 5_000 });
    await expect(page.getByRole('button', { name: /delete selected/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /rescan selected/i })).toBeVisible();

    // Clear returns the page to its normal state.
    await page.getByRole('button', { name: /^clear$/i }).click();
    await expect(page.getByText(/^\d+ devices? selected$/i)).toHaveCount(0);
  });

  test('bulk delete removes the selected rows from the grid', async ({ page }) => {
    const grid = page.getByRole('grid');
    const rowsBefore = (await grid.getByRole('row').count()) - 1;
    expect(rowsBefore).toBeGreaterThan(0);

    await grid.getByRole('checkbox', { name: /select all rows/i }).check();
    const selectedText = await page.getByText(/^\d+ devices? selected$/i).textContent();
    const selected = Number(/^(\d+)/.exec(selectedText ?? '')?.[1]);
    expect(selected).toBeGreaterThan(0);

    await page.getByRole('button', { name: /delete selected/i }).click();

    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('heading', { name: /confirm delete/i })).toBeVisible();

    const bulk = page.waitForResponse(
      (res) => res.url().includes('/devices/bulk-action') && res.request().method() === 'POST',
    );
    await dialog.getByRole('button', { name: /^delete/i }).click();
    expect((await bulk).ok()).toBe(true);

    await expect(dialog).toBeHidden({ timeout: 10_000 });
    await expect(page.getByText(/^\d+ devices? selected$/i)).toHaveCount(0);

    // Either every row is gone (empty-state overlay) or exactly `selected`
    // rows fewer remain (grid paginates at 25).
    if (selected >= rowsBefore) {
      await expect(page.getByText(/no devices yet/i)).toBeVisible({ timeout: 10_000 });
    } else {
      await expect
        .poll(async () => (await grid.getByRole('row').count()) - 1, { timeout: 10_000 })
        .toBe(rowsBefore - selected);
    }
  });
});

// API-only: no page fixture, so the UI beforeEach above must not run (the
// UI test empties the table, which would make the grid wait time out).
test.describe('Devices bulk delete - observation history (API)', () => {
  test('observation history survives a bulk delete (API)', async () => {
    const api = await apiLogin();
    try {
      // Make sure there is a device to delete (the UI test above may have
      // emptied the table).
      await ensureDevices(api);
      const devices = await listDevices(api);
      expect(devices.length).toBeGreaterThan(0);
      const target = devices[0] as { id: number; mac_address: string };

      const before = await api.ctx.get(`/history?device_id=${target.id}&limit=1000`);
      expect(before.ok()).toBe(true);
      const rowsBefore = (await before.json()) as Array<{ mac_address: string }>;
      // A scanned device always has at least its "first_seen" observation.
      expect(rowsBefore.length).toBeGreaterThan(0);

      const del = await api.ctx.post('/devices/bulk-action', {
        headers: api.csrf,
        data: { action: 'delete', device_ids: [target.id] },
      });
      expect(del.ok()).toBe(true);
      expect(((await del.json()) as { affected: number }).affected).toBe(1);

      // The device is gone ...
      expect((await api.ctx.get(`/devices/${target.id}`)).status()).toBe(404);

      // ... but its observations still exist, now detached (device_id null),
      // and the history endpoint must still serialise them.
      const after = await api.ctx.get('/history?limit=1000');
      expect(after.status(), await after.text()).toBe(200);
      const rowsAfter = (await after.json()) as Array<{
        mac_address: string;
        device_id: number | null;
      }>;
      const orphaned = rowsAfter.filter((r) => r.mac_address === target.mac_address);
      expect(orphaned.length).toBeGreaterThanOrEqual(rowsBefore.length);
      for (const row of orphaned) expect(row.device_id).toBeNull();
    } finally {
      await api.dispose();
    }
  });
});
