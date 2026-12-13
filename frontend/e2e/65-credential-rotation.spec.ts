// Switch credential rotation bookkeeping.
//
// Selecting rows on the Switches grid reveals a bulk bar with "Mark
// rotated", which POSTs /switches/bulk-mark-rotated and stamps
// credentials_rotated_at. The "Cred. Rotation" column then shows
// "Rotated today" instead of "Not yet rotated".
//
// This does not touch any device: it is the operator-facing record only.
// A fresh mock switch is created through the API so the "Not yet rotated"
// starting state is guaranteed, and deleted afterwards.

import { test, expect } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';
import { apiLogin, createMockSwitch, deleteSwitch, type SwitchRow } from './helpers/api';

test.describe('Switch credential rotation', () => {
  let sw: SwitchRow;

  test.beforeAll(async () => {
    const api = await apiLogin();
    try {
      sw = await createMockSwitch(api, { name: `e2e-rotation-${Date.now()}` });
    } finally {
      await api.dispose();
    }
  });

  test.afterAll(async () => {
    const api = await apiLogin();
    try {
      await deleteSwitch(api, sw.id);
    } finally {
      await api.dispose();
    }
  });

  test('bulk "Mark rotated" updates the Cred. Rotation chip', async ({ page }) => {
    await loginAndGoto(page, '/switches', /^switches$/i);

    const row = page.getByRole('row', { name: new RegExp(sw.name) });
    await expect(row).toBeVisible({ timeout: 10_000 });
    await expect(row.getByLabel(/credentials not yet rotated/i)).toBeVisible();

    // Select just this row via its checkbox.
    await row.getByRole('checkbox').check();
    await expect(page.getByText(/^1 switch selected$/i)).toBeVisible();

    const marked = page.waitForResponse(
      (res) => res.url().includes('/switches/bulk-mark-rotated') && res.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /mark selected switches rotated/i }).click();
    expect((await marked).ok()).toBe(true);

    // Grid refetches and the chip flips to "Rotated today".
    await expect(row.getByLabel(/credentials rotated rotated today/i)).toBeVisible({
      timeout: 10_000,
    });
    await expect(row.getByLabel(/credentials not yet rotated/i)).toHaveCount(0);

    // Backend state agrees.
    const api = await apiLogin();
    try {
      const res = await api.ctx.get('/switches');
      const rows = (await res.json()) as Array<{ id: number; credentials_rotated_at: string | null }>;
      const mine = rows.find((r) => r.id === sw.id);
      expect(mine?.credentials_rotated_at).toBeTruthy();
    } finally {
      await api.dispose();
    }
  });
});
