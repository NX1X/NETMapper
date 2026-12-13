// Schedules: create a per-switch scan schedule through the dialog and see it
// in the grid. The schedule (and the mock switch, if this spec had to create
// one) is deleted through the API afterwards so it never fires against later
// specs.
//
// Manual equivalent:
//   1. Open #/schedules (a Settings sub-tab) and click "New schedule".
//   2. Pick a switch, set interval 5 minutes, leave Enabled on, click Create.
//   3. The "Schedule created." snackbar shows and the row appears.

import { test, expect } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';
import { apiLogin, deleteSwitch, ensureMockSwitch, type SwitchRow } from './helpers/api';

test.describe('Schedules page', () => {
  let sw: SwitchRow;
  let createdSwitch = false;

  test.beforeAll(async () => {
    const api = await apiLogin();
    try {
      const ensured = await ensureMockSwitch(api);
      sw = ensured.sw;
      createdSwitch = ensured.created;
    } finally {
      await api.dispose();
    }
  });

  test.afterAll(async () => {
    const api = await apiLogin();
    try {
      // Remove any schedule this spec created for the switch, then the
      // switch itself when we own it.
      const res = await api.ctx.get('/scan-schedules');
      if (res.ok()) {
        const schedules = (await res.json()) as Array<{ id: number; switch_id: number | null }>;
        for (const s of schedules) {
          if (s.switch_id === sw.id) {
            await api.ctx.delete(`/scan-schedules/${s.id}`, { headers: api.csrf });
          }
        }
      }
      if (createdSwitch) await deleteSwitch(api, sw.id);
    } finally {
      await api.dispose();
    }
  });

  test('creates a new schedule and it appears in the grid', async ({ page }) => {
    await loginAndGoto(page, '/schedules', /^schedules$/i);

    // Disabled when no switches exist; beforeAll guarantees one.
    const newBtn = page.getByRole('button', { name: /new schedule/i }).first();
    await expect(newBtn).toBeEnabled({ timeout: 10_000 });
    await newBtn.click();

    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('heading', { name: /new schedule/i })).toBeVisible();

    // Target a specific switch (the "Scan all switches" toggle is off by
    // default, which shows the Switch select).
    await dialog.getByRole('combobox', { name: /^switch/i }).click();
    await page.getByRole('option', { name: new RegExp(sw.name) }).click();

    // Interval 5 minutes: the Unit picker is a MUI Select, not a native one.
    await dialog.getByLabel(/^interval/i).fill('5');
    await dialog.getByRole('combobox', { name: /^unit/i }).click();
    await page.getByRole('option', { name: /^minutes$/i }).click();

    const enabled = dialog.getByRole('checkbox', { name: /enabled/i });
    if (!(await enabled.isChecked())) await enabled.check();

    const created = page.waitForResponse(
      (res) => res.url().includes('/scan-schedules') && ['POST', 'PUT'].includes(res.request().method()),
    );
    await dialog.getByRole('button', { name: /^create$/i }).click();
    expect((await created).ok()).toBe(true);

    await expect(dialog).toBeHidden({ timeout: 10_000 });
    await expect(page.getByRole('alert').filter({ hasText: /schedule created/i })).toBeVisible({
      timeout: 8_000,
    });
    await expect(page.getByRole('row', { name: new RegExp(sw.name) })).toBeVisible({
      timeout: 10_000,
    });
  });
});
