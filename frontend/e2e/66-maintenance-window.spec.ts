// Maintenance windows (Admin Console -> Maintenance Windows tab).
//
// A window that spans "now" with "Suppress alerts" on is created through
// the dialog, shows up in the grid with the Alerts suppression chip, is
// reported by GET /admin/organization/maintenance-windows/active, and is
// then deleted through the UI.
//
// The alert-dispatch decision itself (an alert firing inside the window is
// recorded as suppressed) has no operator-facing surface in Core, so it is
// covered by backend unit tests, not here.

import { test, expect } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';
import { apiLogin } from './helpers/api';

// datetime-local inputs want "YYYY-MM-DDTHH:MM" in local time.
function localDateTime(offsetMinutes: number): string {
  const d = new Date(Date.now() + offsetMinutes * 60_000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

test.describe('Maintenance windows', () => {
  const name = `e2e-window-${Date.now()}`;

  test.afterAll(async () => {
    // Belt and braces: remove the window if the UI delete step did not run.
    const api = await apiLogin();
    try {
      const res = await api.ctx.get('/admin/organization/maintenance-windows');
      if (res.ok()) {
        for (const w of (await res.json()) as Array<{ id: number; name: string }>) {
          if (w.name === name) {
            await api.ctx.delete(`/admin/organization/maintenance-windows/${w.id}`, {
              headers: api.csrf,
            });
          }
        }
      }
    } finally {
      await api.dispose();
    }
  });

  test('an active window is created, listed as active, and deleted', async ({ page }) => {
    await loginAndGoto(page, '/admin', /admin console/i);
    await page.getByRole('tab', { name: /maintenance windows/i }).click();
    await expect(page.getByRole('heading', { name: /^maintenance windows$/i })).toBeVisible({
      timeout: 8_000,
    });

    await page.getByRole('button', { name: /^add window$/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('heading', { name: /add maintenance window/i })).toBeVisible();

    await dialog.getByRole('textbox', { name: /^name$/i }).fill(name);
    await dialog.getByLabel(/^starts at$/i).fill(localDateTime(-60));
    await dialog.getByLabel(/^ends at$/i).fill(localDateTime(120));
    const suppress = dialog.getByRole('switch', { name: /suppress alerts/i });
    if (!(await suppress.isChecked())) await suppress.check();

    const created = page.waitForResponse(
      (res) =>
        res.url().includes('/admin/organization/maintenance-windows') &&
        res.request().method() === 'POST',
    );
    await dialog.getByRole('button', { name: /^add window$/i }).click();
    expect((await created).ok()).toBe(true);
    await expect(dialog).toBeHidden({ timeout: 10_000 });

    // Row is listed with the Alerts suppression chip.
    const row = page.getByRole('row', { name: new RegExp(name) });
    await expect(row).toBeVisible({ timeout: 10_000 });
    await expect(row.getByText(/^alerts$/i)).toBeVisible();

    // The backend considers it active right now.
    const api = await apiLogin();
    try {
      const active = await api.ctx.get('/admin/organization/maintenance-windows/active');
      expect(active.ok()).toBe(true);
      const names = ((await active.json()) as Array<{ name: string }>).map((w) => w.name);
      expect(names).toContain(name);
    } finally {
      await api.dispose();
    }

    // Delete through the row action + confirm dialog.
    await row.getByRole('button', { name: new RegExp(`^delete ${name}$`, 'i') }).click();
    const confirm = page.getByRole('dialog');
    await expect(confirm).toBeVisible();
    const deleted = page.waitForResponse(
      (res) =>
        res.url().includes('/admin/organization/maintenance-windows/') &&
        res.request().method() === 'DELETE',
    );
    await confirm.getByRole('button', { name: /^delete$/i }).click();
    expect((await deleted).ok()).toBe(true);
    await expect(row).toHaveCount(0, { timeout: 10_000 });
  });
});
