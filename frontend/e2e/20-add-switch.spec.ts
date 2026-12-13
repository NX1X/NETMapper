// Add Switch dialog: opens, enforces required fields client-side, and a
// valid mock switch shows up in the grid. The created row is removed through
// the API afterwards so re-runs start from the same inventory.
//
// Manual equivalent:
//   1. Open #/switches and click Add Switch.
//   2. Submit the empty form: the dialog stays open and the required fields
//      are flagged.
//   3. Fill Name, IP, Device Type = Mock, Username, Password and submit.
//   4. The new row appears in the DataGrid.

import { test, expect } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';
import { apiLogin, listSwitches, deleteSwitch } from './helpers/api';

// Toolbar buttons are wrapped in Tooltips, so their accessible name is the
// tooltip text ("Add a new switch to the inventory"), not the visible label.
const addSwitchButton = (page: import('@playwright/test').Page) =>
  page.getByRole('button', { name: /add a new switch/i });

test.describe('Add Switch dialog', () => {
  const createdNames: string[] = [];

  test.beforeEach(async ({ page }) => {
    await loginAndGoto(page, '/switches', /^switches$/i);
    // Loaded: either the grid (rows exist) or the empty state (no rows).
    await expect(page.getByRole('grid').or(page.getByTestId('empty-state'))).toBeVisible({ timeout: 10_000 });
  });

  test.afterAll(async () => {
    if (createdNames.length === 0) return;
    const api = await apiLogin();
    try {
      for (const sw of await listSwitches(api)) {
        if (createdNames.includes(sw.name)) await deleteSwitch(api, sw.id);
      }
    } finally {
      await api.dispose();
    }
  });

  test('Add Switch button opens the dialog', async ({ page }) => {
    await addSwitchButton(page).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('heading', { name: /add switch/i })).toBeVisible();
    await expect(dialog.getByLabel(/^name/i)).toBeVisible();
    await expect(dialog.getByLabel(/^ip address/i)).toBeVisible();
    await expect(dialog.getByLabel(/^username/i)).toBeVisible();
    await expect(dialog.getByLabel(/^password/i)).toBeVisible();
  });

  test('empty submit is rejected and the required fields are flagged', async ({ page }) => {
    await addSwitchButton(page).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    // No request must leave the browser for an invalid form.
    let posted = false;
    page.on('request', (req) => {
      if (req.method() === 'POST' && req.url().includes('/switches')) posted = true;
    });

    await dialog.getByRole('button', { name: /^add$/i }).click();

    await expect(dialog).toBeVisible();
    await expect(dialog.getByLabel(/^name/i)).toHaveAttribute('aria-invalid', 'true');
    await expect(dialog.getByLabel(/^ip address/i)).toHaveAttribute('aria-invalid', 'true');
    await expect(dialog.getByLabel(/^username/i)).toHaveAttribute('aria-invalid', 'true');
    await expect(dialog.getByLabel(/^password/i)).toHaveAttribute('aria-invalid', 'true');
    expect(posted).toBe(false);
  });

  test('submitting a valid form adds the switch and it appears in the grid', async ({ page }) => {
    const switchName = `e2e-sw-${Date.now()}`;
    createdNames.push(switchName);

    await addSwitchButton(page).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    await dialog.getByLabel(/^name/i).fill(switchName);
    await dialog.getByLabel(/^ip address/i).fill('10.255.254.1');

    // Device Type is a MUI Select: open it and pick the generic mock driver.
    await dialog.getByRole('combobox', { name: /device type/i }).click();
    await page.getByRole('option', { name: /^mock - generic/i }).click();

    await dialog.getByLabel(/^username/i).fill('e2e');
    await dialog.getByLabel(/^password/i).fill('e2e-not-used');

    const created = page.waitForResponse(
      (res) => res.url().includes('/switches') && res.request().method() === 'POST',
    );
    await dialog.getByRole('button', { name: /^add$/i }).click();
    expect((await created).status()).toBeLessThan(300);

    await expect(dialog).toBeHidden({ timeout: 10_000 });
    await expect(page.getByRole('row', { name: new RegExp(switchName) })).toBeVisible({
      timeout: 10_000,
    });
  });
});
