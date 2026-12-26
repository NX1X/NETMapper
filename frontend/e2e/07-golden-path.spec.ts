// Golden path: the day-1 sequence a new operator walks.
//
//   1. Login screen: product name + "Powered by NETMapper" mark.
//   2. Login -> Dashboard.
//   3. Ctrl+K palette -> "switches" -> Switches list.
//   4. Add a mock switch through the dialog.
//   5. The new row appears in the grid.
//   6. Click the row -> SwitchDetail shows the hostname card.
//   7. "Run port scan" starts a scan (202) without an error snackbar.
//   8. Back to Switches -> delete the switch.
//   9. Logout -> login form again.
//
// SwitchDetail is reached by row click, not a hash URL, because the page is
// driven by in-memory switchDetailId state in App.tsx.

import { test, expect } from '@playwright/test';
import {
  TEST_PASSWORD,
  TEST_USER,
  dashboardHeading,
  passwordField,
  usernameField,
} from './helpers/auth';
import { apiLogin, listSwitches, deleteSwitch } from './helpers/api';

const SWITCH_NAME = `gp-sw-${Date.now()}`;
const SWITCH_IP = '10.255.253.99';

test.describe('Golden path - day 1 flow', () => {
  test.afterAll(async () => {
    // If step 8 did not run, make sure the switch does not leak.
    const api = await apiLogin();
    try {
      for (const sw of await listSwitches(api)) {
        if (sw.name === SWITCH_NAME) await deleteSwitch(api, sw.id);
      }
    } finally {
      await api.dispose();
    }
  });

  test('full day-1 walkthrough', async ({ page }) => {
    test.slow();

    // --- Step 1: Login screen -----------------------------------------
    await page.goto('/');
    await expect(usernameField(page)).toBeVisible({ timeout: 30_000 });
    await expect(page.getByRole('heading', { name: /netmapper/i }).first()).toBeVisible();
    await expect(page.getByTestId('powered-by-netmapper')).toBeVisible();
    await expect(passwordField(page)).toBeVisible();

    // --- Step 2: Log in -> Dashboard ----------------------------------
    await usernameField(page).fill(TEST_USER);
    await passwordField(page).fill(TEST_PASSWORD);
    await page.getByRole('button', { name: /sign in/i }).click();
    await expect(dashboardHeading(page)).toBeVisible({ timeout: 15_000 });

    // --- Step 3: Ctrl+K palette -> Switches ---------------------------
    // Ctrl+K toggles the palette (utils/paletteShortcut.ts lower-cases the
    // key). The input is an ARIA combobox that owns the results listbox.
    await page.keyboard.press('Control+k');
    const paletteInput = page.getByRole('combobox', { name: /command palette search/i });
    await expect(paletteInput).toBeVisible({ timeout: 5_000 });
    await paletteInput.fill('switches');
    await expect(page.getByRole('dialog').getByText(/^switches$/i).first()).toBeVisible();
    await paletteInput.press('Enter');
    await expect(page.getByRole('heading', { name: /^switches$/i, level: 1 })).toBeVisible({
      timeout: 10_000,
    });

    // --- Step 4: Add a new switch -------------------------------------
    await page.getByRole('button', { name: /^add switch$/i }).click();
    const addDialog = page.getByRole('dialog');
    await expect(addDialog).toBeVisible();

    await addDialog.getByLabel(/^name/i).fill(SWITCH_NAME);
    await addDialog.getByLabel(/^ip address/i).fill(SWITCH_IP);
    await addDialog.getByRole('combobox', { name: /device type/i }).click();
    await page.getByRole('option', { name: /^mock - generic/i }).click();
    await addDialog.getByLabel(/^username/i).fill('e2e');
    await addDialog.getByLabel(/^password/i).fill('e2e-not-used');
    await addDialog.getByRole('button', { name: /^add$/i }).click();

    // --- Step 5: New row appears in the grid --------------------------
    await expect(addDialog).toBeHidden({ timeout: 10_000 });
    const row = page.getByRole('row', { name: new RegExp(SWITCH_NAME) });
    await expect(row).toBeVisible({ timeout: 10_000 });

    // --- Step 6: Click row -> SwitchDetail ---------------------------
    // Two cells carry the name (Name column and hostname fallback); any cell
    // in the row triggers onRowClick.
    await row.getByRole('gridcell', { name: SWITCH_NAME }).first().click();
    const card = page.getByTestId('switch-metadata-card');
    await expect(card).toBeVisible({ timeout: 10_000 });
    await expect(card).toContainText(SWITCH_NAME);
    await expect(page.getByRole('heading', { name: new RegExp(SWITCH_NAME), level: 1 })).toBeVisible();

    // --- Step 7: Run port scan ----------------------------------------
    const scanResponse = page.waitForResponse(
      (res) => /\/scan$/.test(new URL(res.url()).pathname) && res.request().method() === 'POST',
      { timeout: 15_000 },
    );
    await page.getByRole('button', { name: /run port scan/i }).click();
    // 202 queued, or 409 when a scan is already running (the UI joins it).
    expect([202, 409]).toContain((await scanResponse).status());
    await expect(page.getByRole('alert').filter({ hasText: /scan (started|is already in progress)/i }))
      .toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole('alert').filter({ hasText: /failed|error/i })).toHaveCount(0);

    // --- Step 8: Back to Switches -> Delete ---------------------------
    await page.getByRole('button', { name: /back to switches list/i }).click();
    await expect(page.getByRole('heading', { name: /^switches$/i, level: 1 })).toBeVisible({
      timeout: 10_000,
    });
    await expect(row).toBeVisible({ timeout: 10_000 });

    // The Actions column is the last one. At the default 1280 px viewport
    // it is past the right edge, and the grid only renders columns near
    // the visible area, so scroll the grid to the end first.
    await page
      .locator('.MuiDataGrid-virtualScroller')
      .first()
      .evaluate((el) => {
        el.scrollLeft = el.scrollWidth;
      });

    // Switches.tsx uses window.confirm before DELETE.
    page.once('dialog', (confirm) => confirm.accept());
    const deleted = page.waitForResponse(
      (res) => res.url().includes('/switches/') && res.request().method() === 'DELETE',
    );
    await page.getByRole('button', { name: new RegExp(`^delete switch ${SWITCH_NAME}$`, 'i') }).click();
    expect((await deleted).ok()).toBe(true);
    await expect(row).toHaveCount(0, { timeout: 10_000 });

    // --- Step 9: Logout -----------------------------------------------
    await page.getByRole('button', { name: /open account menu/i }).click();
    await page.getByRole('menuitem', { name: /^logout$/i }).click();
    await expect(usernameField(page)).toBeVisible({ timeout: 10_000 });
    await expect(dashboardHeading(page)).toHaveCount(0);
  });
});
