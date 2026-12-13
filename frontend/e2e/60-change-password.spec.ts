// Change password from the AppBar account menu.
//
// The last test really rotates the test user's password, then rotates it
// back through the API in a finally block so the rest of the suite (and the
// next run) keeps working with PW_TEST_PASSWORD.
//
// Manual equivalent:
//   1. Log in, open the account menu (avatar, top right), click
//      "Change password".
//   2. Submit a common password: the dialog lists the policy violations.
//   3. Submit the current password + a strong new one: the success message
//      appears and the new password works on the next login.

import { test, expect, type Page } from '@playwright/test';
import { TEST_PASSWORD, TEST_USER, loginAsAdmin, openAccountMenu } from './helpers/auth';
import { apiLogin } from './helpers/api';

async function openChangePasswordDialog(page: Page) {
  await openAccountMenu(page);
  await page.getByRole('menuitem', { name: /change password/i }).click();
  const dialog = page.getByRole('dialog', { name: /change password/i });
  await expect(dialog).toBeVisible();
  return dialog;
}

test.describe('Change password', () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
  });

  test('account menu contains Change password and Logout', async ({ page }) => {
    await openAccountMenu(page);
    await expect(page.getByRole('menuitem', { name: /change password/i })).toBeVisible();
    await expect(page.getByRole('menuitem', { name: /logout/i })).toBeVisible();
    await page.keyboard.press('Escape');
  });

  test('a common password is rejected with the policy violations', async ({ page }) => {
    const dialog = await openChangePasswordDialog(page);

    await dialog.getByLabel(/^current password/i).fill(TEST_PASSWORD);
    // "password123" trips the backend's built-in common-password list, so
    // the rejection does not depend on the HIBP network lookup.
    await dialog.getByLabel(/^new password/i).fill('password123');
    await dialog.getByLabel(/^confirm new password/i).fill('password123');
    await dialog.getByRole('button', { name: /^change$/i }).click();

    const alert = dialog.getByRole('alert');
    await expect(alert).toBeVisible({ timeout: 8_000 });
    await expect(alert).toContainText(/password does not meet policy/i);
    await expect(alert).toContainText(/common\/leaked|characters long|breach/i);
    // Still logged in, dialog still open for a retry.
    await expect(dialog).toBeVisible();
  });

  test('a valid change succeeds and the new password works', async ({ page }) => {
    test.slow();
    const newPassword = `E2e-Rotated-${Date.now()}-Xy!`;
    let rotated = false;
    let restoreError: string | null = null;

    try {
      const dialog = await openChangePasswordDialog(page);
      await dialog.getByLabel(/^current password/i).fill(TEST_PASSWORD);
      await dialog.getByLabel(/^new password/i).fill(newPassword);
      await dialog.getByLabel(/^confirm new password/i).fill(newPassword);

      const changed = page.waitForResponse(
        (res) => res.url().includes('/auth/change-password') && res.request().method() === 'POST',
      );
      await dialog.getByRole('button', { name: /^change$/i }).click();
      expect((await changed).ok()).toBe(true);
      rotated = true;

      await expect(dialog.getByRole('alert')).toContainText(/password changed/i, {
        timeout: 10_000,
      });

      // Old password no longer works, new one does.
      const api = await apiLogin(TEST_USER, newPassword);
      await api.dispose();
      await expect(apiLogin(TEST_USER, TEST_PASSWORD)).rejects.toThrow(/401/);
    } finally {
      // Restore PW_TEST_PASSWORD. A failure here is recorded rather than
      // thrown: throwing from a finally block replaces whatever the test
      // itself failed with, and the real failure is the one worth reading.
      if (rotated) {
        const api = await apiLogin(TEST_USER, newPassword);
        try {
          const back = await api.ctx.post('/auth/change-password', {
            headers: api.csrf,
            data: { old_password: newPassword, new_password: TEST_PASSWORD },
          });
          if (!back.ok()) {
            restoreError = `could not restore PW_TEST_PASSWORD: ${back.status()} ${await back.text()}`;
          }
        } finally {
          await api.dispose();
        }
      }
    }

    // Now that the main body is done, an unrestored password fails the test on
    // its own: every later run would log in with the wrong one.
    expect(restoreError, restoreError ?? undefined).toBeNull();
  });
});
