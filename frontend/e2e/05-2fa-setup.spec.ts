// 2FA setup page (#/two-factor) UX smoke check.
//
// Clicks "Enable 2FA", confirms the account password in the dialog
// (POST /me/2fa/setup), checks the provisioning URI and
// the ten backup codes render, then submits a wrong 6-digit code and expects
// the verify error. 2FA is never actually activated: the page only turns it
// on after a successful verify, and Cancel discards the pending setup.

import { test, expect } from '@playwright/test';
import { loginAsAdmin, TEST_PASSWORD } from './helpers/auth';
import { apiLogin } from './helpers/api';

test.describe('2FA setup page', () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
  });

  test.afterAll(async () => {
    // Guard: the test user must still have 2FA off for the rest of the suite.
    const api = await apiLogin();
    try {
      const res = await api.ctx.get('/me/2fa/status');
      expect(res.ok()).toBe(true);
      expect(((await res.json()) as { enabled: boolean }).enabled).toBe(false);
    } finally {
      await api.dispose();
    }
  });

  test('Enable 2FA shows the provisioning URI and backup codes; a bad code is rejected', async ({
    page,
  }) => {
    await page.goto('/#/two-factor');
    const enableBtn = page.getByRole('button', { name: /^enable 2fa$/i });
    await expect(enableBtn).toBeVisible({ timeout: 10_000 });

    // "Enable 2FA" first asks for the account password (re-authentication);
    // POST /me/2fa/setup is sent only after "Continue".
    await enableBtn.click();
    const pwDialog = page.getByRole('dialog', { name: /enable two-factor authentication/i });
    await expect(pwDialog).toBeVisible();
    await pwDialog.getByLabel(/your password/i).fill(TEST_PASSWORD);

    const setup = page.waitForResponse(
      (res) => res.url().includes('/me/2fa/setup') && res.request().method() === 'POST',
    );
    await pwDialog.getByRole('button', { name: /^continue$/i }).click();
    const setupRes = await setup;
    expect(setupRes.status(), await setupRes.text()).toBe(200);
    const body = (await setupRes.json()) as { provisioning_uri: string; backup_codes: string[] };

    // Step 1: provisioning URI is shown verbatim.
    await expect(page.getByText(/^otpauth:\/\//)).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(body.provisioning_uri, { exact: true })).toBeVisible();

    // Step 2: all ten backup codes are rendered.
    expect(body.backup_codes).toHaveLength(10);
    await expect(page.getByRole('heading', { name: /save your backup codes/i })).toBeVisible();
    for (const code of body.backup_codes) {
      await expect(page.getByText(code, { exact: true })).toBeVisible();
    }

    // Step 3: a wrong code is rejected server-side (422) and surfaced.
    const codeField = page.getByLabel(/6-digit code from your app/i);
    await codeField.fill('000000');
    const verify = page.waitForResponse(
      (res) => res.url().includes('/me/2fa/verify') && res.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /^activate 2fa$/i }).click();
    expect((await verify).ok()).toBe(false);
    await expect(page.getByRole('alert').filter({ hasText: /invalid|incorrect|wrong/i })).toBeVisible({
      timeout: 8_000,
    });

    // Abandon the setup so 2FA stays off.
    await page.getByRole('button', { name: /^cancel$/i }).click();
    await expect(page.getByRole('button', { name: /^enable 2fa$/i })).toBeVisible();
  });
});
