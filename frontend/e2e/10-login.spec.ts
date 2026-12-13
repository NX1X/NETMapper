// Login page: form renders, bad credentials are rejected in place, good
// credentials land on the Dashboard, and the admin Add User dialog surfaces
// the backend password-policy rejection.
//
// Manual equivalent:
//   1. Open / and confirm the NETMapper hero + username/password fields.
//   2. Enter wrong credentials: an error shows and the login form stays.
//   3. Enter valid credentials: the Dashboard heading appears.
//   4. As admin open #/admin -> Add User, submit a weak password and confirm
//      the dialog shows the policy violation returned by the backend.

import { test, expect } from '@playwright/test';
import {
  TEST_PASSWORD,
  TEST_USER,
  dashboardHeading,
  loginAndGoto,
  passwordField,
  submitLogin,
  usernameField,
} from './helpers/auth';

test.describe('Login page', () => {
  test('fresh load renders the login form', async ({ page }) => {
    await page.goto('/');
    await expect(usernameField(page)).toBeVisible({ timeout: 10_000 });
    await expect(passwordField(page)).toBeVisible();
    await expect(page.getByRole('button', { name: /sign in/i })).toBeVisible();
    // The hero panel names the product. Several headings mention NETMapper
    // (hero + marketing copy), so take the first.
    await expect(page.getByRole('heading', { name: /netmapper/i }).first()).toBeVisible();
  });

  test('invalid credentials show an error and stay on login', async ({ page }) => {
    await submitLogin(page, 'nosuchuser', 'wrongpassword-' + Date.now());

    // Login.tsx sets this exact message for a 401.
    await expect(page.getByText(/incorrect username or password/i)).toBeVisible({
      timeout: 8_000,
    });
    // Still on the login page: form and hero heading remain.
    await expect(usernameField(page)).toBeVisible();
    await expect(page.getByRole('heading', { name: /netmapper/i }).first()).toBeVisible();
    await expect(dashboardHeading(page)).toHaveCount(0);
  });

  test('valid credentials redirect to Dashboard with the AppBar', async ({ page }) => {
    await submitLogin(page, TEST_USER, TEST_PASSWORD);
    await expect(dashboardHeading(page)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByRole('banner')).toBeVisible();
    await expect(page.getByRole('button', { name: /open account menu/i })).toBeVisible();
  });

  test('weak password on Add User surfaces the policy violation', async ({ page }) => {
    await loginAndGoto(page, '/admin', /admin console/i);

    // Users is the first Admin Console tab and selected by default.
    await page.getByRole('button', { name: /add user/i }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    // Required MUI fields render as "Username *" so anchor on the prefix.
    await dialog.getByLabel(/^username/i).fill(`e2e-weak-${Date.now()}`);
    // "password123" is in the backend's built-in common-password tripwire,
    // which fires deterministically even when the HIBP lookup is offline.
    await dialog.getByLabel(/^password/i).fill('password123');
    await dialog.getByRole('button', { name: /create user/i }).click();

    // Backend returns 400 with a violations list; the dialog renders it.
    const alert = dialog.getByRole('alert');
    await expect(alert).toBeVisible({ timeout: 8_000 });
    await expect(alert).toContainText(/password policy violations/i);
    await expect(alert).toContainText(/common\/leaked|characters long|breach/i);
    // Dialog stays open so the operator can correct the password.
    await expect(dialog).toBeVisible();
  });
});
