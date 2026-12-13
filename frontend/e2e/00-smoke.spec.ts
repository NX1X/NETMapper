// Smoke: the app root serves the login page, and a valid login lands on the
// Dashboard. If this fails nothing else in the suite can pass.
//
// Manual equivalent: open http://localhost:5173, confirm the NETMapper login
// page renders with username/password fields, sign in with the E2E admin
// credentials, confirm the Dashboard heading appears.

import { test, expect } from '@playwright/test';
import {
  TEST_PASSWORD,
  TEST_USER,
  dashboardHeading,
  passwordField,
  submitLogin,
  usernameField,
} from './helpers/auth';

test.describe('Smoke - app root', () => {
  test('loads / and shows the Login page', async ({ page }) => {
    await page.goto('/');
    await expect(usernameField(page)).toBeVisible({ timeout: 30_000 });
    await expect(page.getByRole('heading', { name: /netmapper/i }).first()).toBeVisible();
    await expect(passwordField(page)).toBeVisible();
    await expect(page.getByRole('button', { name: /sign in/i })).toBeVisible();
  });

  test('logs in with valid credentials and reaches Dashboard', async ({ page }) => {
    await submitLogin(page, TEST_USER, TEST_PASSWORD);
    await expect(dashboardHeading(page)).toBeVisible({ timeout: 15_000 });
  });
});
