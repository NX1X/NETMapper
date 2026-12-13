/**
 * Shared login helpers for the Playwright E2E specs.
 *
 * Credentials come from PW_TEST_USER / PW_TEST_PASSWORD (the same names the
 * e2e.yml workflow exports). The defaults match the bootstrap password the
 * workflow seeds, so a local run against a stack bootstrapped the same way
 * works with no extra env.
 *
 * All navigation is hash based (#/switches, #/admin, ...). The sidebar is a
 * list of MUI ListItemButtons whose accessible name is a long tooltip-style
 * description, so specs navigate by hash instead of clicking nav buttons.
 */

import { expect, type Page } from '@playwright/test';

export const TEST_USER = process.env.PW_TEST_USER || 'admin';
export const TEST_PASSWORD =
  process.env.PW_TEST_PASSWORD || 'ChangeMe-E2E-Bootstrap-2026!';

/** The login form's username field. */
export function usernameField(page: Page) {
  return page.getByLabel(/username/i);
}

/**
 * The login form's password field. Anchored on autocomplete rather than
 * getByLabel(/password/i): the "Show password" toggle button's accessible
 * name also contains "password" and trips strict mode.
 */
export function passwordField(page: Page) {
  return page.locator('input[autocomplete="current-password"]');
}

/** The Dashboard page heading. Rendered by Dashboard.tsx as an h1. */
export function dashboardHeading(page: Page) {
  return page.getByRole('heading', { name: /^dashboard$/i, level: 1 });
}

/**
 * Fill the login form and submit. Does not wait for the result so callers
 * can assert either the success or the failure path.
 */
export async function submitLogin(page: Page, user: string, password: string) {
  await page.goto('/');
  // Login.tsx shows a spinner until GET /auth/bootstrap-status answers; on a
  // busy single-worker backend that probe can take a while.
  await expect(usernameField(page)).toBeVisible({ timeout: 30_000 });
  await usernameField(page).fill(user);
  await passwordField(page).fill(password);
  await page.getByRole('button', { name: /sign in/i }).click();
}

/**
 * Log in through the real UI as the configured test user and wait for the
 * Dashboard heading. Idempotent: returns immediately if the dashboard is
 * already showing.
 */
export async function loginAsAdmin(page: Page): Promise<void> {
  if (await dashboardHeading(page).isVisible().catch(() => false)) return;
  await submitLogin(page, TEST_USER, TEST_PASSWORD);
  await expect(dashboardHeading(page)).toBeVisible({ timeout: 15_000 });
}

/**
 * Log in, then navigate to a hash route and wait for its h1.
 * `headingName` is matched against the page's level-1 heading.
 */
export async function loginAndGoto(
  page: Page,
  hash: string,
  headingName: RegExp,
): Promise<void> {
  await loginAsAdmin(page);
  await page.goto(`/#${hash.replace(/^#?\/?/, '/')}`);
  await expect(
    page.getByRole('heading', { name: headingName, level: 1 }),
  ).toBeVisible({ timeout: 10_000 });
}

/** Open the AppBar account menu (avatar button, top right). */
export async function openAccountMenu(page: Page) {
  await page.getByRole('button', { name: /open account menu/i }).click();
  await expect(page.getByRole('menu')).toBeVisible();
}
