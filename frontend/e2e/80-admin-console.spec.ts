// Admin console (Settings -> Admin): tabs, user create / disable / delete.
//
// Manual equivalent:
//   1. Log in and open #/admin.
//   2. Click through every tab (Users, Roles, Permissions, Audit Log,
//      System, Firewall / ARP, Maintenance Windows).
//   3. Users: Add User -> fill username + strong password -> Create User.
//   4. The new row appears. Click its "disable user" action: the row shows
//      Disabled. Click "delete user" and confirm: the row is gone.

import { test, expect } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';
import { apiLogin } from './helpers/api';

const ALL_TABS = [
  'Users',
  'Roles',
  'Permissions',
  'Audit Log',
  'System',
  'Firewall / ARP',
  'Maintenance Windows',
];

const strongPassword = () => `E2e-Admin-${Date.now()}-Zq7!`;

test.describe('Admin console', () => {
  const createdUsers: string[] = [];

  test.beforeEach(async ({ page }) => {
    await loginAndGoto(page, '/admin', /admin console/i);
  });

  test.afterAll(async () => {
    if (createdUsers.length === 0) return;
    const api = await apiLogin();
    try {
      const res = await api.ctx.get('/admin/users');
      if (res.ok()) {
        for (const u of (await res.json()) as Array<{ id: number; username: string }>) {
          if (createdUsers.includes(u.username)) {
            await api.ctx.delete(`/admin/users/${u.id}`, { headers: api.csrf });
          }
        }
      }
    } finally {
      await api.dispose();
    }
  });

  test('all tabs are present and each one renders its content', async ({ page }) => {
    const tablist = page.getByRole('tablist', { name: /admin console tabs/i });
    for (const label of ALL_TABS) {
      await expect(tablist.getByRole('tab', { name: label, exact: true })).toBeVisible();
    }
    // One element that only the given tab's content renders.
    const signature: Record<string, () => import('@playwright/test').Locator> = {
      Users: () => page.getByRole('button', { name: /add user/i }),
      Roles: () => page.getByRole('button', { name: /refresh roles/i }),
      Permissions: () => page.getByRole('alert').filter({ hasText: /permissions matrix/i }),
      'Audit Log': () => page.getByRole('button', { name: /download as csv/i }),
      System: () => page.getByRole('heading', { name: /^system$/i }),
      'Firewall / ARP': () => page.getByRole('heading', { name: /^firewall channels$/i }),
      'Maintenance Windows': () => page.getByRole('heading', { name: /^maintenance windows$/i }),
    };
    for (const label of ALL_TABS) {
      const tab = tablist.getByRole('tab', { name: label, exact: true });
      await tab.click();
      await expect(tab).toHaveAttribute('aria-selected', 'true');
      await expect(signature[label]()).toBeVisible({ timeout: 10_000 });
    }
  });

  test('Add User -> Create User -> user appears in the list', async ({ page }) => {
    const username = `e2euser${Date.now()}`;
    createdUsers.push(username);

    await page.getByRole('button', { name: /add user/i }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    await dialog.getByLabel(/^username/i).fill(username);
    await dialog.getByLabel(/^password/i).fill(strongPassword());

    const created = page.waitForResponse(
      (res) => /\/admin\/users$/.test(new URL(res.url()).pathname) && res.request().method() === 'POST',
    );
    await dialog.getByRole('button', { name: /create user/i }).click();
    expect((await created).ok()).toBe(true);

    await expect(dialog).toBeHidden({ timeout: 10_000 });
    const row = page.getByRole('row', { name: new RegExp(username) });
    await expect(row).toBeVisible({ timeout: 10_000 });
    await expect(row.getByText(/^active$/i)).toBeVisible();
  });

  test('disable and delete a user through the row actions', async ({ page }) => {
    const username = `e2edel${Date.now()}`;
    createdUsers.push(username);

    // Create a throwaway user first.
    await page.getByRole('button', { name: /add user/i }).click();
    const addDialog = page.getByRole('dialog');
    await expect(addDialog).toBeVisible();
    await addDialog.getByLabel(/^username/i).fill(username);
    await addDialog.getByLabel(/^password/i).fill(strongPassword());
    await addDialog.getByRole('button', { name: /create user/i }).click();
    await expect(addDialog).toBeHidden({ timeout: 10_000 });

    const row = page.getByRole('row', { name: new RegExp(username) });
    await expect(row).toBeVisible({ timeout: 10_000 });
    await expect(row.getByText(/^active$/i)).toBeVisible();

    // Disable: PATCH is_active=false, the status chip flips.
    const patched = page.waitForResponse(
      (res) => res.url().includes('/admin/users/') && res.request().method() === 'PATCH',
    );
    await row.getByRole('button', { name: /^disable user$/i }).click();
    expect((await patched).ok()).toBe(true);
    await expect(row.getByText(/^disabled$/i)).toBeVisible({ timeout: 10_000 });
    await expect(row.getByRole('button', { name: /^enable user$/i })).toBeVisible();

    // Delete via the confirm dialog.
    await row.getByRole('button', { name: /^delete user$/i }).click();
    const confirm = page.getByRole('dialog');
    await expect(confirm).toBeVisible();
    await expect(confirm.getByRole('heading', { name: /delete user/i })).toBeVisible();
    await expect(confirm).toContainText(username);

    const deleted = page.waitForResponse(
      (res) => res.url().includes('/admin/users/') && res.request().method() === 'DELETE',
    );
    await confirm.getByRole('button', { name: /^delete$/i }).click();
    expect((await deleted).ok()).toBe(true);

    await expect(confirm).toBeHidden({ timeout: 10_000 });
    await expect(row).toHaveCount(0, { timeout: 10_000 });
  });
});
