// Alerting Settings: notification channels.
//
// Creates a webhook channel pointing at an unroutable address, sends a
// test notification through it, and checks the result snackbar. The
// backend cannot deliver to that URL, so the snackbar is the "Test failed"
// or "non-2xx" variant; the point is that the round trip
// (POST /notification-channels/{id}/test -> UI feedback) works. The channel
// is deleted afterwards.
//
// The target is 192.0.2.1 (TEST-NET-1, RFC 5737, never routed). Loopback
// is not an option: the outbound policy rejects a loopback webhook URL with
// 422, so the backend cannot be pointed at itself.
//
// Manual equivalent:
//   1. Open #/alerting-settings (a Settings sub-tab).
//   2. Add Channel -> type webhook -> URL http://192.0.2.1:9/ -> Add.
//   3. Click "Send test" on the new row and read the snackbar.

import { test, expect } from '@playwright/test';
import { loginAndGoto } from './helpers/auth';
import { apiLogin } from './helpers/api';

const CHANNEL_TYPES = ['email', 'slack', 'teams', 'telegram', 'webhook'];

test.describe('Alerting Settings - notification channels', () => {
  const channelName = `e2e-webhook-${Date.now()}`;

  test.beforeEach(async ({ page }) => {
    await loginAndGoto(page, '/alerting-settings', /^alerting settings$/i);
  });

  test.afterAll(async () => {
    const api = await apiLogin();
    try {
      const res = await api.ctx.get('/notification-channels');
      if (res.ok()) {
        for (const ch of (await res.json()) as Array<{ id: number; name: string }>) {
          if (ch.name === channelName) {
            await api.ctx.delete(`/notification-channels/${ch.id}`, { headers: api.csrf });
          }
        }
      }
    } finally {
      await api.dispose();
    }
  });

  test('page renders the Notification Channels section', async ({ page }) => {
    await expect(page.getByRole('heading', { name: /^notification channels$/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /add a new notification channel/i })).toBeVisible();
  });

  test('every supported channel type can be picked in the Add Channel dialog', async ({ page }) => {
    await page.getByRole('button', { name: /add a new notification channel/i }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole('heading', { name: /add notification channel/i })).toBeVisible();

    // Type is a MUI Select: open it, pick an option, and check the
    // type-specific config fields render.
    const expectedField: Record<string, RegExp> = {
      email: /^smtp host/i,
      slack: /webhook url/i,
      teams: /webhook url/i,
      telegram: /bot token/i,
      webhook: /^url/i,
    };
    for (const type of CHANNEL_TYPES) {
      await dialog.getByRole('combobox', { name: /^type/i }).click();
      await page.getByRole('option', { name: new RegExp(`^${type}$`, 'i') }).click();
      await expect(dialog.getByRole('combobox', { name: /^type/i })).toHaveText(type);
      await expect(dialog.getByLabel(expectedField[type]).first()).toBeVisible();
    }
    await dialog.getByRole('button', { name: /^cancel$/i }).click();
    await expect(dialog).toBeHidden();
  });

  test('a webhook channel can be created and "Send test" reports a result', async ({ page }) => {
    // Delivery to the unroutable target waits for the 10 s HTTP timeout.
    test.setTimeout(60_000);
    await page.getByRole('button', { name: /add a new notification channel/i }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();

    await dialog.getByLabel(/^name/i).fill(channelName);
    await dialog.getByRole('combobox', { name: /^type/i }).click();
    await page.getByRole('option', { name: /^webhook$/i }).click();
    // TEST-NET-1 is never routed, so delivery fails within the backend's
    // 10 s HTTP timeout.
    await dialog.getByLabel(/^url/i).fill('http://192.0.2.1:9/e2e-hook');

    const created = page.waitForResponse(
      (res) =>
        /\/notification-channels$/.test(new URL(res.url()).pathname) &&
        res.request().method() === 'POST',
    );
    await dialog.getByRole('button', { name: /^add$/i }).click();
    const createdRes = await created;
    expect(createdRes.ok(), await createdRes.text()).toBe(true);
    await expect(dialog).toBeHidden({ timeout: 10_000 });

    const row = page.getByRole('row', { name: new RegExp(channelName) });
    await expect(row).toBeVisible({ timeout: 10_000 });

    const tested = page.waitForResponse(
      (res) => res.url().includes('/notification-channels/') && res.url().endsWith('/test'),
      { timeout: 30_000 },
    );
    await row.getByRole('button', { name: /^send test$/i }).click();
    await tested;

    // One of the three outcomes AlertingSettings.tsx renders.
    await expect(
      page
        .getByRole('alert')
        .filter({ hasText: /test notification delivered|non-2xx response|test failed/i }),
    ).toBeVisible({ timeout: 15_000 });
  });
});
